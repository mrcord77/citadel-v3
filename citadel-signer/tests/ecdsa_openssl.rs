//! The independent verifier hashes the original binary invoice exactly once.
#![cfg(feature = "classical-signing")]
use citadel_signer::classical::Algorithm;
use std::fs;
use std::process::{Command, Output};

fn openssl(args: &[&str], directory: &std::path::Path) -> Output {
    Command::new("openssl")
        .args(args)
        .current_dir(directory)
        .output()
        .expect("openssl in PATH")
}

#[test]
#[ignore = "requires local OpenSSL executable"]
fn openssl_verifies_single_hash_signatures_for_all_curves() {
    for (alg, width, hash) in [
        (Algorithm::P256Sha256, 32, "-sha256"),
        (Algorithm::P384Sha384, 48, "-sha384"),
        (Algorithm::Secp256k1Sha256, 32, "-sha256"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let private = vec![0x37; width]; // Public disposable test fixture.
        fs::write(root.join("invoice"), b"invoice\0\xffUSD").unwrap();
        let digest = openssl(&["dgst", hash, "-binary", "invoice"], root);
        assert!(digest.status.success());
        let signature = alg.sign_digest(&private, &digest.stdout).unwrap();
        fs::write(
            root.join("public.der"),
            alg.public_key_der(&private).unwrap(),
        )
        .unwrap();
        assert!(openssl(
            &[
                "pkey",
                "-pubin",
                "-inform",
                "DER",
                "-in",
                "public.der",
                "-out",
                "public.pem"
            ],
            root
        )
        .status
        .success());
        if alg == Algorithm::Secp256k1Sha256 {
            let parsed = k256::ecdsa::Signature::from_der(&signature).unwrap();
            assert_eq!(parsed, parsed.normalize_s());
        }
        fs::write(root.join("sig.der"), &signature).unwrap();
        let verify = || {
            openssl(
                &[
                    "dgst",
                    hash,
                    "-verify",
                    "public.pem",
                    "-signature",
                    "sig.der",
                    "invoice",
                ],
                root,
            )
            .status
            .success()
        };
        assert!(verify());
        fs::write(root.join("invoice"), &digest.stdout).unwrap();
        assert!(
            !verify(),
            "digest must not be hashed again by the signing operation"
        );
        fs::write(root.join("invoice"), b"changed invoice").unwrap();
        assert!(!verify());
        assert!(alg.sign_digest(&private, &digest.stdout[1..]).is_err());
        assert!(alg.sign_digest(&private, &[0; 64]).is_err());
        assert!(alg.sign_digest(&vec![0; width], &digest.stdout).is_err());
        assert!(alg.sign_digest(&private[1..], &digest.stdout).is_err());
    }
}
