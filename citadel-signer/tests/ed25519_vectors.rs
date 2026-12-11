//! Published RFC 8032 vectors and independent OpenSSL verification.
#![cfg(feature = "classical-signing")]
use citadel_signer::ed25519;

#[test]
fn rfc8032_pure_ed25519_vectors() {
    // RFC 8032 section 7.1, TEST 1 and TEST 2. These seeds are public test data.
    for (seed, public, message, expected) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f\
             b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ] {
        let seed = hex::decode(seed).unwrap();
        let signature = ed25519::sign_message(&seed, &hex::decode(message).unwrap()).unwrap();
        // Compare full bytes, including the empty-message vector.
        assert_eq!(hex::encode(signature), expected);
        let der = ed25519::public_key_der(&seed).unwrap();
        assert_eq!(hex::encode(ed25519::raw_public_key(&der).unwrap()), public);
        assert_eq!(der.len(), 44);
    }
}

#[test]
fn ed25519_input_and_public_encoding_boundaries() {
    let seed = [0x51; 32];
    assert!(ed25519::sign_message(&seed[..31], b"message").is_err());
    assert!(ed25519::sign_message(&seed, &vec![0x43; ed25519::MAX_MESSAGE_BYTES]).is_ok());
    assert!(ed25519::sign_message(&seed, &vec![0x43; ed25519::MAX_MESSAGE_BYTES + 1]).is_err());
    let mut der = ed25519::public_key_der(&seed).unwrap();
    assert!(ed25519::raw_public_key(&der[..der.len() - 1]).is_err());
    der[8] ^= 1; // Different algorithm OID.
    assert!(ed25519::raw_public_key(&der).is_err());
}

#[test]
#[ignore = "requires local OpenSSL executable"]
fn openssl_verifies_pure_ed25519_binary_message() {
    use std::{fs, process::Command};
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let seed = [0x51; 32];
    fs::write(
        root.join("public.der"),
        ed25519::public_key_der(&seed).unwrap(),
    )
    .unwrap();
    let message = b"invoice\0\xffUSD".as_slice();
    fs::write(root.join("invoice"), message).unwrap();
    fs::write(
        root.join("signature"),
        ed25519::sign_message(&seed, message).unwrap(),
    )
    .unwrap();
    let verify = || {
        Command::new("openssl")
            .args([
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                "public.der",
                "-keyform",
                "DER",
                "-sigfile",
                "signature",
                "-rawin",
                "-in",
                "invoice",
            ])
            .current_dir(root)
            .output()
            .unwrap()
    };
    let result = verify();
    assert!(
        result.status.success(),
        "message length {}: {}",
        message.len(),
        String::from_utf8_lossy(&result.stderr)
    );
    fs::write(root.join("invoice"), [message, b"x"].concat()).unwrap();
    assert!(!verify().status.success());
}
