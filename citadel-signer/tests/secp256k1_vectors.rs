//! Published bitcoinjs signature fixtures, copied without generating expected values here.
#![cfg(feature = "classical-signing")]
use citadel_signer::classical::Algorithm;
use k256::ecdsa::signature::hazmat::PrehashVerifier;

#[test]
fn published_secp256k1_signatures_and_deterministic_signing() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/secp256k1-bitcoinjs.json")).unwrap();
    let alg = Algorithm::Secp256k1Sha256;
    for case in fixtures["cases"].as_array().unwrap() {
        let scalar = format!("{:0>64}", case["d"].as_str().unwrap());
        let private = hex::decode(scalar).unwrap();
        let digest = hex::decode(case["sha256"].as_str().unwrap()).unwrap();
        let r = format!("{:0>64}", case["signature"]["r"].as_str().unwrap());
        let s = format!("{:0>64}", case["signature"]["s"].as_str().unwrap());
        let expected = k256::ecdsa::Signature::from_slice(&hex::decode(r + s.as_str()).unwrap())
            .unwrap()
            .normalize_s();
        let key = k256::ecdsa::SigningKey::from_slice(&private).unwrap();
        key.verifying_key()
            .verify_prehash(&digest, &expected)
            .unwrap();
        let actual =
            k256::ecdsa::Signature::from_der(&alg.sign_digest(&private, &digest).unwrap()).unwrap();
        assert_eq!(
            actual, expected,
            "published deterministic signature differs"
        );
        assert_eq!(actual, actual.normalize_s());
        let mut changed = digest.clone();
        changed[0] ^= 1;
        assert!(key
            .verifying_key()
            .verify_prehash(&changed, &actual)
            .is_err());
        let der = alg.public_key_der(&private).unwrap();
        assert!(alg.valid_public_der(&der));
        assert!(!Algorithm::P256Sha256.valid_public_der(&der));
        let p256 = Algorithm::P256Sha256.public_key_der(&[0x37; 32]).unwrap();
        assert!(!alg.valid_public_der(&p256));
    }
}
