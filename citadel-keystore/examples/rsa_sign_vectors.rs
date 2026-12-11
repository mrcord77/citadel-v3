//! Run the native RSA prehash signer against public CAVP test keys.
use citadel_keystore::keystore::rsa_sign::Algorithm;
use sha2::{Digest, Sha256};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../tests/fixtures/rsa3072-sha256-cavp.json"))
            .expect("public test vectors");
    let mut results = Vec::new();
    for vector in vectors {
        let algorithm = match vector["profile"].as_str().unwrap() {
            "pkcs1" => Algorithm::Pkcs13072Sha256,
            "pss" => Algorithm::Pss3072Sha256,
            _ => panic!("unknown public fixture profile"),
        };
        let private = hex::decode(vector["pkcs8_hex"].as_str().unwrap()).unwrap();
        let message = hex::decode(vector["message_hex"].as_str().unwrap()).unwrap();
        let signature = algorithm
            .sign_digest(
                &private,
                &Sha256::digest(&message),
                vector["public_der_hex"].as_str().unwrap(),
            )
            .await
            .expect("sign public fixture");
        results.push(serde_json::json!({"algorithm":algorithm.id(),"message_hex":vector["message_hex"],"signature_hex":hex::encode(signature),"expected_signature_hex":vector["signature_hex"],"public_der_hex":vector["public_der_hex"]}));
    }
    println!("{}", serde_json::to_string_pretty(&results).unwrap());
}
