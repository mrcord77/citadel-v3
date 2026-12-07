// Standalone interoperability client. All KEM and AEAD operations use RustCrypto.
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use std::{env, fs, path::Path};
use x_wing::kem::{Encapsulate, TryKeyInit};

fn main() {
    let args: Vec<_> = env::args().collect();
    let dir = Path::new(&args[2]);
    let message = b"Citadel independent sender\0\xff";
    // Each encapsulation produces a fresh one-message key.
    let nonce = Nonce::from_slice(b"one message!");
    if args[1] == "open" {
        let secret = fs::read(dir.join("recipient-secret")).unwrap();
        assert_eq!(secret, fs::read(dir.join("sender-secret")).unwrap());
        let cipher = Aes256Gcm::new_from_slice(&secret).unwrap();
        let record = fs::read(dir.join("record")).unwrap();
        assert_eq!(cipher.decrypt(nonce, record.as_slice()).unwrap(), message);
        return;
    }
    let public = fs::read(dir.join("public")).unwrap();
    macro_rules! encapsulate {
        ($key:ty) => {{
            let key = <$key>::new_from_slice(&public).unwrap();
            let (ct, ss) = key.encapsulate();
            (ct.to_vec(), ss.to_vec())
        }};
    }
    let (ct, ss) = match args[1].as_str() {
        "xwing" => encapsulate!(x_wing::EncapsulationKey),
        "ml-kem-768" => encapsulate!(ml_kem::EncapsulationKey768),
        "ml-kem-1024" => encapsulate!(ml_kem::EncapsulationKey1024),
        _ => panic!("unknown algorithm"),
    };
    let cipher = Aes256Gcm::new_from_slice(&ss).unwrap();
    fs::write(
        dir.join("record"),
        cipher.encrypt(nonce, message.as_ref()).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("ciphertext"), ct).unwrap();
    fs::write(dir.join("sender-secret"), ss).unwrap();
}
