// Standalone interoperability client. All KEM and AEAD operations use RustCrypto.
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use std::{env, fs, path::Path};
use x_wing::kem::{Decapsulator, Encapsulate, KeyExport, TryKeyInit};

fn main() {
    let args: Vec<_> = env::args().collect();
    let dir = Path::new(&args[2]);
    if args[1] == "customer-public" {
        // Input is the customer's raw seed; this path does not invoke the provider.
        let seed = fs::read(dir.join("raw-seed")).unwrap();
        let public = match args[3].as_str() {
            "xwing" => {
                let key =
                    x_wing::DecapsulationKey::from(<[u8; 32]>::try_from(seed.as_slice()).unwrap());
                key.encapsulation_key().to_bytes().to_vec()
            }
            "ml-kem-768" => {
                let seed: [u8; 64] = seed.try_into().unwrap();
                ml_kem::DecapsulationKey768::from_seed(seed.into())
                    .encapsulation_key()
                    .to_bytes()
                    .to_vec()
            }
            "ml-kem-1024" => {
                let seed: [u8; 64] = seed.try_into().unwrap();
                ml_kem::DecapsulationKey1024::from_seed(seed.into())
                    .encapsulation_key()
                    .to_bytes()
                    .to_vec()
            }
            _ => panic!("unknown customer algorithm"),
        };
        fs::write(dir.join("public"), public).unwrap();
        return;
    }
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
