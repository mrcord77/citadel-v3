#![cfg(feature = "slh-signing")]
#[test]
fn pure_message_signing_on_a_bounded_stack() {
    let started = std::time::Instant::now();
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            use citadel_signer::slh;
            let private = slh::generate().unwrap();
            assert_eq!(private.len(), slh::PRIVATE_BYTES);
            let public = slh::public_key_der(&private).unwrap();
            assert_eq!(public.len(), 50);
            assert_eq!(slh::raw_public_key(&public).unwrap().len(), 32);
            let message = b"invoice\0USD\xff";
            let signature = slh::sign_message(&private, message).unwrap();
            assert_eq!(signature.len(), 7856);
            assert!(slh::verify_message(&public, message, &signature).unwrap());
            assert!(!slh::verify_message(&public, b"changed", &signature).unwrap());
            let mut changed = signature.clone();
            changed[0] ^= 1;
            assert!(!slh::verify_message(&public, message, &changed).unwrap());
            assert!(!slh::verify_message(&public, message, &signature[1..]).unwrap());
            assert!(slh::sign_message(&private, &vec![0; 65_537]).is_err());
            assert!(slh::public_key_der(&private[1..]).is_err());
        })
        .unwrap()
        .join()
        .unwrap();
    eprintln!(
        "SLH generate/sign/verify diagnostic duration {:?}; stack bound 8 MiB",
        started.elapsed()
    );
}
