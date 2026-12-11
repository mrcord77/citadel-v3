//! Paired local cost diagnostic, not a side-channel or production capacity test.
use citadel_signer::dsa::Algorithm;
use std::{hint::black_box, time::Instant};
fn measure(f: impl FnOnce() -> Vec<u8>) -> (u128, Vec<u8>) {
    let start = Instant::now();
    let result = f();
    (start.elapsed().as_nanos(), result)
}
fn main() {
    println!("algorithm,control,iteration,order,unchecked_ns,checked_ns,signature_bytes");
    for algorithm in [Algorithm::MlDsa65, Algorithm::MlDsa87] {
        for control in ["AA", "checked"] {
            for i in 0..128 {
                let seed = [(i % 8 + 1) as u8; 32];
                let public = algorithm.verifying_key_from_seed(&seed).unwrap();
                let message = format!("public invoice 317 USD 24.19 {i}");
                let unchecked = || {
                    algorithm
                        .sign_message(black_box(&seed), black_box(message.as_bytes()))
                        .unwrap()
                };
                let checked = || {
                    if control == "AA" {
                        unchecked()
                    } else {
                        algorithm
                            .sign_message_checked(
                                black_box(&seed),
                                black_box(message.as_bytes()),
                                black_box(&public),
                            )
                            .unwrap()
                    }
                };
                let ((before, a), (after, b)) = if i % 2 == 0 {
                    (measure(unchecked), measure(checked))
                } else {
                    let right = measure(checked);
                    let left = measure(unchecked);
                    (left, right)
                };
                assert_eq!(a, b);
                assert!(algorithm
                    .verify_message(&public, message.as_bytes(), &a)
                    .unwrap());
                println!(
                    "{},{control},{i},{},{before},{after},{}",
                    algorithm.id(),
                    if i % 2 == 0 {
                        "unchecked-first"
                    } else {
                        "checked-first"
                    },
                    a.len()
                );
            }
        }
    }
}
