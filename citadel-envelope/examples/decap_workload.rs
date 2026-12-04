// SPDX-License-Identifier: AGPL-3.0-or-later
//! Aggregate elapsed time for a fixed public workload. Prints no per-key measurements.
use citadel_envelope::{HybridX25519MlKem768Provider as Provider, KemProvider};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    let mut cases = Vec::new();
    for i in 1..=8u8 {
        let (pk, sk) = Provider::kat_hybrid_keygen([i; 32], [i + 16; 32], [i + 32; 32]);
        let (expected, ct) = Provider::kat_hybrid_encapsulate(&pk, [i + 48; 32], [i + 64; 32])
            .expect("public fixture encapsulation");
        assert_eq!(*Provider::decapsulate(&sk, &ct).unwrap(), *expected);
        cases.push((sk, ct));
    }
    let batch = || {
        for (sk, ct) in &cases {
            black_box(Provider::decapsulate(black_box(sk), black_box(ct)).unwrap());
        }
    };
    for _ in 0..8 {
        batch();
    }
    let start = Instant::now();
    for _ in 0..64 {
        batch();
    }
    println!("{}", start.elapsed().as_nanos());
}
