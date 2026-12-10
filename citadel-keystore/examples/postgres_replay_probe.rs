//! Functional probe for an explicitly provisioned disposable PostgreSQL database.
use citadel_keystore::{postgres_replay::PostgresReplayStore, replay_store::ReplayStore};
use std::io::Write;
use std::sync::{Arc, Barrier};
use std::time::Duration;

fn deadline_probe(store: PostgresReplayStore) -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(store);
    println!("READY_PAUSE");
    std::io::stdout().flush()?;
    std::io::stdin().read_line(&mut String::new())?;
    let start = std::time::Instant::now();
    let barrier = Arc::new(Barrier::new(12));
    let (responses, observed) = std::thread::scope(|scope| {
        let threads: Vec<_> = (0u8..12)
            .map(|index| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    store
                        .claim_owned(&[index + 80; 32], Duration::from_secs(60))
                        .map(|claim| claim.is_some())
                        .map_err(|error| error.to_string())
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        let observed = store.active_workers();
        let responses: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        (responses, observed)
    });
    assert!(responses.iter().all(|response| response.is_err()));
    let capacity = responses
        .iter()
        .filter(|response| {
            response
                .as_ref()
                .is_err_and(|error| error.contains("capacity"))
        })
        .count();
    assert!(capacity >= 4 && observed <= 8);
    assert!(start.elapsed() < Duration::from_secs(10));
    println!(
        "PASS deadline_seconds={:.3} peak_observed_workers={} capacity_denials={}",
        start.elapsed().as_secs_f64(),
        observed,
        capacity
    );
    println!("READY_RESUME");
    std::io::stdout().flush()?;
    std::io::stdin().read_line(&mut String::new())?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while store.active_workers() > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(store.active_workers(), 0);
    let mut retained = 0;
    for index in 0u8..12 {
        if store
            .claim_owned(&[index + 80; 32], Duration::from_secs(60))?
            .is_none()
        {
            retained += 1;
        }
    }
    println!("PASS late_claims_retained={} workers_reclaimed=0", retained);
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let connection = std::env::var("CITADEL_POSTGRES_URL")?;
    let namespace = std::env::var("CITADEL_POSTGRES_REPLAY_NAMESPACE")?;
    let first = PostgresReplayStore::new(&connection, &namespace)?;
    if std::env::args().any(|arg| arg == "--deadline") {
        return deadline_probe(first);
    }
    let second = PostgresReplayStore::new(&connection, &namespace)?;
    let key = [37; 32];
    let old = first
        .claim_owned(&key, Duration::from_millis(10))?
        .expect("initial claim");
    std::thread::sleep(Duration::from_millis(40));
    let new = second
        .claim_owned(&key, Duration::from_secs(60))?
        .expect("claim after expiry");
    first.release_owned(&key, &old)?;
    assert!(first.claim_owned(&key, Duration::from_secs(60))?.is_none());
    println!("PASS expired owner cannot release newer claim");
    assert!(first.release(&key).is_err());
    assert!(first.claim_owned(&key, Duration::from_secs(60))?.is_none());
    println!("PASS unowned release cannot delete a claim");
    second.release_owned(&key, &new)?;
    assert!(first.claim_owned(&key, Duration::from_secs(60))?.is_some());
    println!("PASS current owner can release failed operation");
    let separate_namespace = namespace + "-separate";
    PostgresReplayStore::initialize(&connection, &separate_namespace)?;
    let separate = PostgresReplayStore::new(&connection, &separate_namespace)?;
    assert!(separate
        .claim_owned(&key, Duration::from_secs(60))?
        .is_some());
    println!("PASS namespaces isolate identical replay digests");
    assert!(first.claim_owned(&key, Duration::ZERO).is_err());
    assert!(first
        .claim_owned(&key[..31], Duration::from_secs(1))
        .is_err());
    assert!(first
        .claim_owned(&key, Duration::from_secs(86400 * 31))
        .is_err());
    assert!(PostgresReplayStore::new(&connection, "").is_err());
    assert!(PostgresReplayStore::new("host=192.0.2.1 user=example", "example").is_err());
    println!("PASS malformed and unsupported configurations reject before claiming");
    println!("PASS synchronous adapter executes inside Tokio without nested runtime panic");
    Ok(())
}
