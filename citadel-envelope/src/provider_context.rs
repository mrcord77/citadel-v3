//! Authenticated context for the experimental dual-provider record format.
use sha2::Digest;

/// Authenticated context shared by the dual-record writer and offline inspector.
pub fn record_aad(
    domain: &str,
    key: &str,
    xwing_version: &str,
    hqc_version: &str,
    record: &str,
    aad: &str,
    context: &str,
) -> [u8; 32] {
    let mut hash = sha2::Sha256::new();
    for field in [
        "citadel-record-xwing-hqc1-v51-exp01",
        domain,
        key,
        xwing_version,
        record,
        aad,
        context,
        hqc_version,
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.finalize().into()
}
