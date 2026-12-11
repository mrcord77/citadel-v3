//! Opt-in SLH software operations: two admitted jobs, no queue, explicit stack.
use super::*;
#[cfg(feature = "slh-signing")]
pub const CAPACITY: &str = "SLH software capacity unavailable";
#[cfg(feature = "slh-signing")]
#[cfg(test)]
pub(super) static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[cfg(feature = "slh-signing")]
static JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

#[cfg(feature = "slh-signing")]
async fn worker<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let permit = JOBS.try_acquire().map_err(|_| CAPACITY.to_owned())?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("citadel-slh".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let _permit = permit;
            let _ = tx.send(f());
        })
        .map_err(|_| "SLH software worker unavailable".to_owned())?;
    rx.await
        .map_err(|_| "SLH software worker failed".to_owned())?
}

pub(super) async fn material() -> Result<(String, Zeroizing<Vec<u8>>), KeystoreError> {
    #[cfg(feature = "slh-signing")]
    {
        worker(|| {
            let private = citadel_signer::slh::generate().map_err(|e| e.to_string())?;
            let public =
                citadel_signer::slh::public_key_der(&private).map_err(|e| e.to_string())?;
            Ok((hex::encode(public), private))
        })
        .await
        .map_err(KeystoreError::StorageError)
    }
    #[cfg(not(feature = "slh-signing"))]
    {
        Err(KeystoreError::StorageError(
            "SLH software feature unavailable".into(),
        ))
    }
}
pub(super) async fn sign(
    private: &[u8],
    message: &[u8],
    public_hex: &str,
) -> Result<Vec<u8>, SignError> {
    #[cfg(feature = "slh-signing")]
    {
        if private.len() != citadel_signer::slh::PRIVATE_BYTES
            || message.len() > citadel_signer::slh::MAX_MESSAGE_BYTES
        {
            return Err(SignError("incorrect SLH input length".into()));
        }
        let private = Zeroizing::new(private.to_vec());
        let message = message.to_vec();
        let public_hex = public_hex.to_owned();
        worker(move || {
            let public =
                citadel_signer::slh::public_key_der(&private).map_err(|e| e.to_string())?;
            if hex::encode(public) != public_hex {
                return Err("SLH key metadata mismatch".into());
            }
            citadel_signer::slh::sign_message(&private, &message).map_err(|e| e.to_string())
        })
        .await
        .map_err(SignError)
    }
    #[cfg(not(feature = "slh-signing"))]
    {
        let _ = (private, message, public_hex);
        Err(SignError("SLH software feature unavailable".into()))
    }
}

#[cfg(all(test, feature = "slh-signing"))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn capacity_remains_reserved_after_caller_cancellation() {
        #[cfg(feature = "slh-signing")]
        let _slh_test_guard = crate::keystore::slh_sign::TEST_LOCK.lock().await;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let first = tokio::spawn(worker(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(())
        }));
        started_rx.await.unwrap();
        let second = JOBS.try_acquire().unwrap();
        assert_eq!(worker(|| Ok(())).await.unwrap_err(), CAPACITY);
        first.abort();
        let _ = first.await;
        assert_eq!(JOBS.available_permits(), 0);
        assert_eq!(worker(|| Ok(())).await.unwrap_err(), CAPACITY);
        release_tx.send(()).unwrap();
        for _ in 0..1000 {
            if JOBS.available_permits() == 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        drop(second);
        assert_eq!(JOBS.available_permits(), 2);
        worker(|| Ok(())).await.unwrap();
    }
}

#[cfg(all(test, not(feature = "slh-signing")))]
mod feature_off_tests {
    use super::*;
    #[tokio::test]
    async fn disabled_generation_does_not_fall_through_to_hybrid_material() {
        let ks = Keystore::with_master_key(
            Arc::new(crate::InMemoryBackend::new()),
            Arc::new(crate::InMemoryAuditSink::new()),
            [0x75; 32],
        );
        let mut parent = None;
        for kind in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting] {
            let id = ks.generate("parent", kind, None, parent).await.unwrap();
            ks.activate(&id).await.unwrap();
            parent = Some(id);
        }
        let error = ks
            .generate("disabled", KeyType::SlhDsaSha2128s, None, parent)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "storage error: SLH software feature unavailable"
        );
        assert_eq!(ks.list_keys().await.unwrap().len(), 3);
    }
}
