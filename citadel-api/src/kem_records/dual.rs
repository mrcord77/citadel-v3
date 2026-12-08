use super::*;
use citadel_envelope::hqc_record::Transcript;

extern "C" {
    fn hqc_kem_encaps(secret: *mut u8, ciphertext: *mut u8, public: *const u8) -> i8;
}

async fn public(
    socket: &std::path::Path,
    version: &str,
    prefix: &str,
    size: usize,
) -> Result<Zeroizing<Vec<u8>>, Fail> {
    let pk = provider_request(socket, version, "public-key", Vec::new(), size).await?;
    if format!("{prefix}-{:x}", Sha256::digest(&*pk)) != version {
        return Err(OFFLINE);
    }
    Ok(pk)
}

pub(super) async fn wrap(
    h: &Endpoint,
    xpk: &[u8],
    packet: &mut Vec<u8>,
    xsecret: &[u8; 32],
    dek: &[u8; 32],
    aad: &[u8],
) -> Result<Vec<u8>, Fail> {
    let pk = public(&h.socket, &h.version, "hqc-1-v5.1", 2241).await?;
    let hp: &[u8; 2241] = pk.as_slice().try_into().map_err(|_| OFFLINE)?;
    // Run the public-key reference implementation outside Tokio's async workers.
    let (hc, hs) = tokio::task::spawn_blocking({
        let hp = *hp;
        move || {
            let mut hc = [0; 4433];
            let mut hs = Zeroizing::new([0; 32]);
            // SAFETY: all buffers have the pinned HQC-1 v5.1 lengths, are disjoint,
            // and stay live for this synchronous call. The library retains no pointers.
            let status = unsafe { hqc_kem_encaps(hs.as_mut_ptr(), hc.as_mut_ptr(), hp.as_ptr()) };
            if status != 0 {
                return Err(OFFLINE);
            }
            Ok((hc, hs))
        }
    })
    .await
    .map_err(|_| OFFLINE)??;
    let t = Transcript {
        xwing_ciphertext: packet.as_slice().try_into().map_err(|_| INVALID)?,
        hqc_ciphertext: &hc,
        xwing_public_key: xpk.try_into().map_err(|_| OFFLINE)?,
        hqc_public_key: hp,
    };
    let wrapped = t.wrap(xsecret, &hs, dek, aad).map_err(|_| OFFLINE)?;
    packet.extend_from_slice(&hc);
    Ok(wrapped)
}

pub(super) async fn unwrap(
    b: &Binding,
    h: &Endpoint,
    packet: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Fail> {
    if packet.len() != CT + 4433 + NONCE + KEY + TAG {
        return Err(INVALID);
    }
    let (xc, rest) = packet.split_at(CT);
    let (hc, wrapped) = rest.split_at(4433);
    let (xp, hp) = tokio::try_join!(
        public(&b.socket, &b.version, "xwing", 1216),
        public(&h.socket, &h.version, "hqc-1-v5.1", 2241)
    )?;
    let (xs, hs) = tokio::try_join!(
        b.request("decapsulate", xc.to_vec(), 32),
        provider_request(&h.socket, &h.version, "decapsulate", hc.to_vec(), 32)
    )?;
    let t = Transcript {
        xwing_ciphertext: xc.try_into().map_err(|_| INVALID)?,
        hqc_ciphertext: hc.try_into().map_err(|_| INVALID)?,
        xwing_public_key: xp.as_slice().try_into().map_err(|_| OFFLINE)?,
        hqc_public_key: hp.as_slice().try_into().map_err(|_| OFFLINE)?,
    };
    let key = t
        .unwrap(
            xs.as_slice().try_into().map_err(|_| OFFLINE)?,
            hs.as_slice().try_into().map_err(|_| OFFLINE)?,
            wrapped,
            aad,
        )
        .map_err(|_| INVALID)?;
    Ok(Zeroizing::new(key.to_vec()))
}
