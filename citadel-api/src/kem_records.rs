//! Opt-in tenant records using the local X-Wing service and the Citadel key hierarchy.
use super::*;
use citadel_envelope::{record_aead, Aad, Context};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
};
use x_wing::kem::Encapsulate;
use zeroize::Zeroizing;

const FORMAT: &str = "citadel-record-xwing-v2";
const CT: usize = 1120;
const NONCE: usize = 12;
const KEY: usize = 32;
const TAG: usize = 16;
const MAX_TEXT: usize = 512 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    domain: String,
    key_id: String,
    version: String,
    socket: PathBuf,
}

#[derive(Default)]
pub(super) struct Bindings(HashMap<String, Binding>);

fn canonical_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Bindings {
    pub(super) fn configured() -> Result<Self, &'static str> {
        let Some(path) = std::env::var_os("CITADEL_KEM_BINDINGS") else {
            return Ok(Self::default());
        };
        // Check from the filesystem root down before opening the manifest. This
        // prevents a workload from redirecting an operator's mapping on restart.
        let path = PathBuf::from(path);
        let mut current = PathBuf::from("/");
        if !path.is_absolute() || path.file_name().is_none() {
            return Err("expected absolute manifest path");
        }
        for part in path.components().skip(1) {
            let std::path::Component::Normal(name) = part else {
                return Err("invalid manifest path");
            };
            current.push(name);
            let meta =
                std::fs::symlink_metadata(&current).map_err(|_| "unreadable manifest path")?;
            let mode = meta.permissions().mode();
            if meta.uid() != 0
                || if current == path {
                    !meta.is_file() || mode & 0o022 != 0
                } else {
                    !meta.is_dir() || (mode & 0o022 != 0 && mode & 0o1000 == 0)
                }
            {
                return Err("manifest path must be operator-controlled");
            }
        }
        let file = std::fs::File::open(path).map_err(|_| "unreadable bindings")?;
        let rows: Vec<Binding> =
            serde_json::from_reader(file).map_err(|_| "invalid binding JSON")?;
        if rows.is_empty() {
            return Err("empty bindings");
        }
        let mut versions = HashSet::new();
        let mut bindings = HashMap::new();
        for row in rows {
            if !canonical_hex(&row.domain, 32)
                || !canonical_hex(&row.key_id, 32)
                || !row
                    .version
                    .strip_prefix("xwing-")
                    .is_some_and(|h| canonical_hex(h, 64))
                || !row.socket.is_absolute()
                || !versions.insert(row.version.clone())
                || bindings.insert(row.key_id.clone(), row).is_some()
            {
                return Err("invalid or duplicate KEM binding");
            }
        }
        Ok(Self(bindings))
    }
    pub(super) fn enabled(&self) -> bool {
        !self.0.is_empty()
    }
}

type Fail = StatusCode;
const INVALID: Fail = StatusCode::BAD_REQUEST;
const OFFLINE: Fail = StatusCode::SERVICE_UNAVAILABLE;

impl Binding {
    async fn request(
        &self,
        op: &str,
        body: Vec<u8>,
        size: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Fail> {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let sock = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|_| OFFLINE)?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(sock))
                .await
                .map_err(|_| OFFLINE)?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = hyper::Request::builder()
                .method(if body.is_empty() { "GET" } else { "POST" })
                .uri(format!("/v1/kem/{}/{op}", self.version))
                .header("host", "localhost")
                .body(Full::new(Bytes::from(body)))
                .map_err(|_| OFFLINE)?;
            let response = sender.send_request(req).await.map_err(|_| OFFLINE)?;
            if response.status() != StatusCode::OK {
                return Err(OFFLINE);
            }
            let raw = Limited::new(response.into_body(), size)
                .collect()
                .await
                .map_err(|_| OFFLINE)?
                .to_bytes();
            if raw.len() != size {
                return Err(OFFLINE);
            }
            Ok(Zeroizing::new(raw.to_vec()))
        })
        .await
        .map_err(|_| OFFLINE)?
    }

    fn aad(&self, record: &str, aad: &str, context: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        for field in [
            FORMAT,
            &self.domain,
            &self.key_id,
            &self.version,
            record,
            aad,
            context,
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        hash.finalize().into()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    format: String,
    provider_version: String,
    protected_key: EncryptedBlob,
    payload_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Read {
    blob: Record,
    aad: String,
    context: String,
}

async fn binding<'a>(
    state: &'a Shared,
    auth: &AuthContext,
    id: &str,
    op: Operation,
) -> Result<&'a Binding, Fail> {
    if !canonical_hex(id, 32) {
        return Err(INVALID);
    }
    let key = KeyId::new(id);
    let resolved = authorize_domain_access(state, auth, op, Some(&key))
        .await
        .map_err(|r| r.status())?;
    // Global administrators bypass domain filtering in authorize_domain_access.
    let domain = match resolved {
        Some(d) => d,
        None => state
            .keystore
            .resolve_domain_for_key(&key)
            .await
            .map_err(|_| INVALID)?,
    };
    state
        .kem_bindings
        .0
        .get(id)
        .filter(|b| b.domain == domain.as_str())
        .ok_or(StatusCode::FORBIDDEN)
}

fn failure(status: Fail) -> Response {
    (
        status,
        Json(ApiError {
            error: "operation failed".into(),
            request_id: Some(new_request_id()),
        }),
    )
        .into_response()
}

pub(super) async fn encrypt(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((id, record)): Path<(String, String)>,
    Json(req): Json<EncryptReq>,
) -> Response {
    match write(&state, &auth, &id, &record, req).await {
        Ok(blob) => Json(blob).into_response(),
        Err(e) => failure(e),
    }
}

async fn write(
    state: &Shared,
    auth: &AuthContext,
    id: &str,
    record: &str,
    req: EncryptReq,
) -> Result<Record, Fail> {
    if req.plaintext.len() > MAX_TEXT || req.aad.len() + req.context.len() > 65536 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let b = binding(state, auth, id, Operation::Encrypt).await?;
    let cap = state
        .enforcer
        .read()
        .await
        .authorize_encrypt(id, Some(&b.domain), None)
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let associated = b.aad(record, &req.aad, &req.context);
    let pk = b.request("public-key", Vec::new(), 1216).await?;
    if format!("xwing-{:x}", Sha256::digest(&*pk)) != b.version {
        return Err(OFFLINE);
    }
    let public = x_wing::EncapsulationKey::try_from(pk.as_slice()).map_err(|_| OFFLINE)?;
    let (ct, mut secret) = public.encapsulate();
    let mut dek = Zeroizing::new([0; KEY]);
    getrandom::getrandom(&mut *dek).map_err(|_| OFFLINE)?;
    let wrapped = record_aead::seal(secret.as_ref(), &dek[..], &associated).map_err(|_| OFFLINE);
    secret.zeroize();
    let mut packet = ct.to_vec();
    packet.extend_from_slice(&wrapped?);
    let payload =
        record_aead::seal(&dek, req.plaintext.as_bytes(), &associated).map_err(|_| OFFLINE)?;
    let protected_key = state
        .keystore
        .encrypt_authorized_for(
            &cap,
            &packet,
            &Aad::raw(&associated),
            &Context::raw(req.context.as_bytes()),
            CiphertextPurpose::ProviderRecordV2(record),
        )
        .await
        .map_err(|_| INVALID)?;
    Ok(Record {
        format: FORMAT.into(),
        provider_version: b.version.clone(),
        protected_key,
        payload_hex: hex::encode(payload),
    })
}

pub(super) async fn decrypt(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(record): Path<String>,
    body: Bytes,
) -> Response {
    let deadline = tokio::time::Instant::now() + DECRYPT_FLOOR;
    let result = match serde_json::from_slice(&body) {
        Ok(req) => read(&state, &auth, &record, req).await,
        Err(_) => Err(INVALID),
    };
    state.timing_dummy.burn();
    tokio::time::sleep_until(deadline).await;
    match result {
        Ok(plain) => Json(serde_json::json!({"plaintext":plain})).into_response(),
        Err(status) => failure(status),
    }
}

async fn read(state: &Shared, auth: &AuthContext, record: &str, req: Read) -> Result<String, Fail> {
    let blob = req.blob;
    let b = binding(state, auth, &blob.protected_key.key_id, Operation::Decrypt).await?;
    if blob.format != FORMAT
        || blob.provider_version != b.version
        || blob.payload_hex.len() > 2 * (MAX_TEXT + NONCE + TAG)
    {
        return Err(INVALID);
    }
    let associated = b.aad(record, &req.aad, &req.context);
    let cap = state
        .enforcer
        .read()
        .await
        .authorize_decrypt(&b.key_id, Some(&b.domain))
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let packet = state
        .keystore
        .decrypt_authorized_for(
            &cap,
            &blob.protected_key,
            &Aad::raw(&associated),
            &Context::raw(req.context.as_bytes()),
            CiphertextPurpose::ProviderRecordV2(record),
        )
        .await
        .map_err(|_| INVALID)?;
    if packet.len() != CT + NONCE + KEY + TAG {
        return Err(INVALID);
    }
    let secret = b.request("decapsulate", packet[..CT].to_vec(), KEY).await?;
    let dek = Zeroizing::new(
        record_aead::open(
            secret.as_slice().try_into().map_err(|_| INVALID)?,
            &packet[CT..],
            &associated,
        )
        .map_err(|_| INVALID)?,
    );
    let body = hex::decode(blob.payload_hex).map_err(|_| INVALID)?;
    let plain = record_aead::open(
        dek.as_slice().try_into().map_err(|_| INVALID)?,
        &body,
        &associated,
    )
    .map_err(|_| INVALID)?;
    String::from_utf8(plain).map_err(|_| INVALID)
}
