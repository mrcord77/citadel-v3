//! Opt-in tenant records using the local X-Wing service and the Citadel key hierarchy.
use super::*;
use citadel_envelope::{record_aead, Aad, Context};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};
use x_wing::kem::Encapsulate;
use zeroize::Zeroizing;

const FORMAT: &str = "citadel-record-xwing-v2";
const DUAL_FORMAT: &str = "citadel-record-xwing-hqc1-v51-exp01";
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
    hqc: Option<Endpoint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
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
    pub(super) fn parse(raw: Option<&[u8]>) -> Result<Self, &'static str> {
        let Some(bytes) = raw else {
            return Ok(Self::default());
        };
        let rows: Vec<Binding> =
            serde_json::from_slice(bytes).map_err(|_| "invalid binding JSON")?;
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
                || row.hqc.as_ref().is_some_and(|h| {
                    !cfg!(feature = "hqc-records")
                        || !h.socket.is_absolute()
                        || h.socket == row.socket
                        || !h
                            .version
                            .strip_prefix("hqc-1-v5.1-")
                            .is_some_and(|v| canonical_hex(v, 64))
                        || !versions.insert(h.version.clone())
                })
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

pub(super) const MANIFESTS: [&str; 3] = [
    "CITADEL_KEM_BINDINGS",
    "CITADEL_KEK_BINDINGS",
    "CITADEL_KEK_PREVIOUS_BINDINGS",
];
pub(super) struct Proposal {
    raw: [Option<Vec<u8>>; 3],
    #[cfg_attr(
        not(all(feature = "hqc-records", not(feature = "fips"))),
        allow(dead_code)
    )]
    pub digest: String,
}

impl Proposal {
    pub fn load(store: &std::path::Path, migrate: bool) -> Result<Self, String> {
        use std::os::unix::ffi::OsStrExt;
        let mut raw = [None, None, None];
        let mut hash = Sha256::new();
        hash.update(b"citadel-custody-approval-v1");
        hash.update([migrate as u8]);
        let canonical = store.canonicalize().map_err(|e| e.to_string())?;
        let path = canonical.as_os_str().as_bytes();
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path);
        for (i, name) in MANIFESTS.iter().enumerate() {
            let file = std::env::var_os(name);
            if let Some(file) = file {
                if i == 2 && !migrate {
                    return Err("previous binding is for offline migration only".into());
                }
                let path = PathBuf::from(file);
                super::custody_approval::trusted_path(&path, false)
                    .map_err(|e| format!("invalid {}: {e}", MANIFESTS[i]))?;
                let bytes = std::fs::read(path).map_err(|e| format!("read manifest: {e}"))?;
                hash.update([1]);
                hash.update((bytes.len() as u64).to_be_bytes());
                hash.update(&bytes);
                raw[i] = Some(bytes);
            } else {
                hash.update([0]);
            }
        }
        Ok(Self {
            raw,
            digest: format!("{:x}", hash.finalize()),
        })
    }
    pub fn bindings(&self, index: usize) -> Result<Bindings, &'static str> {
        Bindings::parse(self.raw[index].as_deref())
    }
    #[cfg(all(feature = "hqc-records", not(feature = "fips")))]
    pub fn display(&self) -> Result<serde_json::Value, String> {
        let mut view = serde_json::Map::new();
        for (i, name) in MANIFESTS.iter().enumerate() {
            self.bindings(i)?;
            view.insert(
                name.to_string(),
                match &self.raw[i] {
                    Some(bytes) => serde_json::from_slice(bytes).map_err(|e| e.to_string())?,
                    None => serde_json::Value::Null,
                },
            );
        }
        Ok(serde_json::json!({"manifests":view,"sha256":self.digest}))
    }
}

type Fail = StatusCode;
const INVALID: Fail = StatusCode::BAD_REQUEST;
const OFFLINE: Fail = StatusCode::SERVICE_UNAVAILABLE;

async fn provider_request(
    socket: &std::path::Path,
    version: &str,
    op: &str,
    body: Vec<u8>,
    size: usize,
) -> Result<Zeroizing<Vec<u8>>, Fail> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let sock = tokio::net::UnixStream::connect(socket)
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
            .uri(format!("/v1/kem/{version}/{op}"))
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

impl Binding {
    async fn request(
        &self,
        op: &str,
        body: Vec<u8>,
        size: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Fail> {
        provider_request(&self.socket, &self.version, op, body, size).await
    }
    #[cfg(feature = "hqc-records")]
    fn live_aad(&self, version: u32, parent: &KeyId, parent_version: u32) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"citadel-live-parent-xwing-hqc1-v51-exp01");
        hash.update(self.aad(
            parent.as_str(),
            &version.to_string(),
            &parent_version.to_string(),
        ));
        hash.finalize().into()
    }
    fn format(&self) -> &'static str {
        if self.hqc.is_some() {
            DUAL_FORMAT
        } else {
            FORMAT
        }
    }
    fn purpose<'a>(&self, record: &'a str) -> CiphertextPurpose<'a> {
        if self.hqc.is_some() {
            CiphertextPurpose::DualProviderRecord(record)
        } else {
            CiphertextPurpose::ProviderRecordV2(record)
        }
    }
    fn aad(&self, record: &str, aad: &str, context: &str) -> [u8; 32] {
        if let Some(h) = &self.hqc {
            return citadel_envelope::provider_context::record_aad(
                &self.domain,
                &self.key_id,
                &self.version,
                &h.version,
                record,
                aad,
                context,
            );
        }
        let mut hash = Sha256::new();
        for field in [
            self.format(),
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    #[serde(skip)]
    release_hashes: Option<(String, Option<String>)>,
    format: String,
    provider_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hqc_version: Option<String>,
    protected_key: EncryptedBlob,
    payload_hex: String,
}

impl Record {
    fn write_response(self) -> Response {
        let hashes = self.release_hashes.clone();
        let mut response = Json(self).into_response();
        if let Some((x, h)) = hashes {
            response.headers_mut().insert(
                "citadel-xwing-ciphertext-sha256",
                x.parse().expect("hex header"),
            );
            if let Some(h) = h {
                response.headers_mut().insert(
                    "citadel-hqc-ciphertext-sha256",
                    h.parse().expect("hex header"),
                );
            }
        }
        response
    }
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

// Resolve audit labels through the trusted manifest. Avoid logging record content or bearer tokens.
fn audit(state: &Shared, auth: &AuthContext, operation: &str, key: &str, status: StatusCode) {
    let binding = state.kem_bindings.0.get(key);
    tracing::info!(target:"citadel_api::record_audit",credential_id=%auth.key_id,operation,
        logical_key=binding.map(|b|b.key_id.as_str()),domain=binding.map(|b|b.domain.as_str()),
        hqc_version=binding.and_then(|b|b.hqc.as_ref()).map(|h|h.version.as_str()),provider_version=binding.map(|b|b.version.as_str()),status=status.as_u16(),"tenant record operation");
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
    let result = write(&state, &auth, &id, &record, req).await;
    audit(
        &state,
        &auth,
        "write",
        &id,
        result.as_ref().err().copied().unwrap_or(StatusCode::OK),
    );
    match result {
        Ok(blob) => blob.write_response(),
        Err(e) => failure(e),
    }
}

async fn seal_payload(
    b: &Binding,
    plaintext: &[u8],
    associated: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Fail> {
    let pk = b.request("public-key", Vec::new(), 1216).await?;
    if format!("xwing-{:x}", Sha256::digest(&*pk)) != b.version {
        return Err(OFFLINE);
    }
    let public = x_wing::EncapsulationKey::try_from(pk.as_slice()).map_err(|_| OFFLINE)?;
    let mut dek = Zeroizing::new([0; KEY]);
    getrandom::getrandom(&mut *dek).map_err(|_| OFFLINE)?;
    let (ct, mut secret) = public.encapsulate();
    let mut packet = ct.to_vec();
    let wrapped = if let Some(h) = &b.hqc {
        #[cfg(feature = "hqc-records")]
        {
            dual::wrap(h, &pk, &mut packet, secret.as_ref(), &dek, associated).await
        }
        #[cfg(not(feature = "hqc-records"))]
        {
            let _ = h;
            Err(OFFLINE)
        }
    } else {
        record_aead::seal(secret.as_ref(), &dek[..], associated).map_err(|_| OFFLINE)
    };
    secret.zeroize();
    packet.extend_from_slice(&wrapped?);
    let payload = record_aead::seal(&dek, plaintext, associated).map_err(|_| OFFLINE)?;
    Ok((packet, payload))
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
    let (packet, payload) = seal_payload(b, req.plaintext.as_bytes(), &associated).await?;
    let protected_key = state
        .keystore
        .encrypt_authorized_for(
            &cap,
            &packet,
            &Aad::raw(&associated),
            &Context::raw(req.context.as_bytes()),
            b.purpose(record),
        )
        .await
        .map_err(|_| INVALID)?;
    let xwing = hex::encode(Sha256::digest(&packet[..CT]));
    let hqc = b
        .hqc
        .as_ref()
        .map(|_| hex::encode(Sha256::digest(&packet[CT..CT + 4433])));
    Ok(Record {
        release_hashes: Some((xwing, hqc)),
        format: b.format().into(),
        hqc_version: b.hqc.as_ref().map(|h| h.version.clone()),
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
        Ok(req) => {
            let req: Read = req;
            let key = req.blob.protected_key.key_id.clone();
            let result = read(&state, &auth, &record, req).await;
            audit(
                &state,
                &auth,
                "read",
                &key,
                result.as_ref().err().copied().unwrap_or(StatusCode::OK),
            );
            result
        }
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
    if blob.format != b.format()
        || blob.hqc_version.as_deref() != b.hqc.as_ref().map(|h| h.version.as_str())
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
            b.purpose(record),
        )
        .await
        .map_err(|_| INVALID)?;
    let dek = if let Some(h) = &b.hqc {
        #[cfg(feature = "hqc-records")]
        {
            dual::unwrap(b, h, &packet, &associated).await?
        }
        #[cfg(not(feature = "hqc-records"))]
        {
            let _ = h;
            return Err(INVALID);
        }
    } else {
        if packet.len() != CT + NONCE + KEY + TAG {
            return Err(INVALID);
        }
        let secret = b.request("decapsulate", packet[..CT].to_vec(), KEY).await?;
        Zeroizing::new(
            record_aead::open(
                secret.as_slice().try_into().map_err(|_| INVALID)?,
                &packet[CT..],
                &associated,
            )
            .map_err(|_| INVALID)?,
        )
    };
    let body = hex::decode(blob.payload_hex).map_err(|_| INVALID)?;
    let plain = record_aead::open(
        dek.as_slice().try_into().map_err(|_| INVALID)?,
        &body,
        &associated,
    )
    .map_err(|_| INVALID)?;
    String::from_utf8(plain).map_err(|_| INVALID)
}

#[derive(Deserialize)]
#[serde(try_from = "serde_json::Value")]
enum SourceRecord {
    Provider(Record),
    Legacy(EncryptedBlob),
}
impl TryFrom<serde_json::Value> for SourceRecord {
    type Error = serde_json::Error;
    fn try_from(raw: serde_json::Value) -> Result<Self, Self::Error> {
        if raw.get("format").is_some() {
            serde_json::from_value(raw).map(Self::Provider)
        } else {
            serde_json::from_value(raw).map(Self::Legacy)
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Migration {
    blob: SourceRecord,
    #[serde(default)]
    candidate: Option<Record>,
    aad: String,
    context: String,
    destination_key_id: String,
}

pub(super) async fn migrate(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(record): Path<String>,
    body: Bytes,
) -> Response {
    migration_response(state, auth, record, body, false).await
}

pub(super) async fn prepare_migration(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(record): Path<String>,
    body: Bytes,
) -> Response {
    migration_response(state, auth, record, body, true).await
}

async fn migration_response(
    state: Shared,
    auth: AuthContext,
    record: String,
    body: Bytes,
    prepare: bool,
) -> Response {
    let deadline = tokio::time::Instant::now() + DECRYPT_FLOOR;
    let result = match serde_json::from_slice(&body) {
        Ok(req) => {
            let req: Migration = req;
            let source = match &req.blob {
                SourceRecord::Provider(b) => b.protected_key.key_id.clone(),
                SourceRecord::Legacy(b) => b.key_id.clone(),
            };
            let destination = req.destination_key_id.clone();
            let result = convert(&state, &auth, &record, req, prepare).await;
            let status = result.as_ref().err().copied().unwrap_or(if prepare {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            });
            audit(
                &state,
                &auth,
                if prepare {
                    "prepare-source"
                } else {
                    "migrate-source"
                },
                &source,
                status,
            );
            audit(
                &state,
                &auth,
                if prepare {
                    "prepare-destination"
                } else {
                    "migrate-destination"
                },
                &destination,
                status,
            );
            result
        }
        Err(_) => Err(INVALID),
    };
    state.timing_dummy.burn();
    tokio::time::sleep_until(deadline).await;
    match result {
        Ok(blob) => {
            let mut response = blob.write_response();
            if prepare {
                *response.status_mut() = StatusCode::ACCEPTED;
            }
            response
        }
        Err(status) => failure(status),
    }
}

async fn convert(
    state: &Shared,
    auth: &AuthContext,
    record: &str,
    req: Migration,
    prepare: bool,
) -> Result<Record, Fail> {
    if !has_scope(&auth.scopes, &Scope::RecordRead) || !has_scope(&auth.scopes, &Scope::RecordWrite)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let dest = binding(state, auth, &req.destination_key_id, Operation::Encrypt).await?;
    let source = match &req.blob {
        SourceRecord::Provider(b) => &b.protected_key.key_id,
        SourceRecord::Legacy(b) => &b.key_id,
    };
    if dest.hqc.is_none()
        && state
            .kem_bindings
            .0
            .get(source)
            .is_some_and(|b| b.hqc.is_some())
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if !canonical_hex(source, 32) {
        return Err(INVALID);
    }
    let key = KeyId::new(source);
    authorize_domain_access(state, auth, Operation::Decrypt, Some(&key))
        .await
        .map_err(|r| r.status())?;
    let domain = state
        .keystore
        .resolve_domain_for_key(&key)
        .await
        .map_err(|_| INVALID)?;
    if domain.as_str() != dest.domain {
        return Err(StatusCode::FORBIDDEN);
    }
    let plain = Zeroizing::new(match req.blob {
        SourceRecord::Provider(blob) => {
            read(
                state,
                auth,
                record,
                Read {
                    blob,
                    aad: req.aad.clone(),
                    context: req.context.clone(),
                },
            )
            .await?
        }
        SourceRecord::Legacy(blob) => {
            let cap = state
                .enforcer
                .read()
                .await
                .authorize_decrypt(key.as_str(), Some(domain.as_str()))
                .map_err(|_| INVALID)?;
            let bytes = state
                .keystore
                .decrypt_authorized_for(
                    &cap,
                    &blob,
                    &Aad::raw(req.aad.as_bytes()),
                    &Context::raw(req.context.as_bytes()),
                    CiphertextPurpose::StoredRecordV1(record),
                )
                .await
                .map_err(|_| INVALID)?;
            String::from_utf8(bytes).map_err(|_| INVALID)?
        }
    });
    let replacement = if let Some(candidate) = req.candidate {
        if prepare || candidate.protected_key.key_id != req.destination_key_id {
            return Err(INVALID);
        }
        state
            .enforcer
            .read()
            .await
            .authorize_encrypt(&dest.key_id, Some(&dest.domain), None)
            .map_err(|_| StatusCode::FORBIDDEN)?;
        candidate
    } else {
        write(
            state,
            auth,
            &req.destination_key_id,
            record,
            EncryptReq {
                plaintext: plain.to_string(),
                aad: req.aad.clone(),
                context: req.context.clone(),
            },
        )
        .await?
    };
    if prepare {
        return Ok(replacement);
    }
    let check = Zeroizing::new(
        read(
            state,
            auth,
            record,
            Read {
                blob: replacement.clone(),
                aad: req.aad,
                context: req.context,
            },
        )
        .await?,
    );
    if *check != *plain {
        return Err(INVALID);
    }
    Ok(replacement)
}

#[cfg(feature = "hqc-records")]
mod dual;

#[cfg(feature = "hqc-records")]
impl Bindings {
    pub(super) fn live_keys(&self) -> Result<Vec<KeyId>, &'static str> {
        if self.0.values().any(|b| b.hqc.is_none()) {
            return Err("live KEK binding requires both providers");
        }
        let mut ids: Vec<_> = self.0.keys().cloned().collect();
        ids.sort();
        Ok(ids.into_iter().map(KeyId::new).collect())
    }
}

#[cfg(feature = "hqc-records")]
impl citadel_keystore::keystore::LiveKekCustody for Bindings {
    fn domain(&self, key: &KeyId) -> Option<&str> {
        self.0.get(key.as_str()).map(|b| b.domain.as_str())
    }
    fn matches_pins(&self, key: &KeyId, sealed: &citadel_keystore::types::LiveKekEnvelope) -> bool {
        self.0.get(key.as_str()).is_some_and(|b| {
            b.version == sealed.xwing_version
                && b.hqc
                    .as_ref()
                    .is_some_and(|h| h.version == sealed.hqc_version)
        })
    }
    fn protect<'a>(
        &'a self,
        key: &'a KeyId,
        v: u32,
        parent: &'a KeyId,
        pv: u32,
        inner: &'a str,
    ) -> citadel_keystore::keystore::CustodyResult<'a, citadel_keystore::types::LiveKekEnvelope>
    {
        Box::pin(async move {
            let b = self.0.get(key.as_str()).ok_or("missing live KEK binding")?;
            let h = b.hqc.as_ref().ok_or("missing HQC")?;
            let aad = b.live_aad(v, parent, pv);
            let (packet, payload) = seal_payload(b, inner.as_bytes(), &aad)
                .await
                .map_err(|_| "live KEK protection failed")?;
            Ok(citadel_keystore::types::LiveKekEnvelope {
                xwing_version: b.version.clone(),
                hqc_version: h.version.clone(),
                packet_hex: hex::encode(packet),
                payload_hex: hex::encode(payload),
            })
        })
    }
    fn recover<'a>(
        &'a self,
        key: &'a KeyId,
        v: u32,
        parent: &'a KeyId,
        pv: u32,
        sealed: &'a citadel_keystore::types::LiveKekEnvelope,
    ) -> citadel_keystore::keystore::CustodyResult<'a, Zeroizing<String>> {
        Box::pin(async move {
            let b = self.0.get(key.as_str()).ok_or("missing live KEK binding")?;
            let h = b.hqc.as_ref().ok_or("missing HQC")?;
            if b.version != sealed.xwing_version || h.version != sealed.hqc_version {
                return Err("wrong live KEK pins".into());
            }
            let aad = b.live_aad(v, parent, pv);
            let packet = hex::decode(&sealed.packet_hex).map_err(|_| "invalid live KEK packet")?;
            let dek = dual::unwrap(b, h, &packet, &aad)
                .await
                .map_err(|_| "live KEK custody refused")?;
            let dek_ref: &[u8; 32] = dek
                .as_slice()
                .try_into()
                .map_err(|_| "invalid live KEK data key")?;
            let payload =
                hex::decode(&sealed.payload_hex).map_err(|_| "invalid live KEK payload")?;
            let bytes = record_aead::open(dek_ref, &payload, &aad)
                .map_err(|_| "live KEK authentication failed")?;
            Ok(Zeroizing::new(
                String::from_utf8(bytes).map_err(|_| "invalid inner envelope")?,
            ))
        })
    }
}

/// Public approval identifiers from the same packet layout consumed by dual::unwrap.
#[cfg(feature = "hqc-records")]
pub(super) fn live_kek_targets(
    candidate: &citadel_keystore::keystore::LiveKekCandidate,
) -> Result<serde_json::Value, &'static str> {
    let mut targets = Vec::new();
    for version in &candidate.replacement.versions {
        if version.secret_key_material.is_destroyed() {
            continue;
        }
        let citadel_keystore::types::SecretKeyMaterial::LiveKek(sealed) =
            &version.secret_key_material
        else {
            return Err("candidate is not protected");
        };
        let packet = hex::decode(&sealed.packet_hex).map_err(|_| "invalid packet")?;
        if packet.len() != CT + 4433 + NONCE + KEY + TAG {
            return Err("invalid packet size");
        }
        targets.push(serde_json::json!({
            "key_version": version.version,
            "targets": [
                {"version": sealed.xwing_version, "sha256": hex::encode(Sha256::digest(&packet[..CT]))},
                {"version": sealed.hqc_version, "sha256": hex::encode(Sha256::digest(&packet[CT..CT+4433]))}
            ]
        }));
    }
    Ok(serde_json::json!({"key_id": candidate.replacement.id,
        "domain": candidate.replacement.parent_id,
        "source_sha256": candidate.source_sha256, "versions": targets}))
}
