// SPDX-License-Identifier: AGPL-3.0-or-later
//! Operation-based custody. The device wrapping key never enters this process.
use crate::KeyId;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeviceCapabilities {
    pub provider: String,
    pub identity: String,
    pub hardware_backed: bool,
    pub non_exportable: bool,
}

#[derive(Clone, Debug)]
pub struct DeviceRootProvider {
    helper: PathBuf,
    config: PathBuf,
    capabilities: DeviceCapabilities,
}

#[derive(Serialize)]
struct Request<'a> {
    operation: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_identity: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plaintext_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ciphertext_hex: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message_hex: Option<String>,
}

impl Drop for Request<'_> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(value) = &mut self.plaintext_hex {
            value.zeroize();
        }
        if let Some(value) = &mut self.message_hex {
            value.zeroize();
        }
    }
}

impl<'a> Request<'a> {
    fn operation(operation: &'a str) -> Self {
        Self {
            operation,
            expected_identity: None,
            key_id: None,
            version: None,
            plaintext_hex: None,
            ciphertext_hex: None,
            message_hex: None,
        }
    }
}

impl DeviceRootProvider {
    pub fn open(helper: impl AsRef<Path>, config: impl AsRef<Path>) -> Result<Self, String> {
        let helper = helper.as_ref().to_owned();
        let config = config.as_ref().to_owned();
        let bytes = invoke(&helper, &config, &Request::operation("probe"))?;
        let capabilities: DeviceCapabilities =
            serde_json::from_slice(&bytes).map_err(|_| "invalid device capabilities")?;
        if !matches!(
            capabilities.provider.as_str(),
            "pkcs11-v1" | "openbao-transit-v1"
        ) || (capabilities.provider == "openbao-transit-v1" && capabilities.hardware_backed)
            || !capabilities.non_exportable
            || capabilities.identity.len() != 64
            || hex::decode(&capabilities.identity).is_err()
        {
            return Err("unsupported device capabilities".into());
        }
        Ok(Self {
            helper,
            config,
            capabilities,
        })
    }

    pub fn provider_name(&self) -> &'static str {
        match self.capabilities.provider.as_str() {
            "openbao-transit-v1" => "openbao-transit-v1",
            _ => "pkcs11-v1", // open() admits only these two protocol identifiers.
        }
    }

    pub fn capabilities(&self) -> &DeviceCapabilities {
        &self.capabilities
    }
    pub fn identity(&self) -> &str {
        &self.capabilities.identity
    }

    pub fn probe(&self) -> Result<(), String> {
        let response = invoke(&self.helper, &self.config, &Request::operation("probe"))?;
        let current: DeviceCapabilities =
            serde_json::from_slice(&response).map_err(|_| "invalid device capabilities")?;
        if current != self.capabilities {
            return Err("device identity changed".into());
        }
        Ok(())
    }

    pub fn wrap(&self, key: &KeyId, version: u32, plaintext: &[u8]) -> Result<String, String> {
        let mut request = Request::operation("wrap");
        if self.provider_name() == "openbao-transit-v1" {
            request.expected_identity = Some(self.identity());
        }
        request.key_id = Some(key.as_str());
        request.version = Some(version);
        request.plaintext_hex = Some(hex::encode(plaintext));
        let value = self.response(&request, "ciphertext_hex")?;
        let bytes = hex::decode(&*value).map_err(|_| "invalid device ciphertext")?;
        if bytes.len() < 28 {
            return Err("device ciphertext too short".into());
        }
        Ok(format!("dkw:{}", *value))
    }

    pub fn unwrap(
        &self,
        key: &KeyId,
        version: u32,
        ciphertext: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut request = Request::operation("unwrap");
        if self.provider_name() == "openbao-transit-v1" {
            request.expected_identity = Some(self.identity());
        }
        request.key_id = Some(key.as_str());
        request.version = Some(version);
        request.ciphertext_hex = Some(
            ciphertext
                .strip_prefix("dkw:")
                .ok_or("invalid device material prefix")?,
        );
        let value = self.response(&request, "plaintext_hex")?;
        hex::decode(&*value)
            .map(Zeroizing::new)
            .map_err(|_| "invalid device plaintext".into())
    }

    pub fn mac(&self, message: &[u8]) -> Result<[u8; 32], String> {
        let mut request = Request::operation("mac");
        if self.provider_name() == "openbao-transit-v1" {
            request.expected_identity = Some(self.identity());
        }
        request.message_hex = Some(hex::encode(message));
        let value = self.response(&request, "mac_hex")?;
        let bytes = Zeroizing::new(hex::decode(&*value).map_err(|_| "invalid device MAC")?);
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| "invalid device MAC length".into())
    }

    fn response(&self, request: &Request<'_>, field: &str) -> Result<Zeroizing<String>, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Response {
            identity: String,
            ciphertext_hex: Option<String>,
            plaintext_hex: Option<String>,
            mac_hex: Option<String>,
        }
        impl Drop for Response {
            fn drop(&mut self) {
                use zeroize::Zeroize;
                self.plaintext_hex.zeroize();
                self.mac_hex.zeroize();
            }
        }
        let bytes = invoke(&self.helper, &self.config, request)?;
        let mut response: Response =
            serde_json::from_slice(&bytes).map_err(|_| "invalid device response")?;
        if response.identity != self.capabilities.identity {
            return Err("device identity changed".into());
        }
        let result = match field {
            "ciphertext_hex" => response.ciphertext_hex.take(),
            "plaintext_hex" => response.plaintext_hex.take(),
            "mac_hex" => response.mac_hex.take(),
            _ => None,
        };
        use zeroize::Zeroize;
        response.plaintext_hex.zeroize();
        response.mac_hex.zeroize();
        result
            .map(Zeroizing::new)
            .ok_or_else(|| "missing device response".into())
    }
}

#[cfg(target_os = "linux")]
fn trusted_file(path: &Path, private: bool) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() || path.canonicalize().map_err(|_| "device path unavailable")? != path {
        return Err("device path must be canonical and absolute".into());
    }
    // SAFETY: geteuid has no arguments or additional preconditions.
    let uid = unsafe { libc::geteuid() };
    let meta = path
        .symlink_metadata()
        .map_err(|_| "device file unavailable")?;
    if !meta.is_file()
        || meta.nlink() != 1
        || (meta.uid() != uid && meta.uid() != 0)
        || meta.mode() & (if private { 0o077 } else { 0o022 }) != 0
    {
        return Err("unsafe device helper or configuration".into());
    }
    for parent in path.ancestors().skip(1) {
        let meta = parent
            .symlink_metadata()
            .map_err(|_| "device parent unavailable")?;
        let sticky_root = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
        if !meta.is_dir()
            || meta.uid() != uid && meta.uid() != 0
            || meta.mode() & 0o022 != 0 && !sticky_root
        {
            return Err("unsafe device parent directory".into());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn invoke(
    helper: &Path,
    config: &Path,
    request: &Request<'_>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    use std::{
        io::{Read, Write},
        os::unix::process::CommandExt,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    trusted_file(helper, false)?;
    trusted_file(config, true)?;
    let input = Zeroizing::new(serde_json::to_vec(request).map_err(|_| "encode device request")?);
    if input.len() > 128 * 1024 {
        return Err("device request exceeds bound".into());
    }
    let mut command = Command::new("/usr/bin/python3");
    command
        .arg("-I")
        .arg(helper)
        .arg(config)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    // SoftHSM configuration chooses the emulator's token storage. The pinned
    // module and exact serial/key identities remain enforced by the helper.
    if let Some(conf) = std::env::var_os("SOFTHSM2_CONF") {
        command.env("SOFTHSM2_CONF", conf);
    }
    let mut child = command.spawn().map_err(|_| "device helper unavailable")?;
    let mut stdin = child.stdin.take().ok_or("device stdin unavailable")?;
    let stdout = child.stdout.take().ok_or("device stdout unavailable")?;
    let writer = thread::spawn(move || stdin.write_all(&input));
    let reader = thread::spawn(move || {
        let mut output = Zeroizing::new(Vec::new());
        stdout
            .take(128 * 1024 + 1)
            .read_to_end(&mut output)
            .map(|_| output)
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => break None,
        }
    };
    // Close every inherited pipe before joining bounded readers, including a
    // helper descendant which outlived the original Python process.
    // SAFETY: child.id is the process-group ID selected before exec.
    if status.is_none() {
        // The child has not been reaped and still owns this process-group ID.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.wait();
    }
    let written = writer.join().map_err(|_| "device request worker failed")?;
    let output = reader
        .join()
        .map_err(|_| "device response worker failed")?
        .map_err(|_| "device response unavailable")?;
    if !status.is_some_and(|status| status.success())
        || written.is_err()
        || output.len() > 128 * 1024
    {
        return Err("device custody operation unavailable".into());
    }
    Ok(output)
}

#[cfg(not(target_os = "linux"))]
fn invoke(
    _helper: &Path,
    _config: &Path,
    _request: &Request<'_>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    Err("device root custody requires Linux".into())
}
