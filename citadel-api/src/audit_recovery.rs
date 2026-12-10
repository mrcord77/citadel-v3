// SPDX-License-Identifier: AGPL-3.0-or-later
use citadel_keystore::IntegrityChainSink;
use serde::Deserialize;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    record_count: u64,
    sha256: String,
}

pub(super) fn open(log: &str, checkpoint_path: Option<OsString>) -> io::Result<IntegrityChainSink> {
    let Some(path) = checkpoint_path else {
        return IntegrityChainSink::open_file(log);
    };
    let mut bytes = Vec::new();
    File::open(path)?.take(1025).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "audit checkpoint exceeds 1024 bytes",
        ));
    }
    let checkpoint: Checkpoint = serde_json::from_slice(&bytes)?;
    IntegrityChainSink::open_file_with_checkpoint(log, checkpoint.record_count, &checkpoint.sha256)
}
