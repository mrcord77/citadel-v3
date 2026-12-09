// SPDX-License-Identifier: AGPL-3.0-or-later
//! Transform one staged artifact for the offline master-key transaction.

use citadel_keystore::{LinuxFileRootKeyProvider, RootKeyProvider};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

fn run(args: &[String]) -> Result<(), String> {
    if args == ["--help"] {
        println!(
            "usage: citadel-rekey-artifact key|backup OLD_ROOT_FILE NEW_ROOT_FILE INPUT OUTPUT"
        );
        return Ok(());
    }
    if args.len() != 5 || !matches!(args[0].as_str(), "key" | "backup") {
        return Err(
            "usage: citadel-rekey-artifact key|backup OLD_ROOT_FILE NEW_ROOT_FILE INPUT OUTPUT"
                .into(),
        );
    }
    let old = LinuxFileRootKeyProvider::open(&args[1])
        .map_err(|e| e.to_string())?
        .load_root_key()
        .map_err(|e| e.to_string())?;
    let new = LinuxFileRootKeyProvider::open(&args[2])
        .map_err(|e| e.to_string())?
        .load_root_key()
        .map_err(|e| e.to_string())?;
    let input = fs::read(&args[3]).map_err(|e| format!("read input: {e}"))?;
    let (output, count) = match args[0].as_str() {
        "key" => {
            let value = serde_json::from_slice(&input).map_err(|e| format!("parse input: {e}"))?;
            let (result, count) =
                citadel_keystore::rekey::rewrap_metadata_value(&value, &old, &new)?;
            (
                serde_json::to_vec_pretty(&result).map_err(|e| e.to_string())?,
                count,
            )
        }
        "backup" => citadel_keystore::backup::rekey_backup(&input, &old, &new)?,
        _ => unreachable!(),
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options
        .open(&args[4])
        .map_err(|e| format!("create staged output: {e}"))?;
    file.write_all(&output)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("persist staged output: {e}"))?;
    let parent = Path::new(&args[4])
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("sync output directory: {e}"))?;
    println!(
        "{}",
        serde_json::json!({"kind":args[0], "rewrapped_versions":count})
    );
    Ok(())
}

fn main() {
    if let Err(error) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("artifact rekey failed: {error}");
        std::process::exit(1);
    }
}
