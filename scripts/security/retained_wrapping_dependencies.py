"""Verify that an actual retained backup preserves dependencies removed from live keys."""
import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))
from export_wrapping_inventory import export
from provider_inventory import wrapping_dependencies
from replica_revocation import request, server


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory_hashes(directory):
    return {path.name: digest(path) for path in sorted(directory.glob("*.json"))}


def exercise(api, cli, output=None):
    checks = []
    commands = []
    started = dt.datetime.now(dt.timezone.utc).isoformat()

    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)
        print("PASS", name, flush=True)

    with tempfile.TemporaryDirectory(prefix="citadel-retained-wrapping-") as temporary:
        root = Path(temporary)
        live, restored = root / "live", root / "restored"
        archive = root / "retained.ctdlbak"
        master, admin = secrets.token_bytes(32), secrets.token_hex(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(
            CITADEL_ENV="production",
            CITADEL_REPLAY_STORE="file",
            CITADEL_MASTER_KEY=master.hex(),
            CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
        )

        def call(port, method, path, body=None, expected=200):
            status, payload = request(port, method, path, admin, body)
            if status != expected:
                raise AssertionError((method, path, status, expected))
            return payload

        def create(port, kind, parent=None):
            body = dict(name="retained-" + kind, key_type=kind)
            if parent:
                body["parent_id"] = parent
            key = call(port, "POST", "/api/keys", body, 201)["key_id"]
            call(port, "POST", f"/api/keys/{key}/activate", {})
            return key

        records = []
        with server(api, live, env) as port:
            domain = create(port, "Domain", create(port, "Root"))
            source = create(port, "KeyEncrypting", domain)
            destination = create(port, "KeyEncrypting", domain)
            leaf = create(port, "DataEncrypting", source)
            fields = dict(aad="retained-inventory", context="invoice-history")
            for version in (1, 2):
                if version == 2:
                    call(port, "POST", f"/api/keys/{source}/rotate", {})
                    call(port, "POST", f"/api/keys/{leaf}/rotate", {})
                text = "retained invoice " + str(version) + " " + secrets.token_hex(24)
                blob = call(port, "POST", f"/api/v1/keys/{leaf}/records/invoice/encrypt",
                            dict(fields, plaintext=text))
                check("Record carries expected version " + str(version), blob["key_version"] == version)
                records.append((blob, text))

        def offline(directory, *arguments):
            process = subprocess.run(
                [cli, *arguments], env=dict(env, CITADEL_DATA_DIR=str(directory)),
                capture_output=True, timeout=60,
            )
            entry = dict(arguments=list(arguments), exit_code=process.returncode,
                         stdout=process.stdout.decode(), stderr=process.stderr.decode())
            commands.append(entry)
            if process.returncode:
                raise AssertionError(entry)

        # Each server context has exited before any CLI writer starts.
        offline(live, "backup", "create", str(archive))
        offline(live, "backup", "verify", str(archive))
        archive_sha = digest(archive)
        archive_size = archive.stat().st_size
        offline(live, "key", "migrate-parent", "--from", source, "--to", destination)
        check("Offline migration completes its one child",
              "migrated=1 remaining=0" in commands[-1]["stdout"])
        offline(restored, "backup", "restore", str(archive))
        check("The actual retained encrypted backup remains unchanged", digest(archive) == archive_sha)

        for label, directory in (("Live migrated store", live), ("Separate backup restore", restored)):
            with server(api, directory, env) as port:
                busy = subprocess.run(
                    [cli, "--output", "json", "key", "dependents", source, "--version", "1"],
                    env=dict(env, CITADEL_DATA_DIR=str(directory)), capture_output=True, timeout=10,
                )
                check(label + " refuses dependency inspection while its service owns the store",
                      busy.returncode != 0 and not busy.stdout.strip())
                for blob, text in records:
                    result = call(port, "POST", "/api/v1/records/invoice/decrypt", dict(fields, blob=blob))
                    check(label + " recovers exact original version " + str(blob["key_version"]),
                          result["plaintext"] == text)

        original_hashes = dict(live=inventory_hashes(live / "keys"),
                               restored=inventory_hashes(restored / "keys"))
        for directory, label in ((live, "Live"), (restored, "Retained")):
            for version in (1, 2):
                offline(directory, "--output", "json", "key", "dependents", source, "--version", str(version))
                result = json.loads(commands[-1]["stdout"])
                expected = [] if directory == live else [(leaf, version)]
                actual = [(item["key_id"], item["key_version"]) for item in result["dependents"]]
                check(f"{label} CLI reports the exact dependents of original wrapping version {version}",
                      result["key_id"] == source and result["version"] == version and actual == expected)
                check(f"{label} CLI leaves retirement undecided for version {version}",
                      result["retirement_decision"] == "not_assessed")
        live_rows = export(live / "keys")
        retained_rows = export(restored / "keys")
        # The provider-version filter is irrelevant to these ordinary software
        # keys. The logical key filter still returns exact versioned chains.
        unused_provider = "xwing-" + "0" * 64
        live_parents, live_refs = wrapping_dependencies(live_rows, source, "live", unused_provider)
        retained_parents, retained_refs = wrapping_dependencies(
            retained_rows, source, "authenticated-backup-restore", unused_provider)
        check("Both live historical versions use the different KEK",
              all(live_parents[(leaf, version)] == (destination, 1) for version in (1, 2)))
        check("The original KEK has no dependent child chain in live storage", live_refs == [])
        check("The authenticated restore retains both original exact parent versions",
              all(retained_parents[(leaf, version)] == (source, version) for version in (1, 2)))
        check("The original KEK remains necessary only in declared retained storage", len(retained_refs) == 2)
        check("Live metadata is unchanged by inventory",
              inventory_hashes(live / "keys") == original_hashes["live"])
        check("Restored metadata is unchanged by inventory",
              inventory_hashes(restored / "keys") == original_hashes["restored"])

    receipt = dict(
        requirement_id="G38", phase="A6", result="PASS", checks=checks,
        started_utc=started, finished_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
        api_sha256=digest(api), cli_sha256=digest(cli),
        archive_sha256=archive_sha, archive_size=archive_size,
        live_references=live_rows, retained_references=retained_rows,
        live_dependencies=live_refs, retained_dependencies=retained_refs,
        offline_commands=commands, inventory_source_hashes=original_hashes,
        scope="Actual encrypted backup before normal offline parent migration; two versions recovered exactly in live and separately restored data",
        limitations="Synthetic fixtures on one host; declared stores only; no deletion, retirement, second-host recovery or physical power-loss experiment",
    )
    if output:
        output.write_text(json.dumps(receipt, indent=2) + "\n")
    print("PASS", len(checks), "retained wrapping dependency checks", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--output", type=Path, help="write public evidence as JSON")
    args = parser.parse_args()
    exercise(args.api.resolve(), args.cli.resolve(), args.output.resolve() if args.output else None)
