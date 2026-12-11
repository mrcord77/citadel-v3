"""Exercise native workload handles, real AES use, crash recovery and retained denial."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from replica_revocation import server, server_process


def exercise(api, cli, root, native_package=False):
    master, admin = secrets.token_bytes(32), secrets.token_hex(32)
    data, journal, checkpoint = (root / name for name in ("data", "journal", "checkpoint"))
    journal.mkdir()
    checkpoint.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_REVOCATION_DIR=str(journal), CITADEL_CHECKPOINT_DIR=str(checkpoint),
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000")
    checks, interruptions, observations, commands, recovery_interruptions = [], [], [], [], []

    def check(label, condition):
        assert condition, label
        checks.append(label)

    def offline(directory, *arguments, expected=0, extra_env=None):
        process = subprocess.run([cli, *arguments], env=dict(env, CITADEL_DATA_DIR=str(directory), **(extra_env or {})),
                                 capture_output=True, text=True, timeout=60)
        commands.append(dict(arguments=list(arguments), exit_code=process.returncode, stdout=process.stdout[-4000:], stderr=process.stderr[-4000:]))
        assert (process.returncode == 0) == (expected == 0), process.stderr
        return process

    def call(method, path, body=None, token=admin, expected=200):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                                     data=None if body is None else json.dumps(body).encode())
        try:
            response = urllib.request.urlopen(req, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            try:
                value = json.loads(raw or b"null")
            except json.JSONDecodeError:
                value = raw.decode(errors="replace")
            assert response.status == expected, (method, path, response.status, expected, value)
            observations.append([method, path, response.status])
            return value

    def key(kind, parent=None):
        body = {"name": "handle-parent", "key_type": kind}
        if parent:
            body["parent_id"] = parent
        kid = call("POST", "/api/keys", body, expected=201)["key_id"]
        call("POST", f"/api/keys/{kid}/activate", {})
        return kid

    offline(data, "backup", "init-revocations")
    with server(api, data, env):
        pass
    credentials = root / "retained-credentials.json"
    (data / "api-keys.json").rename(credentials)
    env["CITADEL_API_KEYS_PATH"] = str(credentials)
    with server(api, data, env) as port:
        root_key = key("Root")
        tenant = key("Domain", root_key)
        parent = key("KeyEncrypting", tenant)
        workers = [call("POST", "/api/auth/keys", {"name": "invoice-workload", "scopes": ["key-handle"],
                    "allowed_domains": [tenant]}, expected=201) for _ in range(2)]
        general = call("POST", "/api/auth/keys", {"name": "general-writer", "scopes": ["data-encrypt"],
                       "allowed_domains": [tenant]}, expected=201)["api_key"]
        base = "/api/v2/kms/tenants"
        for collection, name in [(base, tenant), (base + f"/{tenant}/projects", "billing"),
                                 (base + f"/{tenant}/projects/billing/locations", "lab-a"),
                                 (base + f"/{tenant}/projects/billing/locations", "lab-b")]:
            call("POST", collection, {"id": name}, expected=201)
        for location in ["lab-a", "lab-b"]:
            call("POST", base + f"/{tenant}/projects/billing/locations/{location}/key-rings", {"id": "invoices"}, expected=201)
        ring = f"tenants/{tenant}/projects/billing/locations/lab-a/key-rings/invoices"
        initial_key_count = len(call("GET", "/api/keys"))
    policy = root / "handle-policy.json"
    policy.write_text(json.dumps(dict(deployment_location="lab-a", grants=[
        dict(principal=worker["key_id"], ring=ring, parent_key=parent) for worker in workers
    ])))
    env["CITADEL_KEY_HANDLE_POLICY"] = str(policy)
    worker, stranger = (entry["api_key"] for entry in workers)
    path = "/api/v2/kms/" + ring + "/key-handles/invoice-store"
    plaintext, aad = b"invoice 306\0USD\xff", b"billing/invoices"
    with server(api, data, env) as port:
        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(lambda _: call("POST", path, {}, worker), range(12)))
        kid = responses[0]["key_id"]
        check("Twelve concurrent provisioning calls return one native key", all(value == responses[0] for value in responses))
        check("Concurrent provisioning creates exactly one key", len(call("GET", "/api/keys")) == initial_key_count + 1)
        call("POST", path, {}, stranger, 403)
        call("GET", path, token=stranger, expected=403)
        call("POST", path, {}, general, 403)
        call("POST", path.replace("lab-a", "lab-b"), {}, worker, 403)
        call("POST", path.replace("/invoices/", "/other/"), {}, worker, 403)
        call("POST", path, {"parent_key": parent}, worker, 422)
        call("POST", "/api/keys", {"name": "forbidden", "key_type": "Symmetric", "parent_id": parent}, worker, 403)
        call("GET", "/api/keys", token=worker, expected=403)
        call("POST", f"/api/v2/kms/keys/{kid}/symmetric-encrypt", {"plaintext_hex": "00", "aad_hex": ""}, worker, 403)
        blob = call("POST", path + "/encrypt", {"plaintext_hex": plaintext.hex(), "aad_hex": aad.hex()}, worker)
        recovered = call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker)
        check("Provisioned workload recovers exact original invoice bytes", recovered == {"plaintext_hex": plaintext.hex()})
        call("POST", path.replace("lab-a", "lab-b") + "/encrypt", {"plaintext_hex": "00", "aad_hex": ""}, worker, 403)
        call("POST", path.replace("lab-a", "lab-b") + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker, 403)
        call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, stranger, 403)
        call("POST", path + "/decrypt", {"blob": blob, "aad_hex": "00"}, worker, 400)
        check("Existing key binding preserves schema 3 handle state", call("POST", "/api/v2/kms/" + ring + "/keys", {"id": kid}, expected=201)["id"] == kid)
    original_policy = policy.read_bytes()
    misplaced_policy = json.loads(original_policy)
    misplaced_policy["deployment_location"] = "lab-b"
    policy.write_text(json.dumps(misplaced_policy))
    with server(api, data, env) as port:
        call("GET", path, token=worker, expected=403)
        call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker, 403)
        call("POST", path, {}, worker, 403)
    policy.write_bytes(original_policy)
    check("Restart at another declared location cannot provision or use the original handle", True)
    # Missing material must never silently create a replacement under a published identity.
    material = (data / "keys" / f"{kid}.json").read_bytes()
    (data / "keys" / f"{kid}.json").unlink()
    with server(api, data, env) as port:
        call("POST", path, {}, worker, 503)
        check("Missing published key is not regenerated", not (data / "keys" / f"{kid}.json").exists())
    (data / "keys" / f"{kid}.json").write_bytes(material)
    (data / "keys" / f"{kid}.json").chmod(0o600)
    with server(api, data, env) as port:
        check("Same handle survives restart", call("POST", path, {}, worker)["key_id"] == kid)
        check("Restart recovers exact invoice", call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker) == {"plaintext_hex": plaintext.hex()})

    # Gate the disposable audit append after native key publication. The regular
    # audit bytes are preserved. A writer opening a FIFO with no reader blocks,
    # giving optimized software the same explicit fault boundary as debug builds.
    interrupted = False
    for attempt in range(1, 6):
        crash_path = path.rsplit("/", 1)[0] + f"/crash-{attempt}"
        audit_path = data / "citadel-audit.jsonl"
        saved_audit = root / f"audit-before-cut-{attempt}.jsonl"
        with server_process(api, data, env) as (port, process):
            audit_before = audit_path.read_bytes()
            audit_hash = hashlib.sha256(audit_before).hexdigest()
            audit_path.rename(saved_audit)
            os.mkfifo(audit_path, 0o600)
            event = dict(attempt=attempt, gate="audit-fifo-open", pending_observed=False,
                         response_received=False, audit_before_sha256=audit_hash)
            entry, before = None, None
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(call, "POST", crash_path, {}, worker)
                    deadline = time.monotonic() + 10
                    blocked = []
                    while time.monotonic() < deadline and process.poll() is None:
                        catalog = json.loads((data / "resource-collections.json").read_bytes())
                        entry = catalog.get("handles", {}).get(crash_path.removeprefix("/api/v2/kms/"))
                        if entry and (data / "keys" / (entry["key_id"] + ".json")).exists():
                            blocked = []
                            for task in (Path("/proc") / str(process.pid) / "task").iterdir():
                                try:
                                    waiting = (task / "wchan").read_text().strip()
                                except FileNotFoundError:
                                    continue
                                if waiting == "wait_for_partner":
                                    blocked.append(dict(thread=task.name, wait=waiting))
                            if blocked:
                                break
                        time.sleep(.001)
                    if entry and (data / "keys" / (entry["key_id"] + ".json")).exists():
                        metadata = json.loads((data / "keys" / (entry["key_id"] + ".json")).read_bytes())
                        before = metadata["versions"]
                        event.update(key_id=entry["key_id"], key_state=metadata["state"],
                                     key_material_sha256=hashlib.sha256(json.dumps(before, sort_keys=True).encode()).hexdigest())
                    event.update(pending_observed=bool(entry and not entry["ready"]),
                                 blocked_threads=blocked, response_received_before_kill=future.done())
                    cut_ready = bool(before and entry and not entry["ready"] and blocked
                                     and event.get("key_state") == "Pending" and not future.done())
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
                    try:
                        future.result()
                        event["response_received"] = True
                    except (OSError, AssertionError):
                        pass
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                if audit_path.is_fifo():
                    audit_path.unlink()
                saved_audit.rename(audit_path)
                event["audit_restored_sha256"] = hashlib.sha256(audit_path.read_bytes()).hexdigest()
                interruptions.append(event)
                print("PROVISIONING_INTERRUPTION " + json.dumps(event, sort_keys=True), flush=True)
            check("The fault gate preserves the exact prior audit bytes", event["audit_restored_sha256"] == audit_hash)
            if not cut_ready:
                continue
        with server(api, data, env) as port:
            resumed = call("POST", crash_path, {}, worker)
            after = json.loads((data / "keys" / (entry["key_id"] + ".json")).read_bytes())["versions"]
            check("Interrupted request resumes its reserved identity", resumed["key_id"] == entry["key_id"])
            check("Interrupted request preserves original native key material", before == after)
        interrupted = True
        break
    check("Process loss occurred after native creation and before ready publication", interrupted)
    with server(api, data, env) as port:
        catalog = json.loads((data / "resource-collections.json").read_bytes())
        check("Crash retries create no unreferenced native keys", len(call("GET", "/api/keys")) == initial_key_count + len(catalog["handles"]))

    # Exercise both the legacy attachment workflow and the supported single-package workflow.
    catalog_copy = (data / "resource-collections.json").read_bytes()
    archive = root / "native-backup.ctdlbak"
    offline(data, "backup", "create-native" if native_package else "create", str(archive))
    offline(data, "backup", "verify", str(archive))
    if native_package:
        archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        offline(data, "backup", "create-native", str(archive), expected=1)
        check("Creating a package preserves an existing backup file", hashlib.sha256(archive.read_bytes()).hexdigest() == archive_digest)
        wrong_command_destination = root / "wrong-command"
        offline(wrong_command_destination, "backup", "restore", str(archive), expected=1)
        check("Standalone restore cannot silently discard the native catalog", not (wrong_command_destination / "keys").exists()
              and not (wrong_command_destination / "resource-collections.json").exists())
        legacy_archive = root / "legacy.ctdlbak"
        offline(data, "backup", "create", str(legacy_archive))
        offline(data, "backup", "verify", str(legacy_archive))
        legacy_destination = root / "legacy-native-command"
        offline(legacy_destination, "backup", "restore-native", str(legacy_archive), expected=1)
        check("Native restore requires the native package format", not legacy_destination.exists())
        original_catalog = (data / "resource-collections.json").read_bytes()
        (data / "resource-collections.json").unlink()
        missing_output = root / "missing-catalog.ctdlbak"
        offline(data, "backup", "create-native", str(missing_output), expected=1)
        check("Missing catalog refuses package creation without publishing a file", not missing_output.exists())
        (data / "resource-collections.json").write_bytes(original_catalog)
        mismatched = json.loads(original_catalog)
        next(iter(mismatched["handles"].values()))["key_id"] = "f" * 32
        (data / "resource-collections.json").write_text(json.dumps(mismatched))
        mixed_output = root / "mixed-source.ctdlbak"
        offline(data, "backup", "create-native", str(mixed_output), expected=1)
        check("Catalog with another native identity refuses package creation", not mixed_output.exists())
        (data / "resource-collections.json").write_bytes(original_catalog)
        wrong_master_output = root / "wrong-master.ctdlbak"
        offline(data, "backup", "create-native", str(wrong_master_output), expected=1,
                extra_env={"CITADEL_MASTER_KEY": secrets.token_hex(32)})
        check("Wrong source master cannot produce a falsely recoverable package", not wrong_master_output.exists())
        altered = bytearray(archive.read_bytes())
        altered[-1] ^= 1
        corrupt = root / "corrupt.ctdlbak"
        corrupt.write_bytes(altered)
        corrupt_destination = root / "corrupt-destination"
        offline(corrupt_destination, "backup", "restore-native", str(corrupt), expected=1)
        check("Corrupt package is refused before creating its destination", not corrupt_destination.exists())
        absent_authority = {"CITADEL_REVOCATION_DIR": "", "CITADEL_CHECKPOINT_DIR": ""}
        missing_authority_destination = root / "missing-authority"
        offline(missing_authority_destination, "backup", "restore-native", str(archive), expected=1, extra_env=absent_authority)
        check("Missing authority is refused before native publication", not missing_authority_destination.exists())
        other_journal, other_checkpoint = root / "other-journal", root / "other-checkpoint"
        other_journal.mkdir()
        other_checkpoint.mkdir()
        other_authority = {"CITADEL_REVOCATION_DIR": str(other_journal), "CITADEL_CHECKPOINT_DIR": str(other_checkpoint)}
        offline(root / "other-authority-source", "backup", "init-revocations", extra_env=other_authority)
        wrong_authority_destination = root / "wrong-authority"
        offline(wrong_authority_destination, "backup", "restore-native", str(archive), expected=1, extra_env=other_authority)
        check("Another deployment's authority cannot restore this package", not wrong_authority_destination.exists())
        offline(data, "backup", "restore-native", str(archive), expected=1)
        check("Native recovery cannot overwrite a populated source catalog", (data / "resource-collections.json").read_bytes() == original_catalog)
        with server(api, data, env) as port:
            running_output = root / "running-source.ctdlbak"
            offline(data, "backup", "create-native", str(running_output), expected=1)
            check("A running writer prevents inconsistent native capture", not running_output.exists())
            check("Refused capture leaves the running invoice usable", call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker) == {"plaintext_hex": plaintext.hex()})
        alternative = root / "alternative.ctdlbak"
        offline(data, "backup", "create-native", str(alternative))
        recovered_interruption = False
        for attempt in range(1, 6):
            destination = root / f"interrupted-native-{attempt}"
            process = subprocess.Popen([cli, "backup", "restore-native", str(archive)],
                                       env=dict(env, CITADEL_DATA_DIR=str(destination)),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            deadline = time.monotonic() + 10
            stopped = False
            while time.monotonic() < deadline and process.poll() is None:
                if list((destination / ".native-recovery-stage" / "keys").glob("*.json")):
                    os.kill(process.pid, signal.SIGSTOP)
                    stopped = True
                    break
                time.sleep(.0005)
            if stopped:
                pending = (destination / ".native-restore-in-progress").exists()
                os.kill(process.pid, signal.SIGKILL)
            else:
                pending = False
                if process.poll() is None:
                    process.kill()
            stdout, stderr = process.communicate(timeout=15)
            recovery_interruptions.append(dict(attempt=attempt, pending=pending, exit_code=process.returncode,
                                                stdout=stdout.decode(errors="replace"), stderr=stderr.decode(errors="replace")))
            if not pending:
                continue
            blocked = subprocess.run([api], env=dict(env, CITADEL_DATA_DIR=str(destination), CITADEL_PORT="0"),
                                     capture_output=True, timeout=15)
            check("Interrupted native restore refuses API startup", blocked.returncode != 0 and b"native recovery is incomplete" in blocked.stderr)
            offline(destination, "key", "graph", expected=1)
            offline(destination, "backup", "verify", str(archive))
            marker = (destination / ".native-restore-in-progress").read_bytes()
            offline(destination, "backup", "restore-native", str(alternative), expected=1)
            check("Interrupted recovery requires its original package", (destination / ".native-restore-in-progress").read_bytes() == marker)
            offline(destination, "backup", "restore-native", str(archive))
            check("Retry publishes the complete package and clears the fence", not (destination / ".native-restore-in-progress").exists())
            offline(destination, "backup", "restore-native", str(archive))
            with server(api, destination, env) as port:
                check("Interrupted native recovery restores exact invoice through its handle", call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker) == {"plaintext_hex": plaintext.hex()})
            recovered_interruption = True
            break
        check("Observed a real partial native restore and successful retry", recovered_interruption)
    healthy_restore = root / "healthy-restored"
    offline(healthy_restore, "backup", "restore-native" if native_package else "restore", str(archive))
    if native_package:
        check("Native package restores exact original catalog bytes", (healthy_restore / "resource-collections.json").read_bytes() == catalog_copy)
    else:
        (healthy_restore / "resource-collections.json").write_bytes(catalog_copy)
    recovery_env = env.copy()
    if native_package and os.environ.get("CITADEL_TEST_RETAINED_AUDIT") == "1":
        # The data archive and observation have different owners and lifetimes.
        original_log = (data / "citadel-audit.jsonl").read_bytes()
        lines = original_log.splitlines(keepends=True)
        assert len(lines) > 1
        prefix = json.loads(offline(data, "--output", "json", "audit", "verify-chain").stdout)
        audit_anchor = root / "independent-audit-observation.json"
        audit_anchor.write_text(json.dumps(prefix))
        recovery_env["CITADEL_AUDIT_CHECKPOINT_PATH"] = str(audit_anchor)
        recovered_log = healthy_restore / "citadel-audit.jsonl"
        for label in ["missing", "older"]:
            if label == "older":
                recovered_log.write_bytes(b"".join(lines[:-1]))
            failed = subprocess.run([api], env=dict(recovery_env, CITADEL_DATA_DIR=str(healthy_restore),
                                    CITADEL_PORT="0"), capture_output=True, timeout=10)
            check(f"Native package with {label} audit history refuses startup",
                  failed.returncode == 1 and b"Audit chain recovery failed" in failed.stderr)
        recovered_log.write_bytes(original_log)
        check("Restored audit history matches independently retained observation",
              hashlib.sha256(lines[-1].rstrip(b"\n")).hexdigest() == prefix["sha256"])
    with server(api, healthy_restore, recovery_env) as port:
        check("Fresh native and catalog restore preserves the handle key identity", call("POST", path, {}, worker)["key_id"] == kid)
        check("Fresh handle restore recovers the exact original invoice", call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker) == {"plaintext_hex": plaintext.hex()})
    with server(api, data, env) as port:
        call("POST", f"/api/keys/{kid}/revoke", {"reason": "withdraw invoice key"})
        call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker, 409)
        call("DELETE", "/api/auth/keys/" + workers[0]["key_id"])
        call("POST", path, {}, worker, 401)
    restored = root / "restored"
    offline(restored, "backup", "restore-native" if native_package else "restore", str(archive))
    if not native_package:
        (restored / "resource-collections.json").write_bytes(catalog_copy)
    with server(api, restored, env) as port:
        call("POST", path, {}, worker, 401)
        call("POST", path + "/decrypt", {"blob": blob, "aad_hex": aad.hex()}, worker, 401)
        # The owner can be reauthorized only through a new operator policy. A revoked
        # native key remains unavailable even to the retained administrator.
        call("POST", f"/api/v2/kms/keys/{kid}/symmetric-decrypt", {"blob": blob, "aad_hex": aad.hex()}, expected=400)
        call("POST", path, {}, stranger, 403)
    check("Stale native and handle restore preserves revoked credential and key denial", True)
    return dict(result="PASS", native_package=native_package, checks=checks, http=observations, interruptions=interruptions, recovery_interruptions=recovery_interruptions, offline_commands=commands,
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(),
                cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest(),
                native_backup_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                catalog_attachment_sha256=hashlib.sha256(catalog_copy).hexdigest(),
                scope="Native file profile, exact configured principal and logical deployment location, one Linux host")


if __name__ == "__main__":
    if sys.argv[4:] not in ([], ["--native-package"]):
        raise SystemExit("expected API CLI OUTPUT [--native-package]")
    with tempfile.TemporaryDirectory(prefix="citadel-key-handles-") as directory:
        result = exercise(str(Path(sys.argv[1]).resolve()), str(Path(sys.argv[2]).resolve()), Path(directory), native_package=sys.argv[4:] == ["--native-package"])
    text = json.dumps(result, indent=2)
    Path(sys.argv[3]).write_text(text + "\n")
    print(text)
