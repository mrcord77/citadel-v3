"""Disposable real-provider staged live KEK migration and restart rehearsal.

Run as root with API PROVIDER CUSTODIAN. All input keys and records are generated
fresh. Provider signing seeds belong to two different local fixture UIDs.
"""
import argparse
import fcntl
from contextlib import ExitStack
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
import urllib.request

from dual_custody import check, provider
from external_approval import LocalSigner
from external_inspection_trial import external_inspect_trial
from native_api import request, server
from release_lease import update
from bound_release import publish as bound_publish


def run(api, service, signer, request_signer, evidence=None):
    binaries = {name: hashlib.sha256(path.read_bytes()).hexdigest()
                for name, path in (("api", api), ("provider", service), ("custodian", signer), ("request_signer", request_signer))}
    print(json.dumps(dict(case="binary provenance", sha256=binaries, started_unix=int(time.time()))), flush=True)
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        base.chmod(0o711)
        witnesses = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/dev/shm")))
        witnesses.chmod(0o711)
        api = shutil.copy(api, base / "api")
        service = shutil.copy(service, base / "provider")
        signer = shutil.copy(signer, base / "custodian")
        verifier = Path(shutil.copy(request_signer, base / "request-signer"))
        signers = [LocalSigner(signer, base / f"custodian-{i}", 49201 + i) for i in range(2)]
        endpoints = [stack.enter_context(provider(base / name, witnesses / name, algorithm,
                      49051 + i, service, release=True))
                     for i, (name, algorithm) in enumerate((("x", "xwing"), ("h", "hqc-1-v5.1")))]
        wrapper = base / "start-api"
        wrapper.write_text(f"#!/bin/sh\nexec /usr/bin/setpriv --reuid={check.APPLICATION} --regid={check.APPLICATION} --clear-groups {api}\n")
        wrapper.chmod(0o755)
        data = base / "data"
        data.mkdir(mode=0o700)
        os.chown(data, check.APPLICATION, check.APPLICATION)
        master, admin = secrets.token_bytes(32), secrets.token_hex(24)
        root_file = base / "root.key"
        root_file.write_bytes(master)
        root_file.chmod(0o400)
        os.chown(root_file, check.APPLICATION, check.APPLICATION)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(CITADEL_ENV="production", CITADEL_PROFILE="local-pilot", CITADEL_ROOT_KEY_FILE=str(root_file),
                   CITADEL_REPLAY_STORE="file", RUST_LOG="off", CITADEL_RATE_LIMIT_RPS="1000",
                   CITADEL_RATE_LIMIT_BURST="2000",
                   CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())

        def post(port, route, body, expected=200):
            code, value = request(port, "POST", route, admin, body)
            assert code == expected, (route, code, value)
            return value

        with server(wrapper, data, env) as port:
            def key(kind, parent=None):
                body = dict(name=kind, key_type=kind)
                if parent:
                    body["parent_id"] = parent
                kid = post(port, "/api/keys", body, 201)["key_id"]
                post(port, f"/api/keys/{kid}/activate", {})
                return kid
            root = key("Root")
            domain = key("Domain", root)
            credential = post(port, "/api/auth/keys", dict(name="reader", allowed_domains=[domain], scopes=["record-read"]), 201)
            kek = key("KeyEncrypting", domain)
            first = key("DataEncrypting", kek)
            post(port, f"/api/keys/{kek}/rotate", {})
            second = key("DataEncrypting", kek)
            messages = ["before rotation\0\u2603", "after rotation\0\u2603"]
            fields = dict(aad="stored metadata", context="staged live KEK")
            blobs = [post(port, f"/api/v1/keys/{kid}/records/record-{i}/encrypt",
                          dict(fields, plaintext=messages[i])) for i, kid in enumerate((first, second))]

        manifest = base / "live.json"
        manifest.write_text(json.dumps([dict(domain=domain, key_id=kek,
            version=endpoints[0][1], socket=str(endpoints[0][0]),
            hqc=dict(version=endpoints[1][1], socket=str(endpoints[1][0])))]))
        live = dict(env, CITADEL_KEK_BINDINGS=str(manifest))
        key_file = data / "keys" / (kek + ".json")
        original = key_file.read_bytes()
        candidate = data / "candidate.json"

        def command(mode, path=candidate, expected=True):
            result = subprocess.run(["/usr/bin/setpriv", f"--reuid={check.APPLICATION}",
                f"--regid={check.APPLICATION}", "--clear-groups", api, mode, kek, path],
                env=dict(live, CITADEL_DATA_DIR=str(data), RUST_LOG="citadel_api=info,citadel_keystore=info"), capture_output=True, text=True, timeout=30)
            assert (result.returncode == 0) == expected, (mode, result.returncode, result.stderr)
            return result

        def emit(case, **fields):
            print(json.dumps(dict(case=case, **fields)), flush=True)

        def reads(config=live, expected=200, token=admin):
            with server(wrapper, data, config) as port:
                for i, blob in enumerate(blobs):
                    code, value = request(port, "POST", f"/api/v1/records/record-{i}/decrypt", token, dict(fields, blob=blob))
                    assert code == expected, (i, code, value)
                    if expected == 200:
                        assert value == {"plaintext": messages[i]}, value

        prepared = command("--prepare-live-kek")
        receipt = json.loads(prepared.stdout)
        saved_candidate = candidate.read_bytes()
        if evidence:
            evidence.mkdir(parents=True, exist_ok=False)
            (evidence / "candidate.json").write_bytes(saved_candidate)
            (evidence / "source-key.json").write_bytes(original)
            (evidence / "targets.json").write_text(json.dumps(receipt, indent=2))
            (evidence / "custodian-pins.json").write_text(json.dumps(dict(public_keys=[s.public for s in signers]), indent=2))
            (evidence / "provenance.json").write_text(json.dumps(dict(binaries=binaries, prepared_unix=int(time.time())), indent=2))
        assert key_file.read_bytes() == original
        assert command("--prepare-live-kek").stdout == prepared.stdout
        assert candidate.read_bytes() == saved_candidate
        with server(wrapper, data, env):
            command("--commit-live-kek", expected=False)
        with (data / "live-kek-migration.lock").open("r+") as migration_guard:
            fcntl.flock(migration_guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            blocked = subprocess.run([wrapper], env=dict(env, CITADEL_DATA_DIR=str(data)),
                                     capture_output=True, text=True, timeout=10)
            assert blocked.returncode and "source store is in use" in blocked.stderr
        reads(env)
        emit("running API excludes migration and exclusive migration lock excludes API", denied=True)
        emit("prepared and process exited", source_unchanged=True, original_records_exact=2,
             source_sha256=receipt["source_sha256"], targets=receipt["versions"])
        command("--commit-live-kek", expected=False)
        assert key_file.read_bytes() == original
        emit("commit without leases", denied=True, source_unchanged=True)

        def approval_requests(receipt, prefix, roots, object_id=kek, operation="live-kek-migrate", inspection=None):
            now = int(time.time())
            requests = []
            for i, root in enumerate(roots):
                version = receipt["versions"][0]["targets"][i]["version"]
                (root / version / "release-keys.json").write_text(json.dumps(dict(public_keys=[s.public for s in signers])))
            for v in receipt["versions"]:
                approved = dict(format="citadel-release-request-v1", deployment="11" * 32,
                    tenant=domain, object_id=object_id, revision=v["key_version"],
                    source_sha256=receipt["source_sha256"], operation=operation,
                    destination="dual-provider-project-kek", start=now-5, end=now+600,
                    targets=[dict(target, witness=(root / "witness-id").read_text())
                        for target, root in zip(v["targets"], roots)])
                if inspection is not None:
                    approved.update(target_evidence=inspection["verification"], candidate_sha256=inspection["candidate_sha256"])
                approved_path = base / f"{prefix}-approved-{v['key_version']}.json"
                approved_path.write_text(json.dumps(approved))
                receipts = []
                for index, signer in enumerate(signers):
                    local = Path(signer.seed).parent / approved_path.name
                    shutil.copy(approved_path, local)
                    signed = subprocess.check_output(signer.command[:-1] + [str(verifier), "sign", signer.seed, str(local)],
                        input=json.dumps(approved), text=True)
                    receipt_path = base / f"{prefix}-receipt-{v['key_version']}-{index}.json"
                    receipt_path.write_text(signed)
                    receipts.append(receipt_path)
                requests.append((approved_path, receipts))
                if evidence:
                    for artifact in (approved_path, *receipts):
                        shutil.copy(artifact, evidence / artifact.name)
            return now, requests

        def publish_requests(requests, roots):
            grants = []
            for approved_path, receipts in requests:
                for i, root in enumerate(roots):
                    bound_publish(verifier, approved_path, root, i, receipts)
                    target = json.loads(approved_path.read_text())["targets"][i]
                    lease_path = root / target["version"] / "leases" / (target["sha256"] + ".json")
                    value = json.loads(lease_path.read_text())
                    grants.append((root, target["version"], target["sha256"], value))
            return grants

        roots = [witnesses / name for name in ("x", "h")]
        now, requests = approval_requests(receipt, "initial", roots)
        for approved_path, receipts in requests:
            bound_publish(verifier, approved_path, roots[0], 0, receipts)
        command("--commit-live-kek", expected=False)
        assert key_file.read_bytes() == original
        emit("only X-Wing approved", denied=True, source_unchanged=True)
        grants = publish_requests(requests, roots)
        verified_unix = int(time.time())
        if evidence:
            (evidence / "verification-time.json").write_text(json.dumps(dict(signed_unix=now,
                verified_unix=verified_unix, start=now-5, end=now+600), indent=2))
        emit("business requests approved by two custodians", requests=len(requests), signatures=2*len(requests),
             signed_unix=now, verified_unix=verified_unix)

        # A concurrent edit makes the entire candidate stale, even when its secrets
        # and leases remain valid. Revert only this disposable fixture's edit.
        changed = json.loads(original)
        changed["tags"]["concurrent-edit"] = "1"
        key_file.write_text(json.dumps(changed))
        command("--commit-live-kek", expected=False)
        assert json.loads(key_file.read_text()) == changed
        key_file.write_bytes(original)
        emit("source metadata changed", denied=True, edit_preserved=True)

        bad = json.loads(saved_candidate)
        bad["replacement"]["name"] = "tampered-name"
        bad_path = data / "tampered.json"
        bad_path.write_text(json.dumps(bad))
        os.chown(bad_path, check.APPLICATION, check.APPLICATION)
        command("--commit-live-kek", bad_path, expected=False)
        assert key_file.read_bytes() == original
        command("--prepare-live-kek", bad_path, expected=False)
        emit("candidate metadata changed", denied=True, prepare_retry_denied=True, source_unchanged=True)
        bad = json.loads(saved_candidate)
        packet = bad["replacement"]["versions"][0]["secret_key_hex"]["packet_hex"]
        bad["replacement"]["versions"][0]["secret_key_hex"]["packet_hex"] = ("00" if packet[:2] != "00" else "01") + packet[2:]
        bad_path.write_text(json.dumps(bad))
        command("--commit-live-kek", bad_path, expected=False)
        assert key_file.read_bytes() == original
        emit("candidate ciphertext changed", denied=True, source_unchanged=True)

        command("--commit-live-kek")
        committed = key_file.read_bytes()
        assert committed != original
        reads()
        command("--commit-live-kek")
        assert key_file.read_bytes() == committed
        reads()
        with server(wrapper, data, live) as port:
            fresh = post(port, f"/api/v1/keys/{second}/records/new-after-commit/encrypt",
                         dict(fields, plaintext="new record after project KEK conversion"))
            assert post(port, "/api/v1/records/new-after-commit/decrypt", dict(fields, blob=fresh)) == {
                "plaintext": "new record after project KEK conversion"}
        if evidence:
            (evidence / "committed-key.json").write_bytes(committed)
        emit("commit, API restart and exact retry", exact_records=2, key_versions=2, retry_unchanged=True, fresh_record_exact=True)
        for endpoint in endpoints:
            endpoint[2]()
        reads()
        emit("providers restored from older snapshots", exact_records=2)
        for index, name in enumerate(("x", "h")):
            selected = [g for g in grants if g[1] == endpoints[index][1]]
            for witness, version, digest, value in selected:
                update(witness, version, digest, None)
            reads(expected=400)
            for witness, version, digest, value in selected:
                update(witness, version, digest, value)
            reads()
            emit(f"{name} leases withdrawn across API restart", denied_records=2, restored_exact_records=2)
        # Migrate an already protected project KEK to a different lease-bound pair.
        next_roots = [witnesses / name for name in ("next-x", "next-h")]
        next_endpoints = [stack.enter_context(provider(base / name, next_roots[i], algorithm,
                          49055 + i, service, release=True))
                         for i, (name, algorithm) in enumerate((("next-x", "xwing"), ("next-h", "hqc-1-v5.1")))]
        next_manifest = base / "next-live.json"
        next_manifest.write_text(json.dumps([dict(domain=domain, key_id=kek,
            version=next_endpoints[0][1], socket=str(next_endpoints[0][0]),
            hqc=dict(version=next_endpoints[1][1], socket=str(next_endpoints[1][0])))]))
        live.update(CITADEL_KEK_BINDINGS=str(next_manifest), CITADEL_KEK_PREVIOUS_BINDINGS=str(manifest))
        next_candidate = data / "next-candidate.json"
        next_receipt = json.loads(command("--prepare-live-kek", next_candidate).stdout.strip().splitlines()[-1])
        command("--commit-live-kek", next_candidate, expected=False)
        assert key_file.read_bytes() == committed
        next_now, next_requests = approval_requests(next_receipt, "rebind", next_roots)
        next_grants = publish_requests(next_requests, next_roots)
        witness, version, digest, grant = grants[0]
        update(witness, version, digest, None)
        command("--commit-live-kek", next_candidate, expected=False)
        assert key_file.read_bytes() == committed
        update(witness, version, digest, grant)
        command("--commit-live-kek", next_candidate)
        live.pop("CITADEL_KEK_PREVIOUS_BINDINGS")
        command("--commit-live-kek", next_candidate)
        reads()
        for endpoint in endpoints:
            endpoint[2](disabled=True)
        reads()
        if evidence:
            (evidence / "rebind-candidate.json").write_bytes(next_candidate.read_bytes())
            (evidence / "rebind-committed-key.json").write_bytes(key_file.read_bytes())
            (evidence / "rebind-verification-time.json").write_text(json.dumps(dict(signed_unix=next_now,
                verified_unix=int(time.time()), start=next_now-5, end=next_now+600), indent=2))
        emit("staged provider-pair change", missing_destination_denied=True, missing_source_denied=True,
             exact_records=2, destination_only_retry=True, retired_source_pair_exact_records=2)
        # Existing project-key leases authorize inspection of the outer envelope.
        # The new record's own component leases remain withheld until inspection.
        with server(wrapper, data, live) as port:
            dual_key = post(port, "/api/keys", dict(name="inspection-key", key_type="DataEncrypting",
                parent_id=kek, record_suite="xwing-hqc1-v51-experimental"), 201)["key_id"]
            post(port, f"/api/keys/{dual_key}/activate", {})
        record_manifest = base / "inspection-record-bindings.json"
        row = json.loads(next_manifest.read_text())[0]
        record_manifest.write_text(json.dumps([dict(row, key_id=dual_key)]))
        live["CITADEL_KEM_BINDINGS"] = str(record_manifest)
        inspection_record = "inspection-record"
        with server(wrapper, data, live) as port:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v2/keys/{dual_key}/records/{inspection_record}/encrypt",
                data=json.dumps(dict(fields, plaintext="record inspected through a protected project key")).encode(),
                headers={"Authorization": f"Bearer {admin}", "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as response:
                expected_digests = [response.headers[f"citadel-{kind}-ciphertext-sha256"] for kind in ("xwing", "hqc")]
                record_blob = json.load(response)
            assert request(port, "POST", f"/api/v2/records/{inspection_record}/decrypt", admin,
                           dict(fields, blob=record_blob))[0] == 503
        snapshot = base / "inspection-snapshot"
        snapshot.mkdir(mode=0o755)
        shutil.copytree(data / "keys", snapshot / "keys")
        for path in (snapshot / "keys").iterdir():
            os.chown(path, 0, 0)
            path.chmod(0o444)
        os.chown(snapshot / "keys", 0, 0)
        (snapshot / "keys").chmod(0o755)
        shutil.copy(data / "live-kek-migration.lock", snapshot / "live-kek-migration.lock")
        (snapshot / "live-kek-migration.lock").chmod(0o444)
        inspection_input = dict(deployment="11"*32, tenant=domain, record_id=inspection_record,
            revision=1, source_sha256=hashlib.sha256(original).hexdigest(), destination_key_id=dual_key,
            domain=domain, aad=fields["aad"], context=fields["context"], candidate=record_blob)
        inspection_env = dict(live, CITADEL_DATA_DIR=str(snapshot), CITADEL_REQUIRE_CUSTODY_APPROVAL="1")
        custody_anchor = snapshot.with_name(snapshot.name + ".custody")
        custody_anchor.mkdir(mode=0o755)
        for i, name in enumerate(("first", "second")):
            slot = custody_anchor / name
            slot.write_text("")
            slot.chmod(0o644)
            os.chown(slot, 49201+i, 49201+i)
        run_as_service = ["/usr/bin/setpriv", f"--reuid={check.APPLICATION}",
                          f"--regid={check.APPLICATION}", "--clear-groups", api]
        proposal = json.loads(subprocess.check_output(run_as_service + ["--custody-proposal", "serve"],
                              env=inspection_env, text=True))["sha256"]
        before_snapshot = {str(path.relative_to(snapshot)): hashlib.sha256(path.read_bytes()).hexdigest()
                           for path in snapshot.rglob("*") if path.is_file()}

        def inspect(expected=True):
            result = subprocess.run(["/usr/bin/setpriv", f"--reuid={check.APPLICATION}",
                f"--regid={check.APPLICATION}", "--clear-groups", api, "--inspect-record"],
                env=inspection_env, input=json.dumps(inspection_input), capture_output=True,
                text=True, timeout=30)
            assert (result.returncode == 0) == expected, (result.returncode, result.stderr)
            if expected:
                report = json.loads(result.stdout)
                assert report["verification"] == "authenticated-candidate-components-v1"
                assert [target["sha256"] for target in report["targets"]] == expected_digests
                return report
            assert "authenticated-candidate-components-v1" not in result.stdout

        inspect(False)
        for i in range(2):
            subprocess.run(["/usr/bin/setpriv", f"--reuid={49201+i}", f"--regid={49201+i}",
                            "--clear-groups", api, "--approve-custody", proposal], env=inspection_env,
                           check=True, capture_output=True, text=True)
        report = inspect()
        writable = snapshot / "keys" / (dual_key + ".json")
        writable.chmod(0o666)
        inspect(False)
        writable.chmod(0o444)
        os.chown(writable, check.APPLICATION, check.APPLICATION)
        inspect(False)
        os.chown(writable, 0, 0)
        inspect()
        missing = [grant for grant in next_grants if grant[0] == next_roots[0]]
        for witness, version, digest, grant in missing:
            update(witness, version, digest, None)
        inspect(False)
        for witness, version, digest, grant in missing:
            update(witness, version, digest, grant)
        inspect()
        unavailable = next_roots[0].with_name("unavailable-next-x")
        next_roots[0].rename(unavailable)
        try:
            inspect(False)
        finally:
            unavailable.rename(next_roots[0])
        inspect()
        (custody_anchor / "external.json").write_text(json.dumps(dict(deployment="11"*32,
            public_keys=[signer.public for signer in signers])))
        external_env = dict(inspection_env, CITADEL_REQUIRE_CUSTODY_APPROVAL="external")
        external_report = external_inspect_trial(Path(api), snapshot, inspection_input, external_env,
                                                signers, "11"*32, proposal,
                                                evidence=evidence / "external-inspector" if evidence else None)
        assert external_report == report
        after_snapshot = {str(path.relative_to(snapshot)): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in snapshot.rglob("*") if path.is_file()}
        assert before_snapshot == after_snapshot
        if evidence:
            (evidence / "live-kek-inspection-input.json").write_text(json.dumps(inspection_input, indent=2))
            (evidence / "live-kek-inspection-report.json").write_text(json.dumps(report, indent=2))
        record_receipt = dict(source_sha256=inspection_input["source_sha256"],
                              versions=[dict(key_version=1, targets=report["targets"])])
        _, record_requests = approval_requests(record_receipt, "inspected-record", next_roots,
                                               inspection_record, "record-create", report)
        publish_requests(record_requests, next_roots)
        with server(wrapper, data, live) as port:
            assert post(port, f"/api/v2/records/{inspection_record}/decrypt", dict(fields, blob=record_blob)) == {
                "plaintext": "record inspected through a protected project key"}
        emit("inspection through existing live project KEK custody", component_hashes_exact=2,
             missing_project_lease_denied=True, project_witness_outage_denied=True,
             record_without_its_own_leases_denied=True, inspected_record_after_approval_exact=True,
             snapshot_unchanged=True, missing_custody_approvals_denied=True,
             writable_snapshot_metadata_denied=True, service_owned_snapshot_metadata_denied=True)
        reads(token=credential["api_key"])
        with server(wrapper, data, live) as port:
            code, _ = request(port, "DELETE", f"/api/auth/keys/{credential['key_id']}", admin, None)
            assert code == 200, code
        reads(expected=401, token=credential["api_key"])
        emit("reader credential revoked across API restart", denied_records=2)
        with server(wrapper, data, live) as port:
            post(port, f"/api/keys/{kek}/revoke", {"reason": "end of staged migration rehearsal"})
        reads(expected=400)
        command("--commit-live-kek", next_candidate, expected=False)
        emit("project KEK revoked", denied_records=2, retry_denied=True)
        print("PASS real-provider staged live KEK migration, every historical version, restart, retry, approval denial and revocation", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("service", type=Path)
    parser.add_argument("signer", type=Path)
    parser.add_argument("request_signer", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("requires disposable root-owned Linux fixture")
    run(args.api.resolve(), args.service.resolve(), args.signer.resolve(), args.request_signer.resolve(), args.evidence)
