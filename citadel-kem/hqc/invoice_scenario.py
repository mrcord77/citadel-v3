"""Functional invoice workflow using actual API calls and remote provider VMs.

The caller supplies temporary fixture storage and the separately controlled
provider network links. Only synthetic invoice bytes enter this rehearsal.
"""
from contextlib import ExitStack
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import time

from native_api import check, request, server


def run_invoice(base, api, service, signers, trial, events):
    """Exercise a billing team, two custodians, outages and backup recovery."""
    base = Path(base)
    base.mkdir(mode=0o711, exist_ok=True)
    base.chmod(0o711)
    api = Path(shutil.copy(api, base / "api"))
    wrapper = base / "start-api"
    wrapper.write_text(
        f"#!/bin/sh\nexec /usr/bin/setpriv --reuid={check.APPLICATION} "
        f"--regid={check.APPLICATION} --clear-groups {api}\n"
    )
    wrapper.chmod(0o755)
    data = base / "live-store"
    data.mkdir(mode=0o700)
    os.chown(data, check.APPLICATION, check.APPLICATION)
    root_file = base / "root.key"
    master = secrets.token_bytes(32)
    root_file.write_bytes(master)
    root_file.chmod(0o400)
    os.chown(root_file, check.APPLICATION, check.APPLICATION)
    admin = secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(
        CITADEL_PROFILE="local-pilot", CITADEL_ENV="production",
        CITADEL_ROOT_KEY_FILE=str(root_file), CITADEL_REPLAY_STORE="file",
        CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
        CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="2000",
        RUST_LOG="off",
    )
    invoice = (
        "NORTHSTAR MEDICAL SUPPLIES ? DEMONSTRATION INVOICE\n"
        "Invoice INV-2026-1208-017\nCustomer Harbor Clinic\n"
        "Purchase order HC-4931\nCurrency USD\n"
        "40 sterile dressing packs ? 18.25 = 730.00\n"
        "12 diagnostic kits ? 42.50 = 510.00\n"
        "Subtotal 1240.00\nFreight 35.00\nTotal due 1275.00\n"
        "Due 2027-01-07\nSynthetic test data.\n"
    ).encode()
    invoice_id = "INV-2026-1208-017"
    invoice_file = base / (invoice_id + ".txt")
    invoice_file.write_bytes(invoice)
    fields = dict(aad="customer=harbor-clinic;invoice=INV-2026-1208-017", context="accounts-payable")
    source_hash = hashlib.sha256(invoice).hexdigest()

    def api_call(port, method, route, body=None, token=admin, expected=200):
        code, result = request(port, method, route, token, body)
        assert code == expected, (method, route, code, expected, result)
        return result

    def key(port, kind, name, parent=None):
        body = dict(name=name, key_type=kind)
        if parent:
            body["parent_id"] = parent
        kid = api_call(port, "POST", "/api/keys", body, expected=201)["key_id"]
        api_call(port, "POST", f"/api/keys/{kid}/activate", {})
        return kid

    def user(port, name, domain, scopes):
        return api_call(port, "POST", "/api/auth/keys",
                        dict(name=name, allowed_domains=[domain], scopes=scopes), expected=201)

    with server(wrapper, data, env) as port:
        root = key(port, "Root", "Northstar billing authority")
        domain = key(port, "Domain", "Northstar accounts payable", root)
        unrelated_domain = key(port, "Domain", "Unrelated customer", root)
        project = key(port, "KeyEncrypting", "Invoice project key", domain)
        invoice_key = key(port, "DataEncrypting", "Invoice records", project)
        reader = user(port, "Accounts payable clerk", domain, ["record-read"])
        old_reader = user(port, "Departing contractor", domain, ["record-read"])
        outsider = user(port, "Other customer", unrelated_domain, ["record-read"])
        writer = user(port, "Invoice submission service", domain, ["record-write", "encrypt"])
        blob = api_call(port, "POST", f"/api/v1/keys/{invoice_key}/records/{invoice_id}/encrypt",
                        dict(fields, plaintext=invoice.decode()), token=writer["api_key"])
    # Credentials have their own current authority, retained across data recovery.
    authority = base / "current-authority"
    authority.mkdir(mode=0o700)
    os.chown(authority, check.APPLICATION, check.APPLICATION)
    credential_store = authority / "current-api-credentials.json"
    shutil.copy2(data / "api-keys.json", credential_store)
    os.chown(credential_store, check.APPLICATION, check.APPLICATION)
    credential_store.chmod(0o600)
    env["CITADEL_API_KEYS_PATH"] = str(credential_store)
    database = base / "invoice-catalog.sqlite"
    with sqlite3.connect(database) as db:
        db.execute("CREATE TABLE invoices(id TEXT PRIMARY KEY,revision INTEGER,blob TEXT,aad TEXT,context TEXT)")
        db.execute("INSERT INTO invoices VALUES(?,?,?,?,?)",
                   (invoice_id, 1, json.dumps(blob), fields["aad"], fields["context"]))

    def stored():
        with sqlite3.connect(database) as db:
            row = db.execute("SELECT blob,aad,context FROM invoices WHERE id=?", (invoice_id,)).fetchone()
        return dict(blob=json.loads(row[0]), aad=row[1], context=row[2])

    def read_invoice(config, store=data, token=None, expected=200, label="invoice recovered"):
        token = reader["api_key"] if token is None else token
        with server(wrapper, store, config) as port:
            code, value = request(port, "POST", f"/api/v1/records/{invoice_id}/decrypt", token, stored())
            assert code == expected, (label, code, expected, value)
            if expected == 200:
                recovered = value["plaintext"].encode()
                assert recovered == invoice and hashlib.sha256(recovered).hexdigest() == source_hash
                recovered_file = base / "latest-recovered-invoice.txt"
                recovered_file.write_bytes(recovered)
                assert recovered_file.read_bytes() == invoice_file.read_bytes()
            else:
                assert "plaintext" not in value
            events(label, status=code, exact_invoice=expected == 200,
                   invoice_id=invoice_id, sha256=source_hash if expected == 200 else None)

    read_invoice(env, label="clerk opens submitted invoice")
    read_invoice(env, token=old_reader["api_key"], label="contractor initially opens invoice")
    read_invoice(env, token=outsider["api_key"], expected=400, label="other customer denied invoice")
    read_invoice(env, token=writer["api_key"], expected=403, label="submission-only account denied invoice read")
    with server(wrapper, data, env) as port:
        tampered = stored()
        encoded = tampered["blob"]["ciphertext_hex"]
        tampered["blob"]["ciphertext_hex"] = encoded[:-2] + ("00" if encoded[-2:] != "00" else "01")
        code, value = request(port, "POST", f"/api/v1/records/{invoice_id}/decrypt",
                              reader["api_key"], tampered)
        assert code == 400 and "plaintext" not in value, (code, value)
        events("altered invoice ciphertext denied", status=code, plaintext_released=False)
        code, value = request(port, "POST", "/api/v1/records/OTHER-INVOICE/decrypt",
                              reader["api_key"], stored())
        assert code == 400 and "plaintext" not in value, (code, value)
        events("invoice relabeling denied", status=code, plaintext_released=False)

    with ExitStack() as resources:
        witnesses = base / "witness-paths"
        witnesses.mkdir()
        endpoints = [
            resources.enter_context(trial.linked_provider(base / name, witnesses / name,
                                                         algo, uid, service))
            for name, algo, uid in (("x", "xwing", 49051), ("h", "hqc-1-v5.1", 49054))
        ]
        manifest = base / "invoice-project-policy.json"
        manifest.write_text(json.dumps([dict(
            domain=domain, key_id=project, version=endpoints[0][1], socket=str(endpoints[0][0]),
            hqc=dict(version=endpoints[1][1], socket=str(endpoints[1][0])),
        )]))
        live = dict(env, CITADEL_KEK_BINDINGS=str(manifest))
        diagnostic = Path(shutil.copy(Path(__file__).resolve().parents[2] / "scripts/ops/provider_health.py", base / "provider-health.py"))
        def provider_health(failed=None):
            result = subprocess.run(
                ["/usr/bin/python3", str(diagnostic), "--bindings", str(manifest)],
                capture_output=True, text=True, timeout=20)
            report = json.loads(result.stdout)
            assert result.returncode == (1 if failed else 0), (result.returncode, result.stderr, report)
            for item in report["providers"]:
                assert item["transport_ready"] == (item["provider"] != failed), report
            events("operator provider health", **report)
        provider_health()
        denied_operator = subprocess.run(
            check.as_uid(check.APPLICATION, "/usr/bin/python3", str(diagnostic),
                         "--bindings", str(manifest)), capture_output=True)
        assert denied_operator.returncode == 2 and not denied_operator.stdout
        assert b"require the operator root account" in denied_operator.stderr
        events("application UID denied operator diagnostics", denied=True)
        candidate = data / "invoice-project-candidate.json"

        def migration(mode, expected=True):
            result = subprocess.run(
                ["/usr/bin/setpriv", f"--reuid={check.APPLICATION}", f"--regid={check.APPLICATION}",
                 "--clear-groups", api, mode, project, candidate],
                env=dict(live, CITADEL_DATA_DIR=str(data)), capture_output=True, text=True, timeout=40,
            )
            assert (result.returncode == 0) == expected, (mode, result.returncode, result.stderr)
            return result

        receipt = json.loads(migration("--prepare-live-kek").stdout)
        source_metadata = (data / "keys" / (project + ".json")).read_bytes()
        migration("--commit-live-kek", False)
        assert (data / "keys" / (project + ".json")).read_bytes() == source_metadata
        events("invoice migration waits for both custodians", source_key_unchanged=True)
        pins = dict(public_keys=[s.public for s in signers])
        def sign_leases(index, name, lifetime):
            witness_id = trial.guest.call("identity", name)
            now = int(trial.guest.call("clock", name))
            for version in receipt["versions"]:
                target = version["targets"][index]
                args = [witness_id, target["version"], target["sha256"], str(now - 5), str(now + lifetime)]
                signatures = [
                    subprocess.check_output(s.command + ["sign-release", s.seed, *args], text=True).strip()
                    for s in signers
                ]
                trial.guest.call("publish", name, "lease", target["sha256"],
                                 dict(start=now - 5, end=now + lifetime, signatures=signatures))

        for index, name in enumerate(("x", "h")):
            trial.guest.call("publish", name, "pins", None, pins)
            sign_leases(index, name, 600)
            if index == 0:
                migration("--commit-live-kek", False)
                assert (data / "keys" / (project + ".json")).read_bytes() == source_metadata
                events("first provider approval alone blocks invoice migration", denied=True)
        migration("--commit-live-kek")
        events("invoice project migrated to both remote providers", versions=len(receipt["versions"]))
        read_invoice(live, label="same invoice opens after approved migration and API restart")
        migration("--commit-live-kek")
        with server(wrapper, data, live) as port:
            latencies = []
            for sample in range(20):
                started = time.perf_counter()
                code, value = request(port, "POST", f"/api/v1/records/{invoice_id}/decrypt",
                                      reader["api_key"], stored())
                elapsed = time.perf_counter() - started
                assert code == 200 and value["plaintext"].encode() == invoice
                latencies.append(elapsed)
                events("invoice read latency observation", sample=sample,
                       elapsed_ms=1000 * elapsed, status=code, exact_invoice=True)
            p95 = sorted(latencies)[math.ceil(.95 * len(latencies)) - 1]
            assert p95 <= 1, ("invoice p95 exceeds local rehearsal target", p95)
            events("invoice local response target", reads=20, p95_ms=1000 * p95,
                   maximum_p95_ms=1000, passed=True)
        events("approved invoice migration retries safely", source_invoice_sha256=source_hash)

        # Keep the API process, client credential and invoice fixed across each outage.
        with server(wrapper, data, live) as port:
            def live_read():
                return request(port, "POST", f"/api/v1/records/{invoice_id}/decrypt",
                               reader["api_key"], stored())

            for name in ("x", "h"):
                assert live_read() == (200, {"plaintext": invoice.decode()})
                with trial.guest.outage(name):
                    provider_health("xwing" if name == "x" else "hqc")
                    status, body = live_read()
                    assert status == 400 and body.get("error") == "operation failed" and "plaintext" not in body, (name, status)
                    events("running API withheld invoice during provider outage", role=name, status=status)
                provider_health()
                started = time.monotonic()
                assert live_read() == (200, {"plaintext": invoice.decode()})
                events("running API recovered exact invoice after provider resumed", role=name,
                       elapsed_seconds=time.monotonic() - started, sha256=source_hash)

        # The recovery snapshot intentionally predates the contractor's revocation.
        backup = base / "pre-revocation-data-backup"
        subprocess.run(["cp", "-a", data, backup], check=True)
        catalog_backup = base / "invoice-catalog-backup.sqlite"
        with sqlite3.connect(database) as current, sqlite3.connect(catalog_backup) as saved:
            current.backup(saved)
        with server(wrapper, data, live) as port:
            api_call(port, "DELETE", f"/api/auth/keys/{old_reader['key_id']}")
            replacement_reader = user(port, "Replacement accounts payable clerk", domain, ["record-read"])
        read_invoice(live, token=old_reader["api_key"], expected=401, label="departed contractor denied after revocation")
        read_invoice(live, token=replacement_reader["api_key"], label="replacement clerk opens invoice")
        recovery_started = time.perf_counter()
        recovered_store = base / "restored-invoice-store"
        subprocess.run(["cp", "-a", backup, recovered_store], check=True)
        with sqlite3.connect(catalog_backup) as saved, sqlite3.connect(database) as current:
            saved.backup(current)
        events("application restored from pre-revocation backup", retained_current_credentials=True,
               retained_provider_witnesses=True, backup_predates_contractor_revocation=True)
        read_invoice(live, recovered_store, token=replacement_reader["api_key"],
                     label="replacement clerk reads exact invoice after stale backup recovery")
        recovery_seconds = time.perf_counter() - recovery_started
        assert recovery_seconds <= 60, ("recovery exceeds local rehearsal target", recovery_seconds)
        events("invoice local recovery target", elapsed_seconds=recovery_seconds,
               maximum_seconds=60, exact_invoice=True, passed=True)
        read_invoice(live, recovered_store, token=old_reader["api_key"], expected=401,
                     label="stale application backup cannot restore contractor access")

        if getattr(trial, "cold_restore", False):
            from invoice_cold import restore_services
            endpoints = restore_services(trial, resources, base, manifest, endpoints,
                                         recovered_store, database, root_file, credential_store,
                                         signers, service, events)
            read_invoice(live, recovered_store, token=replacement_reader["api_key"],
                         label="cold restored services return exact original invoice")
            read_invoice(live, recovered_store, token=old_reader["api_key"], expected=401,
                         label="cold restored credential authority keeps revoked contractor denied")

            # A surviving old lease could mask missing signer backups. Withdraw
            # both grants and require signatures over a fresh window after restore.
            for index, name in enumerate(("x", "h")):
                for version in receipt["versions"]:
                    trial.guest.call("publish", name, "lease", version["targets"][index]["sha256"], None)
            read_invoice(live, recovered_store, token=replacement_reader["api_key"], expected=400,
                         label="withdrawing restored leases withholds invoice")
            for index, name in enumerate(("x", "h")):
                sign_leases(index, name, 300)
            read_invoice(live, recovered_store, token=replacement_reader["api_key"],
                         label="fresh signatures from recovered custodians unlock exact invoice")

        # Restore provider primary material while retaining the current witness.
        endpoints[0][2](disabled=True)
        read_invoice(live, recovered_store, expected=400,
                     label="disabled provider stays denied after stale provider restore")
        if getattr(trial, "cold_restore", False):
            endpoints = restore_services(trial, resources, base, manifest, endpoints,
                                         recovered_store, database, root_file, credential_store,
                                         signers, service, events, disabled_roles=("x",))
            read_invoice(live, recovered_store, token=replacement_reader["api_key"], expected=400,
                         label="cold restored provider witness preserves disable denial")
            read_invoice(live, recovered_store, token=old_reader["api_key"], expected=401,
                         label="second cold restore preserves credential revocation")
        events("invoice business scenario completed", original_sha256=source_hash,
               source_bytes=len(invoice), invoice_id=invoice_id,
               authorized_restore_exact=True, revoked_identity_stays_denied=True)
