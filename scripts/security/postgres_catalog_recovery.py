"""Functional shared catalog, operation ledger and outbox recovery on disposable data."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

from replica_revocation import server_process


def request(port, method, path, token, payload=None, operation=None):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    if operation is not None:
        headers["Idempotency-Key"] = operation
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        method=method,
        headers=headers,
        data=None if payload is None else json.dumps(payload).encode(),
    )
    try:
        response = urllib.request.urlopen(req, timeout=12)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            body = json.loads(raw or b"null")
        except ValueError:
            body = {"raw": raw.decode(errors="replace")}
        return response.status, body


def run(api, output, cli=None, retained_checkpoint=False, retained_replay_checkpoint=False, previous_api=None):
    results = dict(
        result="FAIL",
        started_utc=datetime.now(timezone.utc).isoformat(),
        checks=[],
        api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
        requirements=["G44", "G45"],
        boundaries=[
            "One Linux host",
            "Shared PostgreSQL resource metadata and outbox",
            "Native key metadata and audit files remain per-replica",
            "Shared file credential authority",
            "Catalog checkpoint includes outbox delivery generations; replay authority is separately scoped",
        ],
    )
    name, password = "citadel-catalog-" + secrets.token_hex(5), secrets.token_hex(24)
    created = False
    if cli:
        results["cli_sha256"] = hashlib.sha256(cli.read_bytes()).hexdigest()

    def initialize_component(command, configuration):
        with tempfile.TemporaryDirectory(
            prefix="citadel-catalog-initialization-"
        ) as directory:
            return subprocess.run(
                [str(api), command],
                env=dict(configuration, CITADEL_DATA_DIR=directory, CITADEL_PORT="0"),
                capture_output=True,
                timeout=12,
            )

    def docker(*args):
        return subprocess.check_output(
            ["docker", *args], text=True, stderr=subprocess.STDOUT
        ).strip()

    def sql(statement):
        return docker(
            "exec",
            name,
            "psql",
            "-U",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "-At",
            "-c",
            statement,
        )

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        results["checks"].append(label)
        print("PASS", label, flush=True)

    def ready():
        for _ in range(100):
            if (
                subprocess.run(
                    [
                        "docker",
                        "exec",
                        name,
                        "pg_isready",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                    ],
                    capture_output=True,
                ).returncode
                == 0
            ):
                return
            time.sleep(0.1)
        raise AssertionError("database did not become ready")

    try:
        results["database_image"] = docker(
            "image", "inspect", "postgres:16-alpine", "--format", "{{.Id}}"
        )
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            database_port = listener.getsockname()[1]
        created = True
        docker(
            "run",
            "--detach",
            "--name",
            name,
            "--memory",
            "192m",
            "--cpus",
            "1",
            "-e",
            "POSTGRES_PASSWORD=" + password,
            "-p",
            f"127.0.0.1:{database_port}:5432",
            "postgres:16-alpine",
        )
        ready()
        master, admin = secrets.token_bytes(32), secrets.token_hex(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(
            CITADEL_ENV="production",
            CITADEL_MASTER_KEY=master.hex(),
            CITADEL_REPLAY_STORE="postgres",
            CITADEL_POSTGRES_URL=f"host=127.0.0.1 port={database_port} user=postgres password={password} dbname=postgres",
            CITADEL_POSTGRES_REPLAY_NAMESPACE=name,
            CITADEL_RATE_LIMIT_RPS="1000",
            CITADEL_RATE_LIMIT_BURST="10000",
            CITADEL_API_KEY_HASH=hmac.new(
                master, admin.encode(), hashlib.sha256
            ).hexdigest(),
        )
        if retained_replay_checkpoint:
            replay_retained = output.parent / (output.stem + "-replay-authority")
            replay_retained.mkdir(parents=True, mode=0o700)
            env["CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR"] = str(replay_retained.resolve())
        initialize = initialize_component("--init-postgres-replay", env)
        results["replay_initialization"] = dict(
            exit=initialize.returncode,
            stderr=initialize.stderr.decode(errors="replace").replace(
                password, "[password]"
            ),
        )
        check("replay authority explicitly initialized", initialize.returncode == 0)
        with tempfile.TemporaryDirectory(prefix="citadel-catalog-") as temporary:
            root = Path(temporary)
            first, second = root / "first", root / "second"

            def call(
                port, method, path, token=admin, body=None, operation=None, expected=200
            ):
                status, response = request(port, method, path, token, body, operation)
                check(
                    method + " " + path + " returns " + str(expected),
                    status == expected,
                )
                if status == 200:
                    schema = (
                        "OperationResult"
                        if "/operations/" in path
                        else "Delivery"
                        if path.endswith("/outbox/claim")
                        else "AckResult"
                        if "/outbox/" in path and path.endswith("/ack")
                        else None
                    )
                    if schema:
                        results.setdefault("response_samples", []).append(
                            dict(schema=schema, body=response)
                        )
                return response

            with server_process(str(api), first, env) as (port, _):
                root_id = call(
                    port,
                    "POST",
                    "/api/keys",
                    body=dict(name="catalog-root", key_type="Root"),
                    expected=201,
                )["key_id"]
                call(port, "POST", f"/api/keys/{root_id}/activate", body={})
                domains = []
                for label in ("a", "b"):
                    domain = call(
                        port,
                        "POST",
                        "/api/keys",
                        body=dict(
                            name="catalog-domain-" + label,
                            key_type="Domain",
                            parent_id=root_id,
                        ),
                        expected=201,
                    )["key_id"]
                    call(port, "POST", f"/api/keys/{domain}/activate", body={})
                    domains.append(domain)

                parent = domains[0]
                for kind in ("KeyEncrypting", "DataEncrypting"):
                    parent = call(
                        port,
                        "POST",
                        "/api/keys",
                        body=dict(
                            name="catalog-" + kind, key_type=kind, parent_id=parent
                        ),
                        expected=201,
                    )["key_id"]
                    call(port, "POST", f"/api/keys/{parent}/activate", body={})
                data_key = parent

                def identity(label, scopes, domain):
                    return call(
                        port,
                        "POST",
                        "/api/auth/keys",
                        body=dict(name=label, scopes=scopes, allowed_domains=[domain]),
                        expected=201,
                    )

                manager_a = identity("manager-a", ["read", "manage"], domains[0])
                manager_b = identity("manager-b", ["read", "manage"], domains[1])
                survivor = identity("survivor-a", ["read", "manage"], domains[0])
                worker = identity("delivery-only-a", ["outbox-deliver"], domains[0])
                manager_only = identity("manage-only-a", ["manage"], domains[0])
                reader = identity("reader-a", ["read"], domains[0])
            credentials = root / "credentials.json"
            credentials.write_bytes((first / "api-keys.json").read_bytes())
            if retained_checkpoint:
                retained = root / "retained"
                retained.mkdir(mode=0o700)
                env["CITADEL_POSTGRES_CATALOG_CHECKPOINT"] = str(retained / "catalog.json")
            env.update(
                CITADEL_API_KEYS_PATH=str(credentials),
                CITADEL_METADATA_STORE="postgres",
            )
            failed = subprocess.run(
                [str(api)],
                env=dict(env, CITADEL_DATA_DIR=str(first), CITADEL_PORT="0"),
                capture_output=True,
                timeout=12,
            )
            check("missing catalog schema refuses startup", failed.returncode != 0)
            pre_enrollment_backup = None
            if retained_checkpoint:
                unprotected_env = dict(env)
                unprotected_env.pop("CITADEL_POSTGRES_CATALOG_CHECKPOINT")
                unprotected_initialization = initialize_component("--init-postgres-catalog", unprotected_env)
                check("unprotected catalog explicitly initializes before checkpoint enrollment", unprotected_initialization.returncode == 0)
                with server_process(str(api), first, unprotected_env):
                    legacy_marker = json.loads((first / "resource-collections.json").read_text())
                    check("existing PostgreSQL replica initially has an unprotected local marker", "checkpoint_path" not in legacy_marker)
                sql("ALTER TABLE citadel_state.catalog_enrollments DROP COLUMN checkpoint_id; UPDATE citadel_state.catalog_schema SET version=1 WHERE singleton=true")
                pre_enrollment_backup = subprocess.check_output(["docker", "exec", name, "pg_dump", "-U", "postgres", "--schema=citadel_state", "--clean", "--if-exists"])
                destination = output.parent / (output.stem + "-pre-enrollment.sql")
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(pre_enrollment_backup)
                results["pre_enrollment_snapshot"] = dict(file=destination.name, sha256=hashlib.sha256(pre_enrollment_backup).hexdigest())
            for _ in range(2):
                initialized = initialize_component("--init-postgres-catalog", env)
                check(
                    "catalog initialization and retry succeed",
                    initialized.returncode == 0,
                )
            owner_url = env["CITADEL_POSTGRES_URL"]
            runtime_password = secrets.token_hex(24)
            grants = (
                "CREATE ROLE citadel_catalog_runtime LOGIN PASSWORD '"
                + runtime_password
                + "'; "
                "GRANT USAGE ON SCHEMA citadel_state TO citadel_catalog_runtime; "
                "GRANT SELECT ON citadel_state.schema_version,citadel_state.replay_namespaces,citadel_state.catalog_schema,citadel_state.catalog_enrollments TO citadel_catalog_runtime; "
                "GRANT SELECT,INSERT,UPDATE,DELETE ON citadel_state.replay_claims TO citadel_catalog_runtime; "
                "GRANT SELECT,UPDATE ON citadel_state.catalogs TO citadel_catalog_runtime; "
                "GRANT SELECT,INSERT ON citadel_state.catalog_operations TO citadel_catalog_runtime; "
                "GRANT SELECT,INSERT,UPDATE ON citadel_state.catalog_outbox TO citadel_catalog_runtime;"
            )
            if retained_replay_checkpoint:
                grants += " GRANT UPDATE(checkpoint_revision,checkpoint_token) ON citadel_state.replay_namespaces TO citadel_catalog_runtime;"
            granted = subprocess.run(
                [
                    "docker",
                    "exec",
                    "-i",
                    name,
                    "psql",
                    "-U",
                    "postgres",
                    "-v",
                    "ON_ERROR_STOP=1",
                ],
                input=grants,
                text=True,
                capture_output=True,
            )
            check(
                "restricted runtime database role provisioned", granted.returncode == 0
            )
            env["CITADEL_POSTGRES_URL"] = (
                f"host=127.0.0.1 port={database_port} user=citadel_catalog_runtime password={runtime_password} dbname=postgres"
            )
            check(
                "runtime role cannot create schema objects or delete operation receipts",
                sql(
                    "SELECT NOT has_schema_privilege('citadel_catalog_runtime','citadel_state','CREATE') AND NOT has_table_privilege('citadel_catalog_runtime','citadel_state.catalog_operations','DELETE')"
                )
                == "t",
            )
            shutil.copytree(first, second)
            ta, tb = ("/api/v2/kms/tenants/" + domain for domain in domains)
            token_a, token_b = manager_a["api_key"], manager_b["api_key"]
            with contextlib.ExitStack() as servers:
                a, process_a = servers.enter_context(
                    server_process(str(api), first, env)
                )
                b, _ = servers.enter_context(server_process(str(api), second, env))
                results["health"] = call(a, "GET", "/health")
                if cli:
                    audit_before = (first / "citadel-audit.jsonl").read_bytes()
                    busy = subprocess.run(
                        [str(cli), "--data-dir", str(first), "key", "rotate", data_key],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    check(
                        "PostgreSQL catalog retains local native-key writer exclusion",
                        busy.returncode != 0 and "writer lease" in busy.stderr,
                    )
                    check(
                        "refused offline native mutation leaves audit unchanged",
                        (first / "citadel-audit.jsonl").read_bytes() == audit_before,
                    )
                    inspected = subprocess.run(
                        [
                            str(cli),
                            "--data-dir",
                            str(first),
                            "key",
                            "inspect",
                            data_key,
                        ],
                        env=env,
                        capture_output=True,
                        timeout=15,
                    )
                    check(
                        "read-only native CLI inspection works with PostgreSQL catalog",
                        inspected.returncode == 0,
                    )
                call(
                    a,
                    "POST",
                    "/api/v2/kms/tenants",
                    token_a,
                    dict(id=domains[0]),
                    "tenant-shared-id",
                    201,
                )
                call(
                    b,
                    "POST",
                    "/api/v2/kms/tenants",
                    token_b,
                    dict(id=domains[1]),
                    "tenant-shared-id",
                    201,
                )
                call(b, "GET", tb, token_a, expected=403)
                call(
                    b,
                    "POST",
                    tb + "/outbox/claim",
                    token_a,
                    dict(worker_id="outside", lease_seconds=30),
                    expected=403,
                )
                call(
                    b, "GET", tb + "/operations/tenant-shared-id", token_a, expected=403
                )
                call(
                    a,
                    "POST",
                    ta + "/outbox/claim",
                    token_a,
                    dict(worker_id="worker", lease_seconds=0),
                    expected=400,
                )
                call(
                    a,
                    "POST",
                    ta + "/outbox/claim",
                    token_a,
                    dict(worker_id="worker", lease_seconds=61),
                    expected=400,
                )
                call(
                    a,
                    "POST",
                    ta + "/outbox/claim",
                    token_a,
                    dict(worker_id="INVALID", lease_seconds=30),
                    expected=400,
                )
                call(
                    a,
                    "POST",
                    ta + "/outbox/claim",
                    token_a,
                    dict(worker_id="worker", lease_seconds=30, unexpected=True),
                    expected=422,
                )
                call(a, "GET", ta + "/operations/invalid!", token_a, expected=400)
                invalid_tenant = "/api/v2/kms/tenants/not-canonical"
                call(a, "GET", invalid_tenant + "/operations/example", expected=400)
                call(
                    a,
                    "POST",
                    invalid_tenant + "/outbox/claim",
                    body=dict(worker_id="worker", lease_seconds=30),
                    expected=400,
                )
                call(
                    a,
                    "POST",
                    invalid_tenant + "/outbox/" + "00" * 16 + "/ack",
                    body=dict(worker_id="worker", lease_token="00" * 16),
                    expected=400,
                )
                call(
                    a,
                    "POST",
                    ta + "/outbox/invalid/ack",
                    token_a,
                    dict(worker_id="worker", lease_token="00" * 16),
                    expected=400,
                )
                project = ta + "/projects/claims"
                original = call(
                    a,
                    "POST",
                    ta + "/projects",
                    token_a,
                    dict(id="claims", labels={"team": "claims"}),
                    "create-claims",
                    201,
                )
                check(
                    "second replica immediately reads exact shared metadata",
                    call(b, "GET", project, token_a) == original,
                )
                location = project + "/locations/lab-site"
                ring = location + "/key-rings/invoices"
                call(
                    a,
                    "POST",
                    project + "/locations",
                    token_a,
                    dict(id="lab-site"),
                    "create-location",
                    201,
                )
                call(
                    b,
                    "POST",
                    location + "/key-rings",
                    token_a,
                    dict(id="invoices"),
                    "create-ring",
                    201,
                )
                binding = call(
                    a,
                    "POST",
                    ring + "/keys",
                    token_a,
                    dict(id=data_key),
                    "bind-native-key",
                    201,
                )
                check(
                    "both replicas read the exact immutable native key binding",
                    call(b, "GET", ring + "/keys/" + data_key, token_a) == binding,
                )
                message = "Original retained catalog invoice " + secrets.token_hex(16)
                record = call(
                    a,
                    "POST",
                    f"/api/v1/keys/{data_key}/records/catalog-invoice/encrypt",
                    body=dict(plaintext=message, aad="catalog", context="custody"),
                )
                record_payload = dict(blob=record, aad="catalog", context="custody")
                if retained_replay_checkpoint:
                    encoded_invoice = base64.b64encode(message.encode()).decode()
                    one_use = call(a, "POST", f"/api/keys/{data_key}/encrypt", body=dict(plaintext=encoded_invoice, aad="catalog-replay", context="custody"))
                    one_use_payload = dict(blob=one_use, aad="catalog-replay", context="custody")
                    recovered = call(b, "POST", "/api/decrypt", body=one_use_payload)
                    check("combined retained authorities recover the exact one-use invoice", recovered["plaintext"] == encoded_invoice)
                    call(a, "POST", "/api/decrypt", body=one_use_payload, expected=400)
                    check("replay generation advances under restricted metadata runtime role", int(sql("SELECT checkpoint_revision FROM citadel_state.replay_namespaces")) > 0)

                check(
                    "second replica recovers the exact encrypted original invoice",
                    call(
                        b,
                        "POST",
                        "/api/v1/records/catalog-invoice/decrypt",
                        body=record_payload,
                    )["plaintext"]
                    == message,
                )
                replay = call(
                    b,
                    "POST",
                    ta + "/projects",
                    token_a,
                    dict(id="claims", labels={"team": "claims"}),
                    "create-claims",
                    201,
                )
                check(
                    "duplicate create returns its exact original receipt",
                    replay == original,
                )
                call(
                    b,
                    "POST",
                    ta + "/projects",
                    token_a,
                    dict(id="other"),
                    "create-claims",
                    409,
                )
                call(
                    a,
                    "POST",
                    ta + "/projects",
                    token_a,
                    dict(id="missing-id"),
                    expected=400,
                )
                body = dict(expected_revision=1, labels={"stage": "verified"})
                barrier = threading.Barrier(8)

                def duplicate(index):
                    barrier.wait(timeout=10)
                    return request(
                        a if index % 2 else b,
                        "PATCH",
                        project,
                        token_a,
                        body,
                        "patch-once",
                    )

                with ThreadPoolExecutor(max_workers=8) as pool:
                    paired = list(pool.map(duplicate, range(8)))
                results["duplicate_patch_statuses"] = [status for status, _ in paired]
                check(
                    "eight concurrent duplicate patches return the same single result",
                    all(
                        status == 200 and response == paired[0][1]
                        for status, response in paired
                    ),
                )
                check(
                    "duplicate patch increments resource revision once",
                    paired[0][1]["revision"] == 2,
                )
                check(
                    "one duplicate operation receipt",
                    sql(
                        "SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='patch-once'"
                    )
                    == "1",
                )
                check(
                    "one duplicate outbox event",
                    sql(
                        "SELECT count(*) FROM citadel_state.catalog_outbox WHERE operation_id='patch-once'"
                    )
                    == "1",
                )
                barrier = threading.Barrier(2)

                def contender(index):
                    barrier.wait(timeout=10)
                    return request(
                        a if index else b,
                        "PATCH",
                        project,
                        token_a,
                        dict(expected_revision=2, labels={"winner": str(index)}),
                        "contender-" + str(index),
                    )

                with ThreadPoolExecutor(max_workers=2) as pool:
                    competing = list(pool.map(contender, range(2)))
                results["competing_patch_statuses"] = [
                    status for status, _ in competing
                ]
                check(
                    "competing revisions have one winner and one conflict",
                    sorted(status for status, _ in competing) == [200, 409],
                )
                current = next(body for status, body in competing if status == 200)
                check(
                    "both replicas read the winning labels",
                    call(a, "GET", project, token_a)
                    == call(b, "GET", project, token_a)
                    == current,
                )
                check(
                    "losing revision creates no receipt or event",
                    sql(
                        "SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id LIKE 'contender-%'"
                    )
                    == "1"
                    and sql(
                        "SELECT count(*) FROM citadel_state.catalog_outbox WHERE operation_id LIKE 'contender-%'"
                    )
                    == "1",
                )
                call(
                    a,
                    "POST",
                    ta + "/projects",
                    manager_only["api_key"],
                    dict(id="manage-only"),
                    "manage-case",
                    201,
                )
                status = call(
                    b, "GET", ta + "/operations/manage-case", manager_only["api_key"]
                )
                check(
                    "manage-only issuer retrieves its exact completed operation",
                    status["status"] == "completed"
                    and status["response"]["id"] == "manage-only",
                )
                call(
                    b,
                    "GET",
                    ta + "/operations/manage-case",
                    reader["api_key"],
                    expected=403,
                )
                call(b, "GET", ta + "/operations/manage-case", token_a, expected=404)
                call(
                    b,
                    "GET",
                    ta + "/projects/manage-only",
                    manager_only["api_key"],
                    expected=403,
                )

                before_revision = sql("SELECT revision FROM citadel_state.catalogs")
                sql(
                    "CREATE FUNCTION citadel_state.reject_catalog_event() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.operation_id='rollback-trigger' THEN RAISE EXCEPTION 'injected outbox failure'; END IF; RETURN NEW; END$$; CREATE TRIGGER reject_catalog_event BEFORE INSERT ON citadel_state.catalog_outbox FOR EACH ROW EXECUTE FUNCTION citadel_state.reject_catalog_event()"
                )
                rolled = dict(
                    expected_revision=current["revision"],
                    labels={"rollback": "must-publish-together"},
                )
                call(a, "PATCH", project, token_a, rolled, "rollback-trigger", 503)
                check(
                    "failed outbox insert rolls back resource metadata",
                    call(b, "GET", project, token_a) == current
                    and sql("SELECT revision FROM citadel_state.catalogs")
                    == before_revision,
                )
                check(
                    "failed transaction creates neither receipt nor event",
                    sql(
                        "SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='rollback-trigger'"
                    )
                    == "0"
                    and sql(
                        "SELECT count(*) FROM citadel_state.catalog_outbox WHERE operation_id='rollback-trigger'"
                    )
                    == "0",
                )
                sql(
                    "DROP TRIGGER reject_catalog_event ON citadel_state.catalog_outbox; DROP FUNCTION citadel_state.reject_catalog_event()"
                )
                current = call(b, "PATCH", project, token_a, rolled, "rollback-trigger")
                check(
                    "retry after transaction repair publishes one event",
                    sql(
                        "SELECT count(*) FROM citadel_state.catalog_outbox WHERE operation_id='rollback-trigger'"
                    )
                    == "1",
                )

                def claim(port, token, tenant, worker, seconds=30):
                    return call(
                        port,
                        "POST",
                        tenant + "/outbox/claim",
                        token,
                        dict(worker_id=worker, lease_seconds=seconds),
                    )

                def ack(port, token, tenant, worker, delivery, expected=200):
                    return call(
                        port,
                        "POST",
                        tenant + "/outbox/" + delivery["event"]["event_id"] + "/ack",
                        token,
                        dict(worker_id=worker, lease_token=delivery["lease_token"]),
                        expected=expected,
                    )

                initial = claim(a, token_a, ta, "initial")
                ack(b, survivor["api_key"], ta, "initial", initial, 409)
                ack(b, token_b, ta, "initial", initial, 403)
                ack(b, token_a, ta, "initial", initial)
                ack(a, token_a, ta, "initial", initial)
                drained = [initial["event"]]
                for _ in range(30):
                    delivery = claim(a, token_a, ta, "drain")
                    if delivery["event"] is None:
                        break
                    check(
                        "outbox contains only the authorized tenant",
                        delivery["event"]["payload"]["tenant_id"] == domains[0],
                    )
                    drained.append(delivery["event"])
                    ack(b, token_a, ta, "drain", delivery)
                else:
                    raise AssertionError("outbox failed to drain")
                check(
                    "all acknowledged events stay drained",
                    claim(b, token_a, ta, "drain")["event"] is None,
                )
                own_b = claim(b, token_b, tb, "tenant-b")
                check(
                    "other tenant retained its own pending event",
                    own_b["event"]["payload"]["tenant_id"] == domains[1],
                )
                ack(a, token_b, tb, "tenant-b", own_b)
                call(
                    a,
                    "POST",
                    ta + "/projects",
                    token_a,
                    dict(id="single-delivery"),
                    "single-delivery",
                    201,
                )
                barrier = threading.Barrier(8)

                def consumer(index):
                    barrier.wait(timeout=10)
                    return request(
                        a if index % 2 else b,
                        "POST",
                        ta + "/outbox/claim",
                        token_a,
                        dict(worker_id="consumer-" + str(index), lease_seconds=30),
                    )

                with ThreadPoolExecutor(max_workers=8) as pool:
                    deliveries = list(pool.map(consumer, range(8)))
                check(
                    "concurrent consumers have one leased event",
                    all(status == 200 for status, _ in deliveries)
                    and sum(body["event"] is not None for _, body in deliveries) == 1,
                )
                winner = next(
                    index
                    for index, (_, body) in enumerate(deliveries)
                    if body["event"] is not None
                )
                ack(b, token_a, ta, "consumer-" + str(winner), deliveries[winner][1])
                call(
                    a,
                    "POST",
                    ta + "/projects",
                    token_a,
                    dict(id="expiry-delivery"),
                    "expiry-delivery",
                    201,
                )
                expired = claim(a, token_a, ta, "old-worker", 1)
                sys.path.insert(
                    0, str(Path(__file__).resolve().parents[2] / "examples")
                )
                from catalog_outbox_consumer import apply_event

                projection = root / "consumer.sqlite"
                call(
                    a,
                    "PATCH",
                    ta + "/projects/expiry-delivery",
                    token_a,
                    dict(expected_revision=1, labels={"projection": "latest"}),
                    "expiry-update",
                )
                newer = claim(b, token_a, ta, "projection-newer")
                check(
                    "consumer receives the newer revision while the old event is leased",
                    newer["event"]["payload"]["revision"] == 2,
                )
                check(
                    "external consumer commits the newer event first",
                    apply_event(projection, newer["event"]),
                )
                ack(a, token_a, ta, "projection-newer", newer)
                check(
                    "external consumer records the delayed earlier event",
                    apply_event(projection, expired["event"]),
                )
                time.sleep(1.2)
                renewed = claim(b, token_a, ta, "new-worker", 30)
                check(
                    "expired lease redelivers the same immutable event",
                    expired["event"] == renewed["event"]
                    and expired["lease_token"] != renewed["lease_token"],
                )
                check(
                    "redelivered event produces no duplicate consumer side effect",
                    not apply_event(projection, renewed["event"]),
                )
                with sqlite3.connect(projection) as connection:
                    check(
                        "consumer keeps two unique event receipts and the exact highest revision",
                        connection.execute(
                            "SELECT count(*) FROM consumed_events"
                        ).fetchone()[0]
                        == 2
                        and json.loads(
                            connection.execute(
                                "SELECT metadata_json FROM resource_metadata"
                            ).fetchone()[0]
                        )
                        == newer["event"]["payload"],
                    )
                ack(a, token_a, ta, "old-worker", expired, 409)
                ack(a, token_a, ta, "new-worker", renewed)
                call(
                    a,
                    "POST",
                    ta + "/projects",
                    token_a,
                    dict(id="consumer-cli"),
                    "consumer-cli",
                    201,
                )
                consumer_program = (
                    Path(__file__).resolve().parents[2]
                    / "examples"
                    / "catalog_outbox_consumer.py"
                )
                consumed = subprocess.run(
                    [
                        sys.executable,
                        str(consumer_program),
                        "--url",
                        f"http://127.0.0.1:{b}",
                        "--tenant",
                        domains[0],
                        "--worker",
                        "normal-consumer",
                        "--database",
                        str(projection),
                    ],
                    env=dict(os.environ, CITADEL_API_TOKEN=worker["api_key"]),
                    text=True,
                    capture_output=True,
                    timeout=15,
                )
                check(
                    "reference consumer runs through normal claim and ack routes",
                    consumed.returncode == 0 and json.loads(consumed.stdout)["applied"],
                )

                lost_body = dict(
                    expected_revision=current["revision"],
                    labels={"caller": "disappeared"},
                )
                raw = json.dumps(lost_body).encode()
                with socket.create_connection(("127.0.0.1", a), timeout=5) as sender:
                    sender.sendall(
                        (
                            f"PATCH {project} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token_a}\r\nIdempotency-Key: lost-response\r\nContent-Type: application/json\r\nContent-Length: {len(raw)}\r\n\r\n"
                        ).encode()
                        + raw
                    )
                    deadline = time.monotonic() + 5
                    while (
                        sql(
                            "SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='lost-response'"
                        )
                        != "1"
                        and time.monotonic() < deadline
                    ):
                        time.sleep(0.03)
                    check(
                        "unread caller response still has a committed receipt",
                        sql(
                            "SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='lost-response'"
                        )
                        == "1",
                    )
                process_a.kill()
                process_a.wait(timeout=5)
                a, _ = servers.enter_context(server_process(str(api), first, env))
                current = call(a, "PATCH", project, token_a, lost_body, "lost-response")
                check(
                    "restart returns original result without a second event",
                    current["labels"] == lost_body["labels"]
                    and sql(
                        "SELECT count(*) FROM citadel_state.catalog_outbox WHERE operation_id='lost-response'"
                    )
                    == "1",
                )
                check(
                    "other replica sees recovered operation result",
                    call(b, "GET", project, token_a) == current,
                )
                pending = claim(b, token_a, ta, "retained-worker")
                docker("stop", "--time", "1", name)
                for port in (a, b):
                    call(port, "GET", project, token_a, expected=503)
                    call(
                        port,
                        "PATCH",
                        project,
                        token_a,
                        dict(
                            expected_revision=current["revision"],
                            labels={"outage": "forbidden"},
                        ),
                        "outage-operation",
                        503,
                    )
                    call(
                        port,
                        "GET",
                        ta + "/operations/lost-response",
                        token_a,
                        expected=503,
                    )
                ready_ack = request(
                    b,
                    "POST",
                    ta + "/outbox/" + pending["event"]["event_id"] + "/ack",
                    token_a,
                    dict(
                        worker_id="retained-worker", lease_token=pending["lease_token"]
                    ),
                )
                check(
                    "outbox acknowledgement refuses unavailable database",
                    ready_ack[0] == 503,
                )
                docker("start", name)
                ready()
                check(
                    "database restart preserves exact committed labels",
                    call(a, "GET", project, token_a)
                    == call(b, "GET", project, token_a)
                    == current,
                )
                check(
                    "invoice remains exact after API and database restarts",
                    call(
                        a,
                        "POST",
                        "/api/v1/records/catalog-invoice/decrypt",
                        body=record_payload,
                    )["plaintext"]
                    == message,
                )
                call(
                    a, "GET", ta + "/operations/outage-operation", token_a, expected=404
                )
                check(
                    "outage produced no hidden event",
                    sql(
                        "SELECT count(*) FROM citadel_state.catalog_outbox WHERE operation_id='outage-operation'"
                    )
                    == "0",
                )
                ack(a, token_a, ta, "retained-worker", pending)
                victim = call(
                    a,
                    "POST",
                    "/api/auth/keys",
                    body=dict(
                        name="revoked-outbox-worker",
                        scopes=["outbox-deliver"],
                        allowed_domains=[domains[0]],
                    ),
                    expected=201,
                )
                call(
                    a,
                    "POST",
                    ta + "/projects",
                    token_a,
                    dict(id="revoked-worker-event"),
                    "revoked-worker-event",
                    201,
                )
                worker_token = victim["api_key"]
                call(b, "GET", ta, worker_token, expected=403)
                call(b, "GET", ta + "/operations/revoked-worker-event", worker_token, expected=403)
                call(b, "POST", ta + "/projects", worker_token, dict(id="unauthorized-project"), expected=403)
                call(b, "POST", tb + "/outbox/claim", worker_token, dict(worker_id="outside", lease_seconds=1), expected=403)
                revoked_delivery = claim(a, worker_token, ta, "revoked-worker", 1)
                call(a, "DELETE", "/api/auth/keys/" + victim["key_id"])
                ack(b, victim["api_key"], ta, "revoked-worker", revoked_delivery, 401)
                call(
                    b,
                    "GET",
                    ta + "/operations/revoked-worker-event",
                    victim["api_key"],
                    expected=401,
                )
                time.sleep(1.2)
                surviving_delivery = claim(
                    b, survivor["api_key"], ta, "surviving-worker"
                )
                check(
                    "surviving worker recovers the revoked worker's expired event",
                    surviving_delivery["event"] == revoked_delivery["event"],
                )
                ack(a, survivor["api_key"], ta, "surviving-worker", surviving_delivery)
                sql(
                    "UPDATE citadel_state.catalog_schema SET version=999 WHERE singleton=true"
                )
                call(a, "GET", project, token_a, expected=503)
                call(
                    b,
                    "POST",
                    ta + "/outbox/claim",
                    token_a,
                    dict(worker_id="wrong-schema", lease_seconds=30),
                    expected=503,
                )
                sql(
                    "UPDATE citadel_state.catalog_schema SET version=3 WHERE singleton=true"
                )
                check(
                    "supported schema restoration recovers exact committed metadata",
                    call(b, "GET", project, token_a) == current,
                )
                started = time.monotonic()
                docker("pause", name)
                try:
                    call(a, "GET", project, token_a, expected=503)
                    elapsed = time.monotonic() - started
                    results["paused_metadata_seconds"] = elapsed
                    check(
                        "paused metadata database returns denial within ten seconds",
                        elapsed < 10,
                    )
                finally:
                    docker("unpause", name)
                check(
                    "suspension recovery preserves exact metadata",
                    call(b, "GET", project, token_a) == current,
                )
            marker = (second / "resource-collections.json").read_bytes()

            def refused(arguments, configuration, label):
                response = subprocess.run(
                    [str(api), *arguments],
                    env=dict(
                        configuration, CITADEL_DATA_DIR=str(second), CITADEL_PORT="0"
                    ),
                    capture_output=True,
                    timeout=12,
                )
                check(label, response.returncode != 0)
                check(
                    "refused startup preserves retained catalog binding",
                    (second / "resource-collections.json").read_bytes() == marker,
                )

            refused(
                [],
                dict(env, CITADEL_METADATA_STORE="file"),
                "bound metadata refuses switching to the local file profile",
            )
            sql(
                "ALTER TABLE citadel_state.catalog_outbox RENAME TO retained_catalog_outbox"
            )
            refused([], env, "missing outbox refuses service startup")
            refused(
                ["--init-postgres-catalog"],
                env,
                "initialization refuses to recreate missing outbox history",
            )
            check(
                "missing outbox history remains absent after failed initialization",
                sql("SELECT to_regclass('citadel_state.catalog_outbox') IS NULL")
                == "t",
            )
            sql(
                "ALTER TABLE citadel_state.retained_catalog_outbox RENAME TO catalog_outbox"
            )
            sql("ALTER TABLE citadel_state.catalogs RENAME TO retained_catalogs")
            refused([], env, "missing catalog refuses service startup")
            refused(
                ["--init-postgres-catalog"],
                env,
                "initialization refuses to recreate enrolled missing metadata",
            )
            check(
                "missing catalog remains absent after failed initialization",
                sql("SELECT to_regclass('citadel_state.catalogs') IS NULL") == "t",
            )
            sql("ALTER TABLE citadel_state.retained_catalogs RENAME TO catalogs")
            with server_process(str(api), second, env) as (restored, _):
                check(
                    "restored metadata and outbox tables recover exact original state",
                    call(restored, "GET", project, token_a) == current,
                )
            if retained_checkpoint:
                checkpoint = Path(env["CITADEL_POSTGRES_CATALOG_CHECKPOINT"])
                def snapshot(label):
                    raw = subprocess.check_output(["docker", "exec", name, "pg_dump", "-U", "postgres", "--schema=citadel_state", "--clean", "--if-exists"])
                    destination = output.parent / (output.stem + "-" + label + ".sql")
                    destination.write_bytes(raw)
                    results.setdefault("snapshots", []).append(dict(file=destination.name, sha256=hashlib.sha256(raw).hexdigest()))
                    return raw

                def restore(raw):
                    subprocess.run(["docker", "exec", "-i", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1"], input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)

                older = snapshot("before")
                with server_process(str(api), second, env) as (protected, _):
                    import fcntl
                    with Path(str(checkpoint) + ".lock").open("r+b") as held:
                        fcntl.flock(held, fcntl.LOCK_EX)
                        before_wait = time.monotonic()
                        call(protected, "GET", project, token_a, expected=503)
                        check("external checkpoint contention returns bounded denial", time.monotonic() - before_wait < 6)
                    check("releasing checkpoint lease recovers exact original metadata", call(protected, "GET", project, token_a) == current)
                    retained.chmod(0o500)
                    try:
                        uncertain = dict(expected_revision=current["revision"], labels={"checkpoint": "recovered"})
                        call(protected, "PATCH", project, token_a, uncertain, "checkpoint-publication", expected=503)
                        check("failed checkpoint publication does commit the unacknowledged database operation", sql("SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='checkpoint-publication'") == "1")
                        call(protected, "GET", project, token_a, expected=503)
                    finally:
                        retained.chmod(0o700)
                    current = call(protected, "PATCH", project, token_a, uncertain, "checkpoint-publication")
                    check("retry publishes the retained floor and returns the original operation", current["labels"] == {"checkpoint": "recovered"} and sql("SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='checkpoint-publication'") == "1")
                    latest = snapshot("after")
                    retained_bytes = checkpoint.read_bytes()
                    restore(older)
                    call(protected, "GET", project, token_a, expected=503)
                    call(protected, "GET", ta + "/operations/checkpoint-publication", token_a, expected=503)
                    call(protected, "PATCH", project, token_a, uncertain, "checkpoint-publication", expected=503)
                    check("stale restore remains unchanged after denied retry", sql("SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='checkpoint-publication'") == "0")
                refused([], env, "older complete database snapshot refuses service startup")
                privileged = dict(env, CITADEL_POSTGRES_URL=owner_url)
                refused(["--init-postgres-catalog"], privileged, "administrator initialization cannot reset an enrolled floor to stale state")
                check("denied stale restore preserves independent checkpoint bytes", checkpoint.read_bytes() == retained_bytes)
                restore(pre_enrollment_backup)
                refused([], env, "pre-enrollment schema-v1 snapshot refuses service startup")
                refused(["--init-postgres-catalog"], privileged, "initialization refuses lowering retained floor through schema-v1 reenrollment")
                check("failed stale migration rolls back schema upgrade", sql("SELECT version FROM citadel_state.catalog_schema WHERE singleton=true") == "1")
                restore(latest)
                with server_process(str(api), second, env) as (protected, _):
                    check("qualified database snapshot recovers exact post-checkpoint metadata", call(protected, "GET", project, token_a) == current)
                    checkpoint.rename(checkpoint.with_suffix(".saved"))
                    call(protected, "GET", project, token_a, expected=503)
                    refused([], env, "missing checkpoint refuses service startup")
                    refused(["--init-postgres-catalog"], privileged, "initialization cannot recreate a lost enrolled checkpoint")
                    checkpoint.with_suffix(".saved").rename(checkpoint)
                    missing = dict(env)
                    missing.pop("CITADEL_POSTGRES_CATALOG_CHECKPOINT")
                    refused([], missing, "enrolled database refuses a replica without checkpoint configuration")
                    sql("UPDATE citadel_state.catalogs SET payload=convert_to((convert_from(payload,'UTF8')::jsonb)::text,'UTF8')")
                    check("canonical catalog digest accepts reordered equivalent JSON", call(protected, "GET", project, token_a) == current)
                    sql("UPDATE citadel_state.catalogs SET payload=convert_to(jsonb_set(convert_from(payload,'UTF8')::jsonb, ARRAY['resources','" + project.removeprefix('/api/v2/kms/') + "','labels'], '{\"checkpoint\":\"altered\"}'::jsonb)::text,'UTF8')")
                    call(protected, "GET", project, token_a, expected=503)
                    restore(latest)
                    check("same-generation payload replacement is detected and exact retained data recovers", call(protected, "GET", project, token_a) == current)
                    call(protected, "PATCH", project, token_a, uncertain, "checkpoint-publication")
                    check("recovery retry preserves one original receipt", sql("SELECT count(*) FROM citadel_state.catalog_operations WHERE operation_id='checkpoint-publication'") == "1")
                if previous_api:
                    # Versions 2 and 3 share a row layout; exercise the prior writer on these rows.
                    sql("UPDATE citadel_state.catalog_schema SET version=2 WHERE singleton=true")
                    with server_process(str(previous_api), second, env) as (previous, _):
                        check("schema-v2 writer reads retained pre-upgrade state", call(previous, "GET", project, token_a) == current)
                        call(previous, "POST", ta + "/projects", token_a, {"id":"rolling-upgrade"}, "rolling-upgrade", expected=201)
                        before_upgrade = checkpoint.read_bytes()
                        claimed = claim(previous, token_a, ta, "rolling-worker")
                        check("previous writer obtains a real lease", claimed["event"] is not None)
                        check("previous writer lease leaves the retained generation unchanged", checkpoint.read_bytes() == before_upgrade)
                        migration = initialize_component("--init-postgres-catalog", privileged)
                        check("explicit migration upgrades populated schema-v2 with its lease", migration.returncode == 0 and sql("SELECT version FROM citadel_state.catalog_schema WHERE singleton=true") == "3")
                        ack(previous, token_a, ta, "rolling-worker", claimed, expected=503)
                        call(previous, "POST", ta + "/outbox/claim", token_a, {"worker_id":"rolling-worker","lease_seconds":30}, expected=503)
                    with server_process(str(api), second, env) as (upgraded, _):
                        check("upgraded writer reads identical retained metadata", call(upgraded, "GET", project, token_a) == current)
                        ack(upgraded, token_a, ta, "rolling-worker", claimed)
                        check("new writer acknowledges prior lease and advances floor", checkpoint.read_bytes() != before_upgrade)
                    results["previous_api_sha256"] = hashlib.sha256(previous_api.read_bytes()).hexdigest()
                from catalog_delivery_recovery import verify_delivery_floor
                with server_process(str(api), second, env) as (protected, _):
                    verify_delivery_floor(protected, ta, token_a, checkpoint, call, claim, ack, snapshot, restore, check)
                    from catalog_checkpoint_withdrawal import verify_checkpoint_withdrawal

                    def recover_invoice():
                        recovered = call(protected, "POST", "/api/v1/records/catalog-invoice/decrypt", body=record_payload)
                        check("exact original invoice survives catalog authority withdrawal", recovered["plaintext"] == message)

                    current = verify_checkpoint_withdrawal(
                        port=protected, project=project, tenant=ta, token=token_a,
                        revoked_token=worker_token, checkpoint=checkpoint, current=current,
                        request=request, call=call, sql=sql, check=check,
                        recover_invoice=recover_invoice,
                        controls=results.setdefault("checkpoint_withdrawal_controls", []),
                    )
                results["retained_checkpoint"] = json.loads(checkpoint.read_text())
            if retained_checkpoint:
                check("validated enrollment upgrades the original replica marker", json.loads((first / "resource-collections.json").read_text())["checkpoint_path"] == str(checkpoint))
            results["ledger_count"] = int(
                sql("SELECT count(*) FROM citadel_state.catalog_operations")
            )
            results["event_count"] = int(
                sql("SELECT count(*) FROM citadel_state.catalog_outbox")
            )
            check(
                "every committed metadata operation has one durable event",
                results["ledger_count"] == results["event_count"],
            )
        results["result"] = "PASS"
    except Exception as error:
        results["error"] = str(error).replace(password, "[password]")
        raise
    finally:
        if created:
            results["database_removed"] = (
                subprocess.run(
                    ["docker", "rm", "--force", name], capture_output=True
                ).returncode
                == 0
            )
        results["finished_utc"] = datetime.now(timezone.utc).isoformat()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--retained-checkpoint", action="store_true")
    parser.add_argument("--retained-replay-checkpoint", action="store_true")
    parser.add_argument("--previous-api", type=Path, help="Exercise a live schema-v2 writer during a retained catalog upgrade")
    args = parser.parse_args()
    if args.previous_api and not args.retained_checkpoint:
        parser.error("--previous-api requires --retained-checkpoint")
    run(args.api.resolve(), args.output, args.cli.resolve() if args.cli else None, args.retained_checkpoint, args.retained_replay_checkpoint, args.previous_api.resolve() if args.previous_api else None)
