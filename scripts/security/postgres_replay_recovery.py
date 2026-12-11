"""Exercise PostgreSQL replay through two API processes and a disposable database."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from replica_revocation import request, server_process


def run(api, probe, output, retained_checkpoint=False):
    results = dict(result="FAIL", requirements=["G44", "G45"], checks=[],
                   started_utc=datetime.now(timezone.utc).isoformat(),
                   api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
                   probe_sha256=hashlib.sha256(probe.read_bytes()).hexdigest(),
                   boundaries=["One Linux kernel", "PostgreSQL loopback only",
                               "Separate local key stores copied from a stopped fixture",
                               "Replay state only; key state and credentials retain existing adapters"])
    name = "citadel-a4-pg-" + secrets.token_hex(5)
    password = secrets.token_hex(24)
    created = False
    cached = None

    def docker(*args):
        return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        results["checks"].append(label)
        print("PASS", label, flush=True)

    def sql(statement):
        return docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-At", "-c", statement)

    def snapshot(label):
        raw = subprocess.check_output(["docker", "exec", name, "pg_dump", "-U", "postgres", "--schema=citadel_state", "--clean", "--if-exists"])
        destination = output.parent / (output.stem + "-" + label + ".sql")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        results.setdefault("snapshots", []).append(dict(file=destination.name, sha256=hashlib.sha256(raw).hexdigest()))
        return raw

    def restore(raw):
        subprocess.run(["docker", "exec", "-i", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1"], input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)

    def probe_claim(configuration, key, expected):
        response = subprocess.run([str(probe), "--claim", key, "60"], env=configuration, capture_output=True, text=True, timeout=12)
        check("direct claim reports " + expected, response.returncode == 0 and response.stdout.strip() == expected)

    try:
        results["database_image"] = docker("image", "inspect", "postgres:16-alpine", "--format", "{{.Id}}")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            database_port = listener.getsockname()[1]
        docker("run", "--detach", "--name", name, "--memory", "192m", "--cpus", "1",
               "-e", "POSTGRES_PASSWORD=" + password,
               "-p", f"127.0.0.1:{database_port}:5432", "postgres:16-alpine")
        created = True
        ready = False
        for _ in range(100):
            response = subprocess.run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                                      capture_output=True)
            if response.returncode == 0:
                ready = True
                break
            time.sleep(.1)
        check("disposable PostgreSQL becomes ready", ready)
        port = int(docker("port", name, "5432/tcp").rsplit(":", 1)[1])
        connection = f"host=127.0.0.1 port={port} user=postgres password={password} dbname=postgres"
        master, admin = secrets.token_bytes(32), secrets.token_hex(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
                   CITADEL_REPLAY_STORE="postgres", CITADEL_POSTGRES_URL=connection,
                   CITADEL_POSTGRES_REPLAY_NAMESPACE=name, CITADEL_RATE_LIMIT_RPS="1000",
                   CITADEL_RATE_LIMIT_BURST="10000",
                   CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())

        def startup_refuses(arguments, directory, expected, override=None):
            response = subprocess.run([str(api), *arguments],
                                      env=dict(env if override is None else override, CITADEL_DATA_DIR=str(directory), CITADEL_PORT="0"),
                                      capture_output=True, text=True, timeout=12)
            check(expected, response.returncode != 0 and expected in response.stderr)

        with tempfile.TemporaryDirectory(prefix="citadel-pg-replay-") as temporary:
            root = Path(temporary)
            first, second = root / "a", root / "b"
            startup_refuses([], first, "PostgreSQL replay schema unavailable")
            pre_enrollment = None
            cached = None
            if retained_checkpoint:
                initialized = subprocess.run([str(api), "--init-postgres-replay"], env=env, capture_output=True)
                check("original schema-v1 deployment initializes before checkpoint enrollment", initialized.returncode == 0)
                with server_process(str(api), first, env):
                    check("original local replay binding has no checkpoint directory", "checkpoint_directory" not in json.loads((first / "postgres-replay-binding.json").read_text()))
                cached = subprocess.Popen([str(probe), "--wait-claim"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                check("cached schema-v1 adapter is ready before enrollment", cached.stdout.readline().strip() == "READY_CLAIM")
                pre_enrollment = snapshot("pre-enrollment")
                retained = root / "retained"
                retained.mkdir(mode=0o700)
                env["CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR"] = str(retained)
            initialization = subprocess.run([str(api), "--init-postgres-replay"], env=env, capture_output=True)
            check("explicit database initialization succeeds", initialization.returncode == 0)
            initialization = subprocess.run([str(api), "--init-postgres-replay"], env=env, capture_output=True)
            check("explicit initialization retry preserves schema", initialization.returncode == 0)
            if cached is not None:
                cached.stdin.write("enrolled\n")
                cached.stdin.flush()
                stdout, stderr = cached.communicate(timeout=12)
                results["cached_adapter"] = dict(exit=cached.returncode, stdout=stdout, stderr=stderr)
                check("cached unprotected adapter denies after enrollment", cached.returncode == 0 and "PASS cached" in stdout)
            with server_process(str(api), first, env) as (a, _):
                parent = None
                for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
                    spec = dict(name="postgres-" + kind, key_type=kind)
                    if parent:
                        spec["parent_id"] = parent
                    status, body = request(a, "POST", "/api/keys", admin, spec)
                    check("create " + kind, status == 201)
                    parent = body["key_id"]
                    check("activate " + kind,
                          request(a, "POST", f"/api/keys/{parent}/activate", admin, {})[0] == 200)
                plaintext = base64.b64encode(b"Two-process invoice " + secrets.token_bytes(32)).decode()
                associated = dict(aad="postgres", context="replay")

                def encrypt(port):
                    status, blob = request(port, "POST", f"/api/keys/{parent}/encrypt", admin,
                                           dict(associated, plaintext=plaintext))
                    check("encrypt exact fixture", status == 200)
                    return blob

                blob = encrypt(a)
                released_blob = encrypt(a)
                outage_blob = encrypt(a)
                identity_blob = encrypt(a)
                deadline_blob = encrypt(a)
                if retained_checkpoint:
                    rollback_unused_blob = encrypt(a)
                    publication_blob = encrypt(a)
            shutil.copytree(first, second)
            with server_process(str(api), first, env) as (a, process_a), \
                    server_process(str(api), second, env) as (b, process_b):
                payload = dict(associated, blob=blob)
                older = snapshot("before-claim") if retained_checkpoint else None
                barrier = threading.Barrier(16)

                def contender(index):
                    barrier.wait(timeout=15)
                    return request(a if index % 2 else b, "POST", "/api/decrypt", admin, payload)

                with ThreadPoolExecutor(max_workers=16) as pool:
                    responses = list(pool.map(contender, range(16)))
                results["paired_claim_statuses"] = [status for status, _ in responses]
                winners = [body for status, body in responses if status == 200]
                check("exactly one cross-process claim succeeds", len(winners) == 1)
                check("winner recovers exact original invoice", winners[0].get("plaintext") == plaintext)
                check("fifteen losing claims return no plaintext", all(
                    status == 400 and "plaintext" not in body for status, body in responses if status != 200))
                if retained_checkpoint:
                    latest = snapshot("acknowledged-claim")
                    namespace_hash = hashlib.sha256(name.encode()).hexdigest()
                    checkpoint = retained / (namespace_hash + ".json")
                    retained_bytes = checkpoint.read_bytes()
                    restore(older)
                    for port in (a, b):
                        status, body = request(port, "POST", "/api/decrypt", admin, payload)
                        check("whole stale database restore cannot repeat acknowledged decrypt", status == 400 and "plaintext" not in body)
                    status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=rollback_unused_blob))
                    check("stale replay namespace also refuses a fresh message", status == 400 and "plaintext" not in body)
                    startup_refuses([], root / "stale-new-replica", "PostgreSQL replay retained checkpoint")
                    startup_refuses(["--init-postgres-replay"], first, "PostgreSQL replay retained checkpoint")
                    check("stale restore leaves retained checkpoint bytes intact", checkpoint.read_bytes() == retained_bytes)
                    restore(pre_enrollment)
                    startup_refuses([], root / "pre-enrollment-replica", "PostgreSQL replay checkpoint requires explicit enrollment")
                    startup_refuses(["--init-postgres-replay"], first, "PostgreSQL replay retained checkpoint")
                    check("refused stale migration rolls schema upgrade back", sql("SELECT version FROM citadel_state.schema_version WHERE component='replay'") == "1")
                    restore(latest)
                    for port in (a, b):
                        status, body = request(port, "POST", "/api/decrypt", admin, payload)
                        check("qualified database recovery preserves replay denial", status == 400 and "plaintext" not in body)
                    status, body = request(b, "POST", "/api/decrypt", admin, dict(associated, blob=rollback_unused_blob))
                    check("qualified recovery permits exact previously unclaimed invoice", status == 200 and body.get("plaintext") == plaintext)
                    without = dict(env)
                    without.pop("CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR")
                    startup_refuses([], root / "unconfigured-replica", "PostgreSQL replay retained checkpoint required", without)
                    saved = checkpoint.with_suffix(".saved")
                    checkpoint.rename(saved)
                    status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=publication_blob))
                    check("missing replay checkpoint denies without plaintext", status == 400 and "plaintext" not in body)
                    startup_refuses(["--init-postgres-replay"], first, "PostgreSQL replay retained checkpoint")
                    saved.rename(checkpoint)
                    namespace_condition = "namespace=decode('" + namespace_hash + "','hex')"
                    before_claims = int(sql("SELECT count(*) FROM citadel_state.replay_claims WHERE " + namespace_condition))
                    before_revision = json.loads(checkpoint.read_text())["revision"]
                    retained.chmod(0o500)
                    try:
                        status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=publication_blob))
                        check("checkpoint write failure returns no plaintext", status == 400 and "plaintext" not in body)
                    finally:
                        retained.chmod(0o700)
                    committed_revision = int(sql("SELECT checkpoint_revision FROM citadel_state.replay_namespaces WHERE " + namespace_condition))
                    check("failed checkpoint publication committed one unacknowledged claim", int(sql("SELECT count(*) FROM citadel_state.replay_claims WHERE " + namespace_condition)) == before_claims + 1 and committed_revision > before_revision and json.loads(checkpoint.read_text())["revision"] == before_revision)
                    for port in (a, b):
                        status, body = request(port, "POST", "/api/decrypt", admin, dict(associated, blob=publication_blob))
                        check("exact retry reconciles uncertain claim and retains denial", status == 400 and "plaintext" not in body)
                    check("exact retries synchronize the same committed generation without duplicate claims", json.loads(checkpoint.read_text())["revision"] == committed_revision and int(sql("SELECT count(*) FROM citadel_state.replay_claims WHERE " + namespace_condition)) == before_claims + 1)
                    check("validated enrollment upgrades original local replay marker", json.loads((first / "postgres-replay-binding.json").read_text())["checkpoint_directory"] == str(retained))
                # Alter authenticated context while retaining identical ciphertext,
                # nonce and tag. The failed attempt must release its own claim.
                status, body = request(a, "POST", "/api/decrypt", admin,
                                       dict(associated, blob=released_blob, context="wrong-context"))
                check("wrong context fails without plaintext", status == 400 and "plaintext" not in body)
                status, body = request(b, "POST", "/api/decrypt", admin, dict(associated, blob=released_blob))
                check("failed attempt releases claim for exact valid message", status == 200 and body.get("plaintext") == plaintext)
                docker("stop", "--time", "1", name)
                for port in (a, b):
                    status, body = request(port, "POST", "/api/decrypt", admin, dict(associated, blob=outage_blob))
                    check("database outage denies without plaintext", status == 400 and "plaintext" not in body)
                check("both APIs remain alive through database outage",
                      process_a.poll() is None and process_b.poll() is None)
                docker("start", name)
                for _ in range(100):
                    if subprocess.run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                                      capture_output=True).returncode == 0:
                        break
                    time.sleep(.1)
                status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=outage_blob))
                check("reconnected database permits previously denied fresh message", status == 200 and body.get("plaintext") == plaintext)
                for port in (a, b):
                    status, body = request(port, "POST", "/api/decrypt", admin, payload)
                    check("database restart preserves successful replay denial", status == 400 and "plaintext" not in body)
                namespace_hash = hashlib.sha256(name.encode()).hexdigest()
                authority = docker("exec", name, "psql", "-U", "postgres", "-At", "-c",
                                   "SELECT encode(authority,'hex') FROM citadel_state.replay_namespaces "
                                   f"WHERE namespace=decode('{namespace_hash}','hex')")
                docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                       "UPDATE citadel_state.replay_namespaces SET authority=decode(repeat('ab',16),'hex') "
                       f"WHERE namespace=decode('{namespace_hash}','hex')")
                for port in (a, b):
                    status, body = request(port, "POST", "/api/decrypt", admin, dict(associated, blob=identity_blob))
                    check("running API denies changed replay authority", status == 400 and "plaintext" not in body)
                docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                       f"UPDATE citadel_state.replay_namespaces SET authority=decode('{authority}','hex') "
                       f"WHERE namespace=decode('{namespace_hash}','hex')")
                status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=identity_blob))
                check("restored authority permits exact previously denied message", status == 200 and body.get("plaintext") == plaintext)
                deadline_env = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=name + "-deadline")
                initialized = subprocess.run([str(api), "--init-postgres-replay"], env=deadline_env, capture_output=True)
                check("deadline probe namespace initialized", initialized.returncode == 0)
                with subprocess.Popen([str(probe), "--deadline"], env=deadline_env, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as deadline_probe:
                    check("deadline probe ready before suspension", deadline_probe.stdout.readline().strip() == "READY_PAUSE")
                    docker("pause", name)
                    try:
                        deadline_probe.stdin.write("paused\n")
                        deadline_probe.stdin.flush()
                        started = time.monotonic()
                        status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=deadline_blob))
                        elapsed = time.monotonic() - started
                        results["paused_api_seconds"] = elapsed
                        check("paused database returns denial within ten seconds",
                              elapsed < 10 and status == 400 and "plaintext" not in body)
                        deadline_report = deadline_probe.stdout.readline().strip()
                        ready = deadline_probe.stdout.readline().strip()
                        check("bounded worker probe reaches its deadline", deadline_report.startswith("PASS deadline_seconds=") and ready == "READY_RESUME")
                    finally:
                        docker("unpause", name)
                    deadline_probe.stdin.write("resumed\n")
                    deadline_probe.stdin.flush()
                    stdout, stderr = deadline_probe.communicate(timeout=20)
                    results["deadline_probe"] = dict(report=deadline_report, stdout=stdout, stderr=stderr,
                                                      exit=deadline_probe.returncode)
                    check("suspended workers recover and retain late commits safely", deadline_probe.returncode == 0)
                status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=deadline_blob))
                check("resumed call returns only committed exact plaintext or retained denial",
                      (status == 200 and body.get("plaintext") == plaintext) or (status == 400 and "plaintext" not in body))
                status, body = request(b, "POST", "/api/decrypt", admin, dict(associated, blob=deadline_blob))
                check("resumed message remains denied on the other process", status == 400 and "plaintext" not in body)
                process_a.kill()
                process_a.wait(timeout=5)
                process_b.kill()
                process_b.wait(timeout=5)
            with server_process(str(api), second, env) as (b, _):
                status, body = request(b, "POST", "/api/decrypt", admin, payload)
                check("API hard restart retains shared replay denial", status == 400 and "plaintext" not in body)
            startup_refuses([], second, "Enrolled PostgreSQL replay store cannot switch replay providers",
                            dict(env, CITADEL_REPLAY_STORE="file"))
            different = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=name + "-different")
            initialized = subprocess.run([str(api), "--init-postgres-replay"], env=different, capture_output=True)
            check("separate replay namespace initialized", initialized.returncode == 0)
            startup_refuses([], second, "PostgreSQL replay deployment identity differs", different)
            docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c", "CREATE DATABASE replacement")
            replacement = dict(env, CITADEL_POSTGRES_URL=connection.replace("dbname=postgres", "dbname=replacement"))
            replacement_initialization = dict(replacement)
            replacement_initialization.pop("CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR", None)
            initialized = subprocess.run([str(api), "--init-postgres-replay"], env=replacement_initialization, capture_output=True)
            check("replacement database initialized with a different authority", initialized.returncode == 0)
            startup_refuses([], second, "PostgreSQL replay checkpoint requires explicit enrollment" if retained_checkpoint else "PostgreSQL replay deployment identity differs", replacement)
            unbound = Path(temporary) / "unbound-copy"
            shutil.copytree(second, unbound)
            (unbound / "postgres-replay-binding.json").unlink()
            startup_refuses([], unbound, "PostgreSQL replay cannot enroll an existing unbound file deployment")
            legacy = Path(temporary) / "previous-file-profile"
            shutil.copytree(unbound, legacy)
            with server_process(str(api), legacy, dict(env, CITADEL_REPLAY_STORE="file")) as (legacy_port, _):
                status, body = request(legacy_port, "POST", "/api/decrypt", admin, payload)
                check("legacy file profile consumes exact fixture before migration attempt",
                      status == 200 and body.get("plaintext") == plaintext)
            startup_refuses([], legacy, "PostgreSQL replay cannot enroll an existing unbound file deployment")
            probe_env = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=name + "-probe")
            initialized = subprocess.run([str(api), "--init-postgres-replay"], env=probe_env, capture_output=True)
            check("separate probe namespace initialized", initialized.returncode == 0)
            probe_result = subprocess.run([str(probe)], env=probe_env,
                                          capture_output=True, text=True, timeout=30)
            results["owned_claim_probe"] = dict(exit=probe_result.returncode, stdout=probe_result.stdout,
                                                stderr=probe_result.stderr.replace(password, "[password]"))
            check("owner fencing expiry namespace and Tokio probe passes", probe_result.returncode == 0)
            if retained_checkpoint:
                release_env = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=name + "-release-failure")
                initialized = subprocess.run([str(api), "--init-postgres-replay"], env=release_env, capture_output=True)
                check("release failure namespace initializes", initialized.returncode == 0)
                release_probe = subprocess.Popen([str(probe), "--release-pause"], env=release_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    check("owner receipt retained before release fault", release_probe.stdout.readline().strip() == "READY_RELEASE")
                    retained.chmod(0o500)
                    try:
                        release_probe.stdin.write("release\n")
                        release_probe.stdin.flush()
                        check("release reports checkpoint publication failure", release_probe.stdout.readline().strip() == "RELEASE_REFUSED")
                    finally:
                        retained.chmod(0o700)
                    release_probe.stdin.write("retry\n")
                    release_probe.stdin.flush()
                    stdout, stderr = release_probe.communicate(timeout=12)
                    results["release_failure_probe"] = dict(exit=release_probe.returncode, stdout=stdout, stderr=stderr)
                    check("exact release retry reconciles committed removal", release_probe.returncode == 0 and "PASS exact failed-release retry" in stdout)
                finally:
                    if release_probe.poll() is None:
                        release_probe.kill()
                        release_probe.communicate(timeout=5)
                capacity_name = name + "-capacity"
                capacity_env = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=capacity_name)
                initialized = subprocess.run([str(api), "--init-postgres-replay"], env=capacity_env, capture_output=True)
                check("bounded capacity namespace initializes", initialized.returncode == 0)
                capacity_hash = hashlib.sha256(capacity_name.encode()).hexdigest()
                capacity_condition = "namespace=decode('" + capacity_hash + "','hex')"
                sql("INSERT INTO citadel_state.replay_claims(namespace,replay_key,owner,expires_at) SELECT decode('" + capacity_hash + "','hex'),decode(lpad(to_hex(i),64,'0'),'hex'),decode(repeat('11',16),'hex'),clock_timestamp()+interval '60 seconds' FROM generate_series(0,9999) AS i")
                probe_claim(capacity_env, "00" * 32, "REPLAY")
                full = subprocess.run([str(probe), "--claim", "ff" * 32, "60"], env=capacity_env, capture_output=True, text=True, timeout=12)
                check("full capacity refuses a new claim without growing state", full.returncode != 0 and "capacity exceeded" in full.stderr and sql("SELECT count(*) FROM citadel_state.replay_claims WHERE " + capacity_condition) == "10000")
                sql("UPDATE citadel_state.replay_claims SET expires_at=clock_timestamp()-interval '1 second' WHERE " + capacity_condition + " AND replay_key=decode(repeat('00',32),'hex')")
                probe_claim(capacity_env, "ff" * 32, "CLAIMED")
                check("expired cleanup frees exactly one retained slot", sql("SELECT count(*) FROM citadel_state.replay_claims WHERE " + capacity_condition) == "10000")
                sql("INSERT INTO citadel_state.replay_claims(namespace,replay_key,owner,expires_at) VALUES (decode('" + capacity_hash + "','hex'),decode(repeat('fe',32),'hex'),decode(repeat('11',16),'hex'),clock_timestamp()+interval '60 seconds')")
                too_large = subprocess.run([str(api), "--init-postgres-replay"], env=capacity_env, capture_output=True, text=True, timeout=12)
                check("explicit enrollment refuses an oversized retained claim set", too_large.returncode != 0 and "capacity exceeded" in too_large.stderr)
                sql("DELETE FROM citadel_state.replay_claims WHERE " + capacity_condition + " AND replay_key=decode(repeat('fe',32),'hex')")
                capacity_floor = retained / (capacity_hash + ".json")
                token = json.loads(capacity_floor.read_text())["token"]
                sql("UPDATE citadel_state.replay_namespaces SET checkpoint_token=decode(repeat('ab',32),'hex') WHERE " + capacity_condition)
                fork = subprocess.run([str(probe), "--claim", "fd" * 32, "60"], env=capacity_env, capture_output=True, text=True, timeout=12)
                check("same-generation divergent history token refuses a new claim", fork.returncode != 0 and "checkpoint" in fork.stderr)
                sql("UPDATE citadel_state.replay_namespaces SET checkpoint_token=decode('" + token + "','hex') WHERE " + capacity_condition)
                probe_claim(capacity_env, "ff" * 32, "REPLAY")
                restricted_name = name + "-restricted"
                restricted_env = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=restricted_name)
                initialized = subprocess.run([str(api), "--init-postgres-replay"], env=restricted_env, capture_output=True)
                check("restricted-role namespace explicitly initializes", initialized.returncode == 0)
                restricted_password = secrets.token_hex(24)
                restricted_grants = "CREATE ROLE citadel_replay_runtime LOGIN PASSWORD '" + restricted_password + "'; GRANT USAGE ON SCHEMA citadel_state TO citadel_replay_runtime; GRANT SELECT ON citadel_state.schema_version,citadel_state.replay_namespaces TO citadel_replay_runtime; GRANT UPDATE(checkpoint_revision,checkpoint_token) ON citadel_state.replay_namespaces TO citadel_replay_runtime; GRANT SELECT,INSERT,UPDATE,DELETE ON citadel_state.replay_claims TO citadel_replay_runtime"
                granted = subprocess.run(["docker", "exec", "-i", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1"], input=restricted_grants, text=True, capture_output=True)
                check("restricted runtime grants are provisioned", granted.returncode == 0)
                restricted_env["CITADEL_POSTGRES_URL"] = connection.replace("user=postgres", "user=citadel_replay_runtime").replace("password=" + password, "password=" + restricted_password)
                probe_claim(restricted_env, "fc" * 32, "CLAIMED")
                probe_claim(restricted_env, "fc" * 32, "REPLAY")
                check("runtime role cannot change checkpoint enrollment or schema", sql("SELECT NOT has_column_privilege('citadel_replay_runtime','citadel_state.replay_namespaces','checkpoint_id','UPDATE') AND NOT has_schema_privilege('citadel_replay_runtime','citadel_state','CREATE')") == "t")
                refused_enrollment = subprocess.run([str(api), "--init-postgres-replay"], env=restricted_env, capture_output=True, text=True, timeout=12)
                check("runtime role cannot enroll or reset replay authority", refused_enrollment.returncode != 0)
                plain_env = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=name + "-unenrolled")
                plain_env.pop("CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR")
                plain_initialization = subprocess.run([str(api), "--init-postgres-replay"], env=plain_env, capture_output=True)
                check("unenrolled namespace coexists in schema-v2 database", plain_initialization.returncode == 0)
                plain_password = secrets.token_hex(24)
                grant_text = "CREATE ROLE citadel_original_runtime LOGIN PASSWORD '" + plain_password + "'; GRANT USAGE ON SCHEMA citadel_state TO citadel_original_runtime; GRANT SELECT ON citadel_state.schema_version,citadel_state.replay_namespaces TO citadel_original_runtime; GRANT SELECT,INSERT,UPDATE,DELETE ON citadel_state.replay_claims TO citadel_original_runtime"
                granted = subprocess.run(["docker", "exec", "-i", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1"], input=grant_text, text=True, capture_output=True)
                check("original SELECT-only namespace grants remain available", granted.returncode == 0)
                plain_env["CITADEL_POSTGRES_URL"] = connection.replace("user=postgres", "user=citadel_original_runtime").replace("password=" + password, "password=" + plain_password)
                probe_claim(plain_env, "fb" * 32, "CLAIMED")
                probe_claim(plain_env, "fb" * 32, "REPLAY")
                check("unenrolled namespace needs no namespace UPDATE privilege", sql("SELECT NOT has_table_privilege('citadel_original_runtime','citadel_state.replay_namespaces','UPDATE')") == "t")
                results["retained_checkpoint"] = json.loads(checkpoint.read_text())
            docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                   "UPDATE citadel_state.schema_version SET version=999 WHERE component='replay'")
            startup_refuses([], second, "unsupported PostgreSQL replay schema version")
            docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                   "UPDATE citadel_state.schema_version SET version=" + ("2" if retained_checkpoint else "1") + " WHERE component='replay'; "
                   "ALTER TABLE citadel_state.replay_claims RENAME TO retained_replay_claims")
            startup_refuses([], second, "PostgreSQL replay claims unavailable")
            startup_refuses(["--init-postgres-replay"], second, "PostgreSQL replay claims unavailable")
            preserved = docker("exec", name, "psql", "-U", "postgres", "-At", "-c",
                               "SELECT to_regclass('citadel_state.replay_claims') IS NULL")
            check("startup and initialization never recreate missing claim history", preserved == "t")
            docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                   "ALTER TABLE citadel_state.retained_replay_claims RENAME TO replay_claims")
            with server_process(str(api), second, env) as (b, _):
                status, body = request(b, "POST", "/api/decrypt", admin, payload)
                check("restored schema retains acknowledged replay denial", status == 400 and "plaintext" not in body)
        results["result"] = "PASS"
    except Exception as error:
        results["error"] = str(error).replace(password, "[password]")
        raise
    finally:
        if cached is not None and cached.poll() is None:
            cached.kill()
            cached.communicate(timeout=5)
        if created:
            results["database_removed"] = subprocess.run(["docker", "rm", "--force", name],
                                                         capture_output=True).returncode == 0
        results["finished_utc"] = datetime.now(timezone.utc).isoformat()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("probe", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--retained-checkpoint", action="store_true")
    args = parser.parse_args()
    run(args.api.resolve(), args.probe.resolve(), args.output, args.retained_checkpoint)
