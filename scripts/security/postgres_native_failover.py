"""Native core HTTP state across fenced synchronous PostgreSQL promotion."""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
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

from postgres_native_api import request
from postgres_replication_services import StreamingPostgres
from replica_revocation import server_process


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(api, cli, output, cluster_factory=StreamingPostgres, promotion=None):
    output.mkdir(parents=True)
    cluster = cluster_factory()
    report = dict(result="FAIL", started_utc=datetime.now(timezone.utc).isoformat(),
                  api_sha256=digest(api), cli_sha256=digest(cli), checks=[], responses=[])
    admin = secrets.token_hex(24)

    def check(label, passed):
        report["checks"].append(dict(check=label, passed=bool(passed)))
        assert passed, label

    def call(port, method, path, token=admin, body=None, expected=200):
        status, value = request(port, method, path, token, body)
        report["responses"].append(dict(method=method, path=path, status=status, expected=expected))
        check(method + " " + path + " expected " + str(expected), status == expected)
        if status >= 400:
            check("denied response withholds plaintext", not isinstance(value, dict) or "plaintext" not in value)
        return value

    def initialize(arguments, env):
        completed = subprocess.run([str(api), *arguments], env=env, capture_output=True, timeout=30)
        report.setdefault("initialization", []).append(dict(operation=arguments[0], exit=completed.returncode))
        check(arguments[0] + " succeeded", completed.returncode == 0)

    def snapshot(node, table):
        value = cluster.sql(node, "SELECT revision::text || ':' || encode(payload,'hex') FROM citadel_state." + table)
        revision, payload = value.split(":", 1)
        return int(revision), payload

    def install(node, table, value):
        revision, payload = value
        cluster.sql(node, "UPDATE citadel_state." + table + " SET revision=" + str(revision) + ",payload=decode('" + payload + "','hex')")

    try:
        cluster.create()
        report["database_image"] = cluster.docker("image", "inspect", cluster.image, "--format", "{{.Id}}")
        primary = cluster.start("original")
        cluster.permit_replication(primary)
        standby = cluster.start("standby", primary)
        cluster.synchronize(primary, standby)
        if promotion is not None:
            # Prepare a cascading replica while the old writer is still healthy.
            # A new base backup after promotion belongs outside the recovery budget.
            with ThreadPoolExecutor(1) as provisioning:
                follower = provisioning.submit(cluster.start, "replacement", standby)
                for _ in range(40):
                    if follower.done():
                        break
                    cluster.sql(primary, "CHECKPOINT")
                    time.sleep(2)
                replacement = follower.result(timeout=30)
            check("pre-staged follower is read-only",
                  cluster.sql(replacement, "SELECT pg_is_in_recovery()") == "t")
        identifier = cluster.sql(primary, "SELECT system_identifier FROM pg_control_system()")
        report["system_identifier"] = identifier
        with tempfile.TemporaryDirectory(prefix="citadel-native-promotion-") as temporary, contextlib.ExitStack() as route_stack:
            root = Path(temporary)
            first, second = root / "first", root / "second"
            master = secrets.token_bytes(32)
            env = {key: value for key, value in os.environ.items() if not key.startswith("CITADEL_")}
            env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
                       CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
                       CITADEL_REPLAY_STORE="postgres", CITADEL_POSTGRES_URL=cluster.connect(primary),
                       CITADEL_POSTGRES_REPLAY_NAMESPACE=cluster.network,
                       CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="1000")
            for name, variable in [("journal", "CITADEL_REVOCATION_DIR"), ("denials", "CITADEL_CHECKPOINT_DIR"),
                                   ("replay", "CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR")]:
                path = root / name
                path.mkdir(mode=0o700)
                env[variable] = str(path)
            result = subprocess.run([str(cli), "backup", "init-revocations"],
                                    env=dict(env, CITADEL_DATA_DIR=str(first)), capture_output=True, timeout=30)
            check("initialize independent revocation authority", result.returncode == 0)
            initialize(["--init-postgres-replay"], env)
            with server_process(str(api), first, env):
                pass
            seed = root / "seed.json"
            shutil.copyfile(first / "api-keys.json", seed)
            second.mkdir()
            floor = root / "floor"
            floor.mkdir(mode=0o700)
            env.update(CITADEL_NATIVE_STORE="postgres", CITADEL_CREDENTIAL_STORE="postgres",
                       CITADEL_POSTGRES_NATIVE_CHECKPOINT=str(floor / "native.json"),
                       CITADEL_POSTGRES_CREDENTIAL_CHECKPOINT=str(floor / "credentials.json"))
            configurations = []
            for directory in (first, second):
                configuration = dict(env, CITADEL_DATA_DIR=str(directory),
                                     CITADEL_API_KEYS_PATH=str(root / (directory.name + "-credentials.json")))
                initialize(["--init-postgres-credentials", str(seed)], configuration)
                initialize(["--init-postgres-native"], configuration)
                configurations.append(configuration)
            cluster.sql(primary, "CREATE ROLE native_ha_runtime LOGIN PASSWORD '" + cluster.password + "'; GRANT USAGE ON SCHEMA citadel_state TO native_ha_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA citadel_state TO native_ha_runtime; GRANT INSERT,UPDATE,DELETE ON citadel_state.replay_claims TO native_ha_runtime; GRANT UPDATE(checkpoint_revision,checkpoint_token) ON citadel_state.replay_namespaces TO native_ha_runtime; GRANT UPDATE(revision,payload) ON citadel_state.credential_authorities,citadel_state.native_key_authorities TO native_ha_runtime")
            for configuration in configurations:
                configuration["CITADEL_POSTGRES_URL"] = cluster.connect(primary, "native_ha_runtime")

            original = "Synthetic promotion invoice\x00\u03bb with exact historical bytes"
            report["invoice_sha256"] = hashlib.sha256(original.encode()).hexdigest()
            aad = dict(aad="native-promotion", context="invoice")
            endpoint = "/api/v1/records/native-promotion/decrypt"

            def exact(port, blob, token):
                value = call(port, "POST", endpoint, token, dict(aad, blob=blob))
                check("recover exact original invoice", value["plaintext"] == original)

            with contextlib.ExitStack() as stack:
                nodes = [stack.enter_context(server_process(str(api), directory, configuration))
                         for directory, configuration in zip((first, second), configurations)]
                ports = [node[0] for node in nodes]
                parent = None
                for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
                    body = dict(name="promotion-" + kind, key_type=kind)
                    if parent:
                        body["parent_id"] = parent
                    parent = call(ports[0], "POST", "/api/keys", body=body, expected=201)["key_id"]
                    call(ports[1], "POST", f"/api/keys/{parent}/activate", body={})
                    if kind == "Domain":
                        domain = parent
                    if kind == "KeyEncrypting":
                        kek = parent
                key = parent
                identities = [call(ports[0], "POST", "/api/auth/keys", body=dict(name=name, scopes=[scope], allowed_domains=[domain]), expected=201)
                              for name, scope in (("withdrawn", "record-read"), ("survivor", "record-read"), ("writer", "record-write"))]
                denied, reader, writer = [identity["api_key"] for identity in identities]
                first_blob = call(ports[0], "POST", f"/api/v1/keys/{key}/records/native-promotion/encrypt", writer,
                                  dict(aad, plaintext=original))
                exact(ports[1], first_blob, reader)
                # Retain a physical base backup before the acknowledged lifecycle
                # changes. It is never eligible to join the active synchronous pair.
                lagging = cluster.start("lagging", primary, application="citadel_lagging")
                baseline_lsn = cluster.sql(primary, "SELECT pg_current_wal_flush_lsn()")
                cluster.wait(lambda: cluster.sql(lagging, "SELECT pg_last_wal_replay_lsn() >= '" + baseline_lsn + "'::pg_lsn") == "t", "lagging fixture did not reach baseline")
                cluster.docker("exec", lagging, "sh", "-ec", "printf \"\\nprimary_conninfo = ''\\nsynchronous_standby_names = ''\\n\" >> /pg/data/postgresql.auto.conf")
                cluster.docker("stop", "--time", "15", lagging)
                check("lagging fixture stopped before lifecycle acknowledgements", cluster.docker("inspect", lagging, "--format", "{{.State.Running}}") == "false")
                with ThreadPoolExecutor(max_workers=2) as workers:
                    rotations = list(workers.map(lambda port: request(port, "POST", f"/api/v2/kms/keys/{key}/rotate", admin, {"expected_revision": 0}), ports))
                report["rotation_before_promotion"] = [status for status, _ in rotations]
                check("exactly one conditional rotation succeeds", sorted(report["rotation_before_promotion"]) == [200, 409])
                rotated_blob = call(ports[1], "POST", f"/api/v1/keys/{key}/records/native-promotion/encrypt", writer, dict(aad, plaintext=original))
                check("new stored invoice uses second version", rotated_blob["key_version"] == 2)
                call(ports[0], "DELETE", "/api/auth/keys/" + identities[0]["key_id"])
                call(ports[1], "POST", endpoint, denied, dict(aad, blob=first_blob), 401)
                withdrawn_key = call(ports[0], "POST", "/api/keys", body=dict(name="withdrawn-key", key_type="DataEncrypting", parent_id=kek), expected=201)["key_id"]
                call(ports[1], "POST", f"/api/keys/{withdrawn_key}/activate", body={})
                denied_blob = call(ports[0], "POST", f"/api/v1/keys/{withdrawn_key}/records/native-promotion/encrypt", writer, dict(aad, plaintext=original))
                call(ports[1], "POST", f"/api/keys/{withdrawn_key}/revoke", body={"reason": "retained promotion control"})
                call(ports[0], "POST", endpoint, reader, dict(aad, blob=denied_blob), 400)
                for port in ports:
                    exact(port, first_blob, reader)
                    exact(port, rotated_blob, reader)
                acknowledged_native = snapshot(primary, "native_key_authorities")
                report["acknowledged_native_generation"] = acknowledged_native[0]
                report["acknowledged_native_payload_sha256"] = hashlib.sha256(bytes.fromhex(acknowledged_native[1])).hexdigest()
                report["acknowledged_flush_lsn"] = cluster.sql(primary, "SELECT pg_current_wal_flush_lsn()")
                cluster.wait(lambda: cluster.sql(standby, "SELECT pg_last_wal_replay_lsn() >= '" + report["acknowledged_flush_lsn"] + "'::pg_lsn") == "t", "standby did not replay acknowledged lifecycle state")
                report["replication_before_loss"] = cluster.sql(primary, "SELECT application_name || ':' || sync_state || ':' || state FROM pg_stat_replication")
                if promotion is None:
                    cluster.docker("kill", primary)
                else:
                    from read_failover import Pool, router

                    def ready(port):
                        exact(port, first_blob, reader)
                        exact(port, rotated_blob, reader)
                        call(port, "POST", endpoint, denied, dict(aad, blob=first_blob), 401)
                        call(port, "POST", endpoint, reader, dict(aad, blob=denied_blob), 400)
                        return True

                    pool = Pool(ready)
                    gateway = route_stack.enter_context(router(pool, endpoint))
                    for node in nodes:
                        check("initial API passes admission", pool.enroll(*node))
                    exact(gateway, rotated_blob, reader)
                    if hasattr(cluster, "prepare_cutover"):
                        cluster.prepare_cutover(primary, standby, replacement)
                    outage = time.monotonic()
                    promotion(cluster, primary, standby)
                    code, value = request(gateway, "POST", endpoint, reader, dict(aad, blob=first_blob))
                    check("gateway withholds during disconnection", code >= 400 and
                          (not isinstance(value, dict) or "plaintext" not in value))
                check("original writer fenced before promotion", cluster.docker("inspect", primary, "--format", "{{.State.Running}}") == "false")
                status, value = request(ports[0], "POST", endpoint, reader, dict(aad, blob=first_blob))
                report["outage_status"] = status
                check("disconnected API withholds plaintext", status >= 400 and (not isinstance(value, dict) or "plaintext" not in value))
            if promotion is None:
                cluster.sql(standby, "SELECT pg_promote(true,30)")
            check("promoted database retains physical system identity", cluster.sql(standby, "SELECT system_identifier FROM pg_control_system()") == identifier)
            check("actual standby became writable", cluster.sql(standby, "SELECT pg_is_in_recovery()") == "f")
            if promotion is None:
                replacement = cluster.start("replacement", standby)
            cluster.synchronize(standby, replacement)
            check("promoted database preserves exact acknowledged native payload", snapshot(standby, "native_key_authorities") == acknowledged_native)
            for configuration in configurations:
                configuration["CITADEL_POSTGRES_URL"] = cluster.connect(standby, "native_ha_runtime")
            with contextlib.ExitStack() as stack:
                nodes = [stack.enter_context(server_process(str(api), directory, configuration))
                         for directory, configuration in zip((first, second), configurations)]
                ports = [node[0] for node in nodes]
                if promotion is not None:
                    check("old API processes stopped", pool.select() is None)
                    for node in nodes:
                        check("replacement API passes admission", pool.enroll(*node))
                    exact(gateway, first_blob, reader)
                    exact(gateway, rotated_blob, reader)
                    call(gateway, "POST", endpoint, denied, dict(aad, blob=first_blob), 401)
                    report["outage_to_verified_gateway_seconds"] = time.monotonic() - outage
                    check("gateway recovers within 30 seconds", report["outage_to_verified_gateway_seconds"] < 30)
                    nodes[0][1].kill()
                    nodes[0][1].wait(timeout=10)
                    exact(gateway, rotated_blob, reader)
                    check("remaining API selected", pool.select() == ports[1])
                    nodes[0] = stack.enter_context(server_process(str(api), first, configurations[0]))
                    ports[0] = nodes[0][0]
                    check("rejoined API admitted", pool.enroll(*nodes[0]))
                for port in ports:
                    exact(port, first_blob, reader)
                    exact(port, rotated_blob, reader)
                    call(port, "POST", endpoint, denied, dict(aad, blob=first_blob), 401)
                    call(port, "POST", endpoint, reader, dict(aad, blob=denied_blob), 400)
                    current = call(port, "GET", f"/api/v2/kms/keys/{key}/primary")
                    check("acknowledged rotation survived promotion", current["version"] == 2 and current["primary_revision"] == 1)
                call(ports[0], "POST", f"/api/v2/kms/keys/{key}/rotate", body={"expected_revision": 0}, expected=409)
                call(ports[1], "POST", f"/api/v2/kms/keys/{key}/rotate", body={"expected_revision": 1})
                check("new primary accepts exactly next rotation", call(ports[0], "GET", f"/api/v2/kms/keys/{key}/primary")["version"] == 3)
                exact(ports[1], first_blob, reader)
                exact(ports[0], rotated_blob, reader)
            # All application writers are stopped before the isolated control.
            current_native = snapshot(standby, "native_key_authorities")
            current_credentials = snapshot(standby, "credential_authorities")
            report["native_generation_after_promotion"] = current_native[0]
            report["replication_after_promotion"] = cluster.sql(standby, "SELECT sync_state || ':' || state FROM pg_stat_replication")
            cluster.docker("start", lagging)
            cluster.wait(lambda: cluster.sql(lagging, "SELECT 1") == "1", "isolated fixture restart")
            cluster.sql(lagging, "SELECT pg_promote(true,30)")
            lagging_native = snapshot(lagging, "native_key_authorities")
            check("isolated physical clone retains older native state", lagging_native[0] < current_native[0])
            report["isolated_old_native_generation"] = lagging_native[0]
            install(lagging, "credential_authorities", current_credentials)
            stale_env = dict(configurations[0], CITADEL_POSTGRES_URL=cluster.connect(lagging, "native_ha_runtime"), CITADEL_PORT="0")
            refused = subprocess.run([str(api)], env=stale_env, capture_output=True, timeout=20)
            check("isolated old native database refuses API startup", refused.returncode != 0)
            cluster.sql(lagging, "CREATE ROLE native_isolation_reader LOGIN PASSWORD '" + cluster.password + "'; GRANT USAGE ON SCHEMA citadel_state TO native_isolation_reader; GRANT SELECT ON ALL TABLES IN SCHEMA citadel_state TO native_isolation_reader; GRANT UPDATE(revision) ON citadel_state.credential_authorities TO native_isolation_reader; GRANT UPDATE(checkpoint_revision) ON citadel_state.replay_namespaces TO native_isolation_reader; GRANT UPDATE(revision,payload) ON citadel_state.native_key_authorities TO native_isolation_reader")
            install(lagging, "native_key_authorities", current_native)
            stale_env["CITADEL_POSTGRES_URL"] = cluster.connect(lagging, "native_isolation_reader")
            with server_process(str(api), first, stale_env) as (port, _):
                exact(port, first_blob, reader)
                install(lagging, "native_key_authorities", lagging_native)
                call(port, "GET", "/api/auth/whoami")
                call(port, "POST", endpoint, reader, dict(aad, blob=first_blob), 503)
                call(port, "GET", "/health", expected=503)
                install(lagging, "native_key_authorities", current_native)
                exact(port, first_blob, reader)
                exact(port, rotated_blob, reader)
                call(port, "POST", endpoint, denied, dict(aad, blob=first_blob), 401)
            check("original writer remained fenced", cluster.docker("inspect", primary, "--format", "{{.State.Running}}") == "false")
            report["result"] = "PASS"
            report["scope"] = "One hosted Linux machine. Two native-core HTTP replicas, synchronous physical PostgreSQL replication, explicit original-primary fencing, manual standby promotion and API restart against the new endpoint. Separate stale physical clone receives current credentials solely to isolate native generation refusal. No automatic failover, independent-host recovery, native checkpoint replication or whole-KMS RPO claim."
    except Exception as error:
        report["error"] = str(error) if isinstance(error, (AssertionError, RuntimeError)) else type(error).__name__
        raise RuntimeError(report["error"]) from None
    finally:
        report.update(cluster.close())
        report["finished_utc"] = datetime.now(timezone.utc).isoformat()
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "cli", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    run(args.api.resolve(), args.cli.resolve(), args.output.resolve())
