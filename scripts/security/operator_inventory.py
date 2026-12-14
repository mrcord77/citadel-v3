"""Authenticate real native snapshots and reconcile retained/import dependencies."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

from clean_restore_guest import backup_command, create, environment, prepare
from native_aes_import_fixture import wrap
from native_import_process_rehearsal import MATERIAL
from replica_revocation import request, server

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))
from export_wrapping_inventory import export
from operator_inventory import digest


def exercise(api, cli, output, private_fixture_dir=None):
    receipt = dict(result="FAIL", checks=[], api_sha256=digest(api), cli_sha256=digest(cli))

    def check(name, value):
        receipt["checks"].append(dict(check=name, passed=bool(value)))
        assert value, name

    try:
        with tempfile.TemporaryDirectory(prefix="citadel-operator-inventory-") as directory:
            root = Path(directory)
            source = root / "source"
            mask = os.umask(0o077)
            try:
                prepare(str(api), str(cli), source)
            finally:
                os.umask(mask)
            fixture = json.loads((source / "fixture.json").read_bytes())
            env = environment(source / "root.key", source / "api-keys.json", source / "journal", source / "checkpoint")
            master_value = (source / "root.key").read_bytes().hex()
            cli_env = dict(env, CITADEL_MASTER_KEY=master_value)
            cli_env.pop("CITADEL_PROFILE", None)
            env["CITADEL_ENABLE_METADATA_RETIREMENT"] = "1"
            cli_env["CITADEL_ENABLE_METADATA_RETIREMENT"] = "1"
            token = fixture["survivor"]
            data = source / "data"

            def call(port, method, path, body=None, expected=200):
                status, result = request(port, method, path, token, body)
                receipt.setdefault("responses", []).append(dict(method=method,path=path,status=status,expected=expected))
                check(method + " " + path + " status " + str(status), status == expected)
                return result

            with server(str(api), data, env) as port:
                domain = create(port, token, "inventory-domain", "Domain", create(port, token, "inventory-root", "Root"))
                old = create(port, token, "inventory-old", "KeyEncrypting", domain)
                new = create(port, token, "inventory-new", "KeyEncrypting", domain)
                leaf = create(port, token, "inventory-leaf", "DataEncrypting", old)
                call(port,"POST",f"/api/v2/kms/keys/{new}/retention",dict(action="enroll",inventory_id="inventory-imports",declared_complete=True))
                ring = f"tenants/{domain}/projects/p/locations/local/key-rings/r"
                parts = ring.split("/")
                for index in range(0, len(parts), 2):
                    call(port, "POST", "/api/v2/kms/" + "/".join(parts[:index+1]), {"id": parts[index+1]}, 201)
            policy = source / "import-policy.json"
            policy.write_text(json.dumps(dict(deployment_location="local", grants=[
                dict(principal=fixture["survivor_id"], ring=ring, parent_key=new)])))
            env["CITADEL_KEY_HANDLE_POLICY"] = str(policy)
            with server(str(api), data, env) as port:
                for name in ("completed", "prepared"):
                    route = f"/api/v2/kms/{ring}/native-import-jobs/{name}"
                    prepared = call(port, "POST", route, dict(name=name, expires_unix=int(time.time())+3600))
                    if name == "completed":
                        packet = wrap(prepared["descriptor_utf8"].encode(), prepared["descriptor_sha256"], MATERIAL, now_unix=int(time.time()))
                        call(port, "POST", route + "/submit", {"packet": packet})
            retained, current = root / "retained.ctdlbak", root / "current.ctdlbak"
            backup_command(str(cli), data, env, "create-native", retained)
            migrated = subprocess.run([str(cli), "key", "migrate-parent", "--from", old, "--to", new],
                                      env=dict(cli_env, CITADEL_DATA_DIR=str(data)), capture_output=True, timeout=60)
            check("move original wrapping dependency in actual store", migrated.returncode == 0)
            backup_command(str(cli), data, env, "create-native", current)
            rows = export(data / "keys")
            (root / "wrapping.json").write_text(json.dumps(rows))

            def pinned(path):
                return dict(path=path.name, sha256=digest(path))

            declaration = dict(format="citadel-operator-inventory-v1",
                               current_native=dict(**pinned(current), wrapping_inventory=pinned(root / "wrapping.json")),
                               retained_native=[pinned(retained)])
            manifest = root / "manifest.json"
            query_version = "xwing-" + "0" * 64

            def run(target=old, configuration=None, environment_override=None, expected=1):
                manifest.write_text(json.dumps(configuration or declaration))
                result = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[2] / "examples/operator_inventory.py"),
                                         str(manifest), target, query_version, "--cli", str(cli)],
                                        env=environment_override or cli_env, capture_output=True, timeout=120)
                check("operator command expected exit " + str(expected), result.returncode == expected)
                return json.loads(result.stdout)

            report = run()
            check("only retained native snapshot needs old parent", len(report["dependencies"]) == 1 and report["dependencies"][0]["source"] == "retained-native-1")
            check("retained chain identifies exact child and parent versions", report["dependencies"][0]["wrapping_chain"][:2] == [[leaf, 1], [old, 1]])
            # Reconcile the same declared current wrapping export with the existing
            # provider catalog. Its empty record store requires no crypto callback.
            keys=[]
            for path in sorted((data / "keys").glob("*.json")):
                value=json.loads(path.read_bytes())
                keys.append(dict(id=value["id"],parent_id=value["parent_id"],key_type=value["key_type"],version=value["current_version"]))
            (root / "keys.json").write_text(json.dumps(keys))
            (root / "bindings.json").write_text("[]")
            with sqlite3.connect(root / "records.sqlite") as database:
                database.execute("CREATE TABLE records(id TEXT,blob TEXT,aad TEXT,context TEXT)")
            (root / "provider-stores.json").write_text(json.dumps(dict(live="records.sqlite",backups=[])))
            application=dict(name="native",live="records.sqlite",retained=[],inventory="provider-stores.json",keys=pinned(root / "keys.json"),bindings=pinned(root / "bindings.json"),key_stores=[pinned(root / "wrapping.json")],cold_key_archives=[])
            catalog=root / "provider-catalog.json"
            catalog.write_text(json.dumps(dict(format="citadel-provider-inventory-v1",applications=[application])))
            provider_declaration=dict(declaration,provider_catalog=dict(**pinned(catalog),application="native"))
            provider_env=dict(cli_env,CITADEL_API_URL="https://127.0.0.1:1",CITADEL_API_KEY=token)
            combined=run(configuration=provider_declaration,environment_override=provider_env)
            check("existing provider catalog reconciles with authenticated current native snapshot", combined["provider_inventory"]["status"] == "no-references-in-declared-catalog" and len(combined["dependencies"]) == 1)
            mismatched=dict(application,key_stores=[pinned(root / "bindings.json")])
            catalog.write_text(json.dumps(dict(format="citadel-provider-inventory-v1",applications=[mismatched])))
            mismatch=dict(declaration,provider_catalog=dict(**pinned(catalog),application="native"))
            check("provider current wrapping disagreement refused",run(configuration=mismatch,environment_override=provider_env,expected=2)["status"] == "incomplete")
            imports = run(new)
            jobs = [entry for entry in imports["dependencies"] if "native_import" in entry]
            check("both snapshots retain completed and prepared import parent versions", len(jobs) == 4 and {entry["native_import"]["phase"] for entry in jobs} == {"completed", "prepared"} and all(entry["native_import"]["retained_wrapping_version"] == 1 for entry in jobs))
            check("report never claims retirement permission", all(value["retirement_decision"] == "not-assessed" for value in (report, imports)))
            serialized = json.dumps(imports)
            check("master, API credential and imported AES bytes never appear", all(secret not in serialized for secret in (master_value, token, MATERIAL.hex())))
            omitted = dict(declaration, retained_native=[])
            clear = run(configuration=omitted, expected=0)
            check("explicitly empty retained declaration keeps external scope unknown", clear["external_copies"] == "not-enumerated" and clear["coverage"] == "declared-inputs-only" and clear["retirement_decision"] == "not-assessed")
            wrong = dict(cli_env, CITADEL_MASTER_KEY=secrets.token_hex(32))
            check("wrong master produces incomplete result", run(environment_override=wrong, expected=2)["status"] == "incomplete")
            corrupted = json.loads(json.dumps(declaration))
            corrupted["current_native"]["sha256"] = "0" * 64
            check("mismatched native checksum refused", run(configuration=corrupted, expected=2)["status"] == "incomplete")
            missing = json.loads(json.dumps(declaration))
            missing["retained_native"][0]["path"] = "missing.ctdlbak"
            check("missing declared retained archive refused", run(configuration=missing, expected=2)["status"] == "incomplete")
            changed = list(rows)
            changed = [dict(row, wrapping_key_version=2) if row["id"] == leaf else row for row in changed]
            (root / "disagree.json").write_text(json.dumps(changed))
            disagreement = json.loads(json.dumps(declaration))
            disagreement["current_native"]["wrapping_inventory"] = pinned(root / "disagree.json")
            check("independently exported wrapping mismatch refused", run(configuration=disagreement, expected=2)["status"] == "incomplete")
            check("read-only snapshots remain byte-identical", digest(current) == declaration["current_native"]["sha256"] and digest(retained) == declaration["retained_native"][0]["sha256"])
            receipt.update(result="PASS", archive_hashes=[digest(current), digest(retained)],
                           retained_report=report, import_report=imports,
                           limits="Actual authenticated software native archives and imports on one host; external copies and live point-in-time completeness are outside declared scope; provider record authentication retains its existing verifier.")
            if private_fixture_dir is not None:
                manifest.write_text(json.dumps(declaration))
                (root / "manifest-native.json").write_text(json.dumps(declaration))
                catalog.write_text(json.dumps(dict(format="citadel-provider-inventory-v1",applications=[application])))
                (root / "manifest-provider.json").write_text(json.dumps(provider_declaration))
                shutil.copytree(root, private_fixture_dir)
                private_fixture_dir.chmod(0o700)
                receipt["private_fixture_directory"] = str(private_fixture_dir)
    finally:
        output.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    for name in ("api", "cli", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--retain-private-fixtures", type=Path,
                        help="retain synthetic master/credentials/archives in a new private local directory")
    args = parser.parse_args()
    exercise(args.api.resolve(), args.cli.resolve(), args.output.resolve(),
             args.retain_private_fixtures.resolve() if args.retain_private_fixtures else None)
