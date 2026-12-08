"""Join the real read-only inspector to trusted SQLite request export.

Called by the keystore's authenticated encrypted-packet fixture. Component bytes
are deterministic fixture bytes. This checks outer-packet authentication and
request target binding, with no claim about application payload decryption.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys


def main(inspector, root, keys, input_path, report_path):
    repo = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location(
        "create_release_request", repo / "examples/create_release_request.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    original = json.loads(Path(input_path).read_text())
    report = json.loads(Path(report_path).read_text())
    db = sqlite3.connect(":memory:")
    db.execute("""CREATE TABLE records(
        id TEXT PRIMARY KEY,revision INTEGER,blob TEXT,aad TEXT,context TEXT)""")
    db.execute("""CREATE TABLE citadel_migration_stage(
        record_id TEXT PRIMARY KEY,revision INTEGER,destination TEXT,candidate TEXT,targets TEXT)""")
    source = '{"trusted_source":"fixture"}'
    targets = dict(zip(("xwing", "hqc"), report["targets"]))
    db.execute("INSERT INTO records VALUES (?,?,?,?,?)", (
        original["record_id"], original["revision"], source,
        original["aad"], original["context"],
    ))
    db.execute("INSERT INTO citadel_migration_stage VALUES (?,?,?,?,?)", (
        original["record_id"], original["revision"], original["destination_key_id"],
        json.dumps(original["candidate"]), json.dumps(targets),
    ))
    db.commit()
    environment = {k: v for k, v in os.environ.items()
                   if k not in ("CITADEL_REVOCATION_DIR", "CITADEL_CHECKPOINT_DIR")}

    def inspect(payload):
        result = subprocess.run(
            [inspector, root, keys], input=json.dumps(payload), text=True,
            check=True, capture_output=True, env=environment, timeout=30,
        )
        return json.loads(result.stdout)

    def export():
        return module.export(
            db, original["record_id"], original["destination_key_id"],
            original["deployment"], original["tenant"], ["55"*32, "66"*32],
            100, 200, inspector=inspect, domain=original["domain"],
        )

    request = export()
    assert request["target_evidence"] == "authenticated-candidate-components-v1"
    assert request["source_sha256"] == hashlib.sha256(source.encode()).hexdigest()
    assert request["candidate_sha256"] == module.canonical_hash(original["candidate"])
    assert [t["sha256"] for t in request["targets"]] == [t["sha256"] for t in report["targets"]]
    assert [t["witness"] for t in request["targets"]] == ["55"*32, "66"*32]

    saved = db.serialize()
    for alteration in ("api-digest", "aad", "context", "candidate-provider"):
        if alteration == "api-digest":
            wrong = json.loads(json.dumps(targets))
            wrong["xwing"]["sha256"] = "ff"*32
            db.execute("UPDATE citadel_migration_stage SET targets=?", (json.dumps(wrong),))
        elif alteration in ("aad", "context"):
            db.execute(f"UPDATE records SET {alteration}=?", ("substituted",))
        else:
            wrong = json.loads(json.dumps(original["candidate"]))
            wrong["hqc_version"] = "hqc-1-v5.1-" + "ff"*32
            db.execute("UPDATE citadel_migration_stage SET candidate=?", (json.dumps(wrong),))
        db.commit()
        try:
            export()
        except (ValueError, subprocess.CalledProcessError):
            pass
        else:
            raise AssertionError(f"authenticated export accepted {alteration}")
        db.deserialize(saved)
    print(json.dumps(dict(
        result="PASS", authenticated_inspector_export=True,
        actual_component_hashes_bound=True, trusted_source_hash_computed=True,
        candidate_hash_bound=True, api_digest_substitution_denied=True,
        aad_substitution_denied=True, context_substitution_denied=True,
        candidate_provider_substitution_denied=True,
        scope="authenticated outer packet and trusted catalog",
    )))


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit("INSPECTOR ROOT_KEY_FILE KEY_DIRECTORY INPUT_JSON REPORT_JSON")
    main(*sys.argv[1:])
