"""Check trusted SQLite approval export against stale and mismatched stages."""
import hashlib
import importlib.util
import json
import os
import time
from pathlib import Path
import sqlite3

path = Path(__file__).resolve().parents[2] / "examples/create_release_request.py"
spec = importlib.util.spec_from_file_location("create_release_request", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def main():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE records(id TEXT PRIMARY KEY,revision INTEGER,blob TEXT,aad TEXT,context TEXT)")
    db.execute("""CREATE TABLE citadel_migration_stage(
        record_id TEXT PRIMARY KEY,revision INTEGER,destination TEXT,candidate TEXT,targets TEXT)""")
    targets = {kind: {"version": prefix + "11"*32, "sha256": digest*32}
               for kind,prefix,digest in (("xwing","xwing-","22"),("hqc","hqc-1-v5.1-","33"))}
    db.execute("INSERT INTO records VALUES (?,?,?,?,?)", ("invoice-17",4,'{"source":"actual"}',"associated","purpose"))
    db.execute("INSERT INTO citadel_migration_stage VALUES (?,?,?,?,?)",
               ("invoice-17",4,"dest",json.dumps({"provider_version":targets["xwing"]["version"],
                 "hqc_version":targets["hqc"]["version"]}),json.dumps(targets)))
    db.commit()

    def export(destination="dest", inspector=None):
        return module.export(db,"invoice-17",destination,"44"*32,"customer-a",
                             ["55"*32,"66"*32],100,200, inspector=inspector, domain="trusted-domain")

    value = export()
    assert value["source_sha256"] == hashlib.sha256(b'{"source":"actual"}').hexdigest()
    assert value["revision"] == 4 and value["targets"][1]["sha256"] == "33"*32
    assert value["target_evidence"] == "api-reported"
    def inspected(payload):
        assert payload["domain"] == "trusted-domain"
        assert payload["aad"] == "associated" and payload["context"] == "purpose"
        return dict(verification="authenticated-candidate-components-v1",
                    deployment=payload["deployment"], tenant=payload["tenant"],
                    object_id=payload["record_id"], revision=payload["revision"],
                    source_sha256=payload["source_sha256"],
                    destination_key_id=payload["destination_key_id"],
                    candidate_sha256=module.canonical_hash(payload["candidate"]),
                    targets=[targets["xwing"].copy(),targets["hqc"].copy()])
    verified = export(inspector=inspected)
    assert verified["target_evidence"] == "authenticated-candidate-components-v1"
    assert len(verified["candidate_sha256"]) == 64
    for field in ("deployment","tenant","object_id","revision","source_sha256",
                  "destination_key_id","candidate_sha256","verification","target"):
        def substituted(payload):
            result = inspected(payload)
            if field == "target":
                result["targets"][0]["sha256"] = "99"*32
            else:
                result[field] = "different"
            return result
        try:
            export(inspector=substituted)
        except ValueError:
            pass
        else:
            raise AssertionError(f"inspector substitution accepted: {field}")
    for mutate in ("destination","revision","missing","digest"):
        saved = db.serialize()
        if mutate == "revision":
            db.execute("UPDATE records SET revision=5")
        elif mutate == "missing":
            db.execute("DELETE FROM citadel_migration_stage")
        elif mutate == "digest":
            bad = json.loads(json.dumps(targets))
            bad["hqc"]["sha256"] = "../untrusted"
            db.execute("UPDATE citadel_migration_stage SET targets=?", (json.dumps(bad),))
        db.commit()
        try:
            export("other-destination" if mutate == "destination" else "dest")
        except ValueError:
            pass
        else:
            raise AssertionError(f"{mutate} accepted")
        db.deserialize(saved)
    # Two prewritten response lines must remain separate, and a missing response
    # must honor the deadline while its writer remains connected.
    reader, writer = os.pipe()
    try:
        module.write_stream(writer, b"first\nsecond\n", time.monotonic()+1)
        assert module.read_line(reader,time.monotonic()+1,6) == b"first"
        assert module.read_line(reader,time.monotonic()+1,6) == b"second"
        try:
            module.read_line(reader,time.monotonic()+0.02,6)
        except TimeoutError:
            pass
        else:
            raise AssertionError("custody response deadline ignored")
        os.close(writer)
        writer = None
        try:
            module.read_line(reader,time.monotonic()+1,6)
        except ValueError:
            pass
        else:
            raise AssertionError("closed custody response stream accepted")
    finally:
        os.close(reader)
        if writer is not None:
            os.close(writer)
    print(json.dumps(dict(result="PASS", exact_source_hash=True, ordered_targets=True,
                          destination_mismatch_denied=True, stale_revision_denied=True,
                          missing_stage_denied=True, malformed_digest_denied=True,
                          inspected_candidate_bound=True, inspector_substitutions_denied=9,
                          custody_response_order_preserved=True, custody_deadline_and_eof_denied=True)))


if __name__ == "__main__":
    main()
