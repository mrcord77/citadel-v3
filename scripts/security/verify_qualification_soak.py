"""Recompute the long-run decision from saved evidence without starting jobs."""
import hashlib
import json
from pathlib import Path
import sys


def verify(root):
    if not __debug__:
        raise RuntimeError("assertions required")
    def load(path):
        return json.loads((root / path).read_text())
    plan = load("plan.json")
    # The writer appends a line before replacing state.json. Read both sides
    # of the log snapshot so a minute rollover cannot look like a regression.
    import time
    for _ in range(20):
        state = load("state.json")
        lines = (root/"progress.jsonl").read_text().splitlines()
        if lines and state == load("state.json") and json.loads(lines[-1])["exact"] <= state["exact"]:
            break
        time.sleep(.1)
    else:
        raise RuntimeError("could not obtain a consistent evidence snapshot")
    assert plan["mode"] in ("pilot","72h")
    pilot = plan["mode"] == "pilot"
    assert plan["seconds"] == (75 if pilot else 259200)
    assert plan["trials"] == (1 if pilot else 100)
    expected = {Path(k).name:v for k,v in plan["hashes"].items()}
    for name, sha in plan["hashes"].items():
        assert hashlib.sha256(Path(name).read_bytes()).hexdigest() == sha, name
    previous = None
    for line in lines + [json.dumps(state)]:
        current = json.loads(line)
        assert current["denied"] == current["exact"] > 0
        assert current["maximum_read"] < 5 and current["maximum_gap"] < 15
        if previous:
            delta = current["exact"]-previous["exact"]
            assert 0 <= delta <= 30 and current["trials"] >= previous["trials"]
            assert 0 <= current["elapsed"]-previous["elapsed"] <= 90
        previous = current
    assert state["state"] in ("PILOT_PASS" if pilot else "PASS","RUNNING")
    assert state["trials"] <= plan["trials"]
    times = []
    for i in range(1,state["trials"]+1):
        path = Path(f"trial-{i:03d}")
        token = load(path/"receipt.json")
        db = load(path/"pg/receipt.json")
        assert token["result"] == db["result"] == "PASS"
        for name in ("citadel-api","citadel","client","libcitadel-pkcs11.so"):
            assert token["sha256"][name] == expected[name]
        assert len(db["checks"]) >= 11 and all(c["passed"] for c in db["checks"])
        assert db["promotion"]["old_writer_fenced"] and db["promotion"]["acknowledged_floor_checked"]
        times.append(db["promotion"]["detection_and_promotion_seconds"])
        assert 0 < times[-1] < 30
        assert db["cleanup"]["removed_network"] and all(db["cleanup"]["removed_containers"].values())
    if state["state"] != "RUNNING":
        assert state["elapsed"] >= plan["seconds"] and state["exact"] >= plan["seconds"] * .49
        assert len(times) == plan["trials"]
    return dict(state=state["state"], elapsed=state["elapsed"], exact=state["exact"],
                denied=state["denied"], verified_trials=len(times), maximum_promotion=max(times, default=None))


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1])),indent=2))
