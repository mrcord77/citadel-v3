"""Collect public fixture outcomes without publishing provider or application disks."""
import hashlib
import json
from pathlib import Path
import sys

source, out = map(Path, sys.argv[1:])
out.mkdir(exist_ok=True)
expected = {
    "prepare": ["EXTERNAL_UID_BOUNDARY_PASS", "EXTERNAL_PREPARED"],
    "restore": ["EXTERNAL_UID_BOUNDARY_PASS", "EXTERNAL_OUTAGE_DENIED",
                "EXTERNAL_TOKEN_RECOVERED", "EXTERNAL_NATIVE_SUBSTITUTION_STARTUP_DENIED",
                "EXTERNAL_RESTORED"],
}
phases = {}
for phase, markers in expected.items():
    file = source / (phase + ".serial.log")
    lines = file.read_text(errors="replace").splitlines() if file.exists() else []
    public = [line.strip() for line in lines if line.startswith(("GUEST_BOOT=", "EXTERNAL_"))]
    phases[phase] = dict(markers=public, passed=all(any(line.startswith(marker) for line in public) for marker in markers)
                        and "EXTERNAL_GUEST_EXIT=0" in public,
                        serial_sha256=hashlib.sha256(file.read_bytes()).hexdigest() if file.exists() else None)
boots = {line for p in phases.values() for line in p["markers"] if line.startswith("GUEST_BOOT=")}
result = dict(result="PASS" if all(p["passed"] for p in phases.values()) and len(boots) == 2 else "INCOMPLETE",
              phases=phases, distinct_boots=len(boots), scope="OpenBao 2.7.3 external software on two sequential guest boots, one hosted physical system.",
              product_source="d09b74878fb31dbbdeb7c635581d066ca9d8916b")
(out/"outcomes.json").write_text(json.dumps(result, indent=2)+"\n")
if (source/"environment.txt").exists():
    (out/"executed-identity.txt").write_bytes((source/"environment.txt").read_bytes())
print(json.dumps(result))
if result["result"] != "PASS":
    raise SystemExit(1)
