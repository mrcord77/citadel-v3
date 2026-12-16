"""Fresh named-handle operations through the residency launch boundary."""
import argparse
import hashlib
if not __debug__:
    raise RuntimeError("Functional checks require assertions")
import json
import os
from pathlib import Path
import subprocess
import tempfile

import location_admission
from location_manifest import REQUIRED, validate


def run(api, cli, output):
    output.mkdir(parents=True, exist_ok=False)
    manifest = output / "manifest.json"
    manifest.write_text(json.dumps(dict(version=1, allowed_locations=["lab-a", "lab-b"],
        resources={role: [dict(id=role, location="lab-a")] for role in REQUIRED})))
    wrapper = output / "launch-api"
    module = Path(__file__).with_name("location_manifest.py")
    wrapper.write_text("#!/usr/bin/env python3\nimport os,sys\nfrom pathlib import Path\nsys.path.insert(0," + repr(str(module.parent)) + ")\nfrom location_manifest import launch\np=os.environ.get('CITADEL_KEY_HANDLE_POLICY')\nif p:\n launch(Path(" + repr(str(manifest)) + "),Path(p),'lab-a',[" + repr(str(api)) + "])\nos.execv(" + repr(str(api)) + ",[" + repr(str(api)) + "])\n")
    wrapper.chmod(0o700)
    with tempfile.TemporaryDirectory(prefix="citadel-residency-") as working:
        package = Path(working) / "package"
        original_boot = location_admission.prepare(wrapper, cli, Path(working), package)
        config = json.loads((package / "cases.json").read_text())["config"]
        config["deployment_location"] = "lab-b"
        config["execution_admission"]["role"] = "fallback"
        validate(json.loads(manifest.read_text()), config, "lab-b")
        with tempfile.TemporaryDirectory(prefix="citadel-fallback-") as fallback:
            restored = location_admission.restore(api, cli, Path(fallback), package)
    wrong = output / "wrong-policy.json"
    wrong.write_text(json.dumps(dict(deployment_location="elsewhere")))
    refused = subprocess.run(["python3", str(module), str(manifest), str(wrong), "elsewhere", "--launch", str(api)], capture_output=True)
    if refused.returncode != 1 or b"Residency refused" not in refused.stderr:
        raise RuntimeError("wrong location was not refused")
    receipt = dict(result="PASS", api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
                   cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),
                   wrong_region_exit=refused.returncode, primary=original_boot, fallback=restored,
                   scope="WSL Linux processes; declared residency launch checks and named-handle functional controls")
    (output / "receipt.json").write_text(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("api", "cli", "output"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    run(args.api.resolve(), args.cli.resolve(), args.output.resolve())
