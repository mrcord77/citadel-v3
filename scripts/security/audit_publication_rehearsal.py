"""Test operator publication using real audit records written by the Citadel CLI."""
from concurrent.futures import ThreadPoolExecutor
import grp
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def exercise(binary, root):
    original = root / "service"
    second = root / "unrelated-service"
    witness = root / "witness"
    for path in (original, second, witness):
        path.mkdir()
    anchor = witness / "service-a.json"
    checks = []
    publisher = Path(__file__).with_name("publish_audit_checkpoint.py")

    def generate(directory, name):
        subprocess.run([binary, "--data-dir", directory, "key", "generate", "--key-type", "root",
                        "--name", name, "--activate"], env=dict(os.environ, CITADEL_MASTER_KEY="11" * 32),
                       check=True, capture_output=True)

    def call(mode, source=original, destination=anchor, extra=()):
        return subprocess.run([sys.executable, publisher, mode, "--cli", binary, "--snapshot", source,
                               "--checkpoint", destination, *extra], capture_output=True)

    def check(name, result, ok):
        assert (result.returncode == 0) == ok, (name, result.stderr)
        checks.append([name, result.returncode])

    generate(original, "old")
    generate(second, "other")
    log = original / "citadel-audit.jsonl"
    old = log.read_bytes()
    check("advance requires established observation", call("advance"), False)
    check("publication inside service data rejected", call("init", destination=original / "anchor"), False)
    with ThreadPoolExecutor(max_workers=8) as pool:
        group = grp.getgrgid(os.getgid()).gr_name
        results = list(pool.map(lambda _: call("init", extra=("--reader-group", group)), range(8)))
    assert sum(r.returncode == 0 for r in results) == 1
    checks.append(["concurrent initialization", [r.returncode for r in results]])
    assert anchor.stat().st_gid == os.getgid() and anchor.stat().st_mode & 0o777 == 0o640
    first = anchor.read_bytes()
    check("refuse second initialization", call("init"), False)
    check("retry on same history", call("advance"), True)
    assert anchor.read_bytes() == first
    generate(original, "new")
    extended = log.read_bytes()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: call("advance"), range(8)))
    assert all(r.returncode == 0 for r in results)
    expected = {"record_count": len(extended.splitlines()),
                "sha256": hashlib.sha256(extended.splitlines()[-1]).hexdigest()}
    assert all(json.loads(r.stdout) == expected for r in results)
    assert anchor.stat().st_gid == os.getgid() and anchor.stat().st_mode & 0o777 == 0o640
    retained = anchor.read_bytes()
    assert json.loads(retained) == expected
    checks.append(["concurrent advance", [r.returncode for r in results]])
    log.write_bytes(old)
    check("stale snapshot", call("advance"), False)
    assert anchor.read_bytes() == retained
    generate(second, "other2")
    check("different valid history", call("advance", source=second), False)
    assert anchor.read_bytes() == retained
    log.write_bytes(extended + b"{")
    check("damaged suffix", call("advance"), False)
    assert anchor.read_bytes() == retained
    log.write_bytes(extended)
    check("exact restoration", call("advance"), True)
    anchor.rename(witness / "offline")
    check("missing observation after enrollment", call("advance"), False)
    assert not anchor.exists()
    anchor.symlink_to(witness / "offline")
    check("substituted symbolic link", call("advance"), False)
    assert (witness / "offline").read_bytes() == retained
    return dict(result="PASS", checks=checks, final_record_count=expected["record_count"],
                cli_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(exercise(Path(sys.argv[1]).resolve(), Path(temp)), indent=2))