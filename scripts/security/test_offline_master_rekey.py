#!/usr/bin/env python3
"""Process-crash regression using real CLI artifacts and the rekey helper.

Run on Linux with --bin-dir TARGET/debug --work-dir OWNER_ONLY_DIRECTORY.
Fault injection is confined to forked test workers. It does not model loss of
device caches or filesystem writes after a physical power interruption.
"""
import argparse
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time
from types import SimpleNamespace


MODULE_PATH = Path(__file__).resolve().parents[1] / "offline_master_rekey.py"
SPEC = importlib.util.spec_from_file_location("coordinator", MODULE_PATH)
COORDINATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COORDINATOR)
CRASH = 91
TOKEN = "synthetic-in-house-rekey-credential"


def check(condition, description):
    if not condition:
        raise AssertionError(description)


def invoke(binary, data, master, *arguments, success=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env["CITADEL_MASTER_KEY"] = Path(master).read_bytes().hex()
    result = subprocess.run([str(binary), "--data-dir", str(data), *arguments],
                            env=env, capture_output=True, text=True, timeout=30)
    check((result.returncode == 0) == success,
          f"CLI {arguments} returned {result.returncode}: {result.stderr}")
    return result


def fixture(root, binaries):
    root.mkdir(mode=0o700)
    data = root / "data"
    data.mkdir(mode=0o700)
    for name in ("master", "next"):
        subprocess.run([str(binaries / "citadel-root-key"), "init", str(root / name)],
                       check=True, capture_output=True)
    cli = binaries / "citadel"
    invoke(cli, data, root / "master", "key", "generate", "--name", "root",
           "--key-type", "root", "--activate")
    key = next((data / "keys").glob("*.json"))
    key_id = key.stem
    invoke(cli, data, root / "master", "key", "rotate", key_id)
    invoke(cli, data, root / "master", "key", "generate", "--name", "domain",
           "--key-type", "domain", "--parent", key_id, "--activate")
    invoke(cli, data, root / "master", "backup", "create", str(root / "retained.backup"))
    old = (root / "master").read_bytes()
    credentials = {"keys": [
        {"id": "active", "active": True, "key_hash": hmac.digest(old, TOKEN.encode(), "sha256").hex(),
         "scopes": ["read"], "allowed_domains": ["synthetic-domain"]},
        {"id": "revoked", "active": False, "key_hash": hmac.digest(old, b"revoked-token", "sha256").hex(),
         "scopes": ["read"], "allowed_domains": ["synthetic-domain"]}]}
    (root / "credentials.json").write_text(json.dumps(credentials))
    (root / "tokens.json").write_text(json.dumps({"active": TOKEN}))
    for path in root.rglob("*"):
        path.chmod(0o700 if path.is_dir() else 0o600)


def inventory(root):
    manifest = {"data_dir": str(root / "data"), "master": str(root / "master"),
                "next_master": str(root / "next"), "credentials": str(root / "credentials.json"),
                "backups": [str(root / "retained.backup")]}
    path = root / "manifest.json"
    path.write_text(json.dumps(manifest))
    path.chmod(0o600)
    return manifest, path


def args(root, command, binaries):
    return SimpleNamespace(command=command, manifest=root / "manifest.json",
                           helper=str(binaries / "citadel-rekey-artifact"),
                           tokens=root / "tokens.json", limit=None)


def worker(root, command, binaries, point=None, asset=None):
    pid = os.fork()
    if pid == 0:
        try:
            # Only this disposable child modifies Python's runtime functions.
            original_open = os.open
            original_replace = os.replace
            original_rename = os.rename
            original_mkdir = Path.mkdir
            original_run = subprocess.run
            targets = dict((Path(r["path"]), r["kind"]) for r in
                           COORDINATOR.decode((root / "data/.external-master-rekey/plan.json").read_bytes())["rows"]) if command == "commit" else {}

            def fault(where, path):
                path = Path(path)
                selected = (point == where and
                            ((asset == "plan" and path.name == "plan.json") or
                             (asset == "marker" and path.name == "publishing") or
                             (asset == "receipt" and path.name.startswith(".external-master-receipt-")) or
                             (asset == "fence" and path.name == ".external-master-rekey") or
                             targets.get(path) == asset))
                if selected:
                    os._exit(CRASH)

            def opened(path, flags, *extra, **kwargs):
                candidate = Path(path) if isinstance(path, (str, bytes, os.PathLike)) else None
                target = None
                if candidate and candidate.name.startswith(".citadel-rekey-publish-"):
                    target = candidate.with_name(candidate.name.removeprefix(".citadel-rekey-publish-"))
                    fault("before-temp", target)
                result = original_open(path, flags, *extra, **kwargs)
                if target:
                    fault("after-temp", target)
                return result

            def replaced(source, destination, *extra, **kwargs):
                fault("before-rename", destination)
                result = original_replace(source, destination, *extra, **kwargs)
                fault("after-rename", destination)
                return result

            def renamed(source, destination, *extra, **kwargs):
                fault("before-rename", destination)
                result = original_rename(source, destination, *extra, **kwargs)
                fault("after-rename", destination)
                return result

            def made(path, *extra, **kwargs):
                fault("before-mkdir", path)
                result = original_mkdir(path, *extra, **kwargs)
                fault("after-mkdir", path)
                return result

            def invoked(arguments, *extra, **kwargs):
                if isinstance(arguments, list) and Path(arguments[0]).name == "citadel-rekey-artifact":
                    if point == "stalled-helper":
                        os.kill(os.getpid(), signal.SIGSTOP)
                    result = original_run(arguments, *extra, **kwargs)
                    if point == "after-helper" and arguments[1] == asset:
                        os._exit(CRASH)
                    return result
                return original_run(arguments, *extra, **kwargs)

            os.open, os.replace, os.rename, Path.mkdir = opened, replaced, renamed, made
            subprocess.run = invoked
            COORDINATOR.run(args(root, command, binaries))
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        done, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
        if done:
            if os.WIFSTOPPED(status):
                check(point == "stalled-helper", "unexpected stopped worker")
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                return -signal.SIGKILL
            return os.waitstatus_to_exitcode(status)
        time.sleep(0.01)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    raise AssertionError("test worker timed out")


def denied_start(root, binaries):
    invoke(binaries / "citadel", root / "data", root / "master", "key", "graph", success=False)


def no_staged_copies(directory):
    check(not any(path.is_dir() or path.name.isdecimal() for path in directory.rglob("*")),
          "closed transaction retains no staged artifact batches or numbered copies")


def validate(root, binaries, old):
    check(worker(root, "verify", binaries) == 0, "final verification")
    check(not (root / "data/.external-master-rekey").exists(), "startup fence cleared")
    check((root / "master").read_bytes() == (root / "next").read_bytes(), "new master published")
    check(len(list((root / "data").glob(".external-master-receipt-*"))) == 1, "one retained receipt")
    no_staged_copies(next((root / "data").glob(".external-master-receipt-*")))
    invoke(binaries / "citadel", root / "data", root / "master", "key", "graph")
    invoke(binaries / "citadel", root / "data", root / "master", "backup", "verify", str(root / "retained.backup"))
    old_path = root / "old-for-negative-control"
    old_path.write_bytes(old)
    old_path.chmod(0o600)
    invoke(binaries / "citadel", root / "data", old_path, "backup", "verify", str(root / "retained.backup"), success=False)
    store = json.loads((root / "credentials.json").read_text())
    check(hmac.compare_digest(store["keys"][0]["key_hash"], hmac.digest((root / "master").read_bytes(), TOKEN.encode(), "sha256").hex()),
          "same credential verifies under new master")
    check(store["keys"][1]["active"] is False and store["keys"][1]["key_hash"] == "", "revoked credential remains disabled")
    check(store["keys"][0]["allowed_domains"] == ["synthetic-domain"], "credential scope retained")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path)
    options = parser.parse_args()
    os.umask(0o077)
    work = options.work_dir.resolve()
    work.mkdir(mode=0o700)
    template = work / "template"
    fixture(template, options.bin_dir)
    results = []
    coordinator_hash = hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest()
    binaries_hash = {name: COORDINATOR.file_hash(options.bin_dir / name) for name in
                     ("citadel", "citadel-root-key", "citadel-rekey-artifact")}

    def fresh(name):
        root = work / name
        shutil.copytree(template, root)
        inventory(root)
        return root

    def record(name, **extra):
        result = {"case": name, "passed": True, **extra}
        results.append(result)
        with (work / "results.jsonl").open("a") as out:
            out.write(json.dumps(result) + "\n")
        print(json.dumps(result), flush=True)

    root = fresh("conditional-credential")
    path = root / "credentials.json"
    store = json.loads(path.read_bytes())
    store["keys"][0]["validity"] = {"expires_at": "2100-01-01T00:00:00Z"}
    path.write_text(json.dumps(store))
    original = path.read_bytes()
    check(worker(root, "prepare", options.bin_dir) != 0, "active conditional credential refused")
    check(path.read_bytes() == original, "original credential remains unchanged")
    check(not (root / "data/.external-master-rekey/plan.json").exists(), "no publishable plan")
    check(worker(root, "cancel", options.bin_dir) == 0, "original custody restored")
    store["keys"][0]["active"] = False
    path.write_text(json.dumps(store))
    (root / "tokens.json").write_text("{}")
    check(worker(root, "prepare", options.bin_dir) == 0, "revoked conditional credential permits rotation")
    check(worker(root, "commit", options.bin_dir) == 0, "credential retirement committed")
    check(worker(root, "verify", options.bin_dir) == 0, "completed rotation verifies")
    check(not json.loads(path.read_bytes())["keys"][0]["active"], "revoked credential stays inactive")
    record("conditional-credential")

    cases = [("prepare", point, "fence") for point in ("before-mkdir", "after-mkdir")]
    cases += [("prepare", point, "plan") for point in ("before-rename", "after-rename")]
    cases += [("prepare", "after-helper", asset) for asset in ("key", "backup")]
    cases += [("commit", point, "marker") for point in ("before-rename", "after-rename")]
    cases += [("commit", point, asset) for asset in ("key", "backup", "credentials", "master")
              for point in ("before-temp", "after-temp", "before-rename", "after-rename")]
    cases += [("verify", point, "receipt") for point in ("before-rename", "after-rename")]
    for command, point, asset in cases:
        name = f"{command}-{asset}-{point}"
        root = fresh(name)
        old = (root / "master").read_bytes()
        if command != "prepare":
            check(worker(root, "prepare", options.bin_dir) == 0, "prepare fixture")
        if command == "verify":
            check(worker(root, "commit", options.bin_dir) == 0, "commit fixture")
        check(worker(root, command, options.bin_dir, point, asset) == CRASH, f"fault reached: {name}")
        fence = root / "data/.external-master-rekey"
        if fence.exists():
            denied_start(root, options.bin_dir)
        if (fence / "publishing").exists():
            check(worker(root, "cancel", options.bin_dir) != 0, "cancellation refused after publication starts")
        if not (fence / "plan.json").exists() and not list((root / "data").glob(".external-master-receipt-*")):
            check(worker(root, "prepare", options.bin_dir) == 0, "resume preparation")
        if command != "verify":
            check(worker(root, "commit", options.bin_dir) == 0, "resume publication")
        validate(root, options.bin_dir, old)
        record(name, crash_exit=CRASH)

    root = fresh("stalled-preparation")
    old = (root / "master").read_bytes()
    check(worker(root, "prepare", options.bin_dir, "stalled-helper", "key") == -signal.SIGKILL,
          "stalled helper worker killed")
    denied_start(root, options.bin_dir)
    check(worker(root, "prepare", options.bin_dir) == 0, "resume interrupted helper preparation")
    check(worker(root, "commit", options.bin_dir) == 0, "commit resumed preparation")
    validate(root, options.bin_dir, old)
    record("stalled-preparation", terminated_signal=signal.SIGKILL)

    for interruption in (False, True):
        name = "cancel-interrupted-preparation" if interruption else "cancel-complete-preparation"
        root = fresh(name)
        before = {str(path): COORDINATOR.file_hash(path) for path in
                  [*list((root / "data/keys").glob("*.json")), root / "retained.backup", root / "credentials.json", root / "master"]}
        check(worker(root, "prepare", options.bin_dir, "after-helper" if interruption else None, "backup")
              == (CRASH if interruption else 0), "prepare cancellation control")
        check(worker(root, "cancel", options.bin_dir) == 0, "cancel unpublished preparation")
        no_staged_copies(next((root / "data").glob(".external-master-cancelled-*")))
        for path, expected in before.items():
            check(COORDINATOR.file_hash(Path(path)) == expected, "cancel retains original inventory")
        invoke(options.bin_dir / "citadel", root / "data", root / "master", "key", "graph")
        record(name)

    for target in ("input", "candidate", "next-master"):
        root = fresh(f"damaged-{target}")
        check(worker(root, "prepare", options.bin_dir) == 0, "prepare damage control")
        plan = json.loads((root / "data/.external-master-rekey/plan.json").read_text())
        path = {"input": Path(plan["rows"][0]["path"]),
                "candidate": root / "data/.external-master-rekey" / plan["rows"][0]["stage"],
                "next-master": root / "next"}[target]
        baseline = {row["path"]: COORDINATOR.file_hash(Path(row["path"])) for row in plan["rows"]}
        path.write_bytes(b"damaged")
        check(worker(root, "commit", options.bin_dir) != 0, "damaged artifact refused")
        for row in plan["rows"]:
            if Path(row["path"]) != path:
                check(COORDINATOR.file_hash(Path(row["path"])) == baseline[row["path"]], "no publication after preflight failure")
        denied_start(root, options.bin_dir)
        record(f"damaged-{target}")

    for target in ("directory", "migration", "credentials"):
        root = fresh(f"lock-{target}")
        path = {"directory": root / "data", "migration": root / "data/live-kek-migration.lock",
                "credentials": root / "credentials.json.lock"}[target]
        fd = os.open(path, os.O_RDONLY if target == "directory" else os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            check(worker(root, "prepare", options.bin_dir) != 0, "competing lock refused")
            check(not (root / "data/.external-master-rekey").exists(), "no fence created under contention")
        finally:
            os.close(fd)
        check(worker(root, "prepare", options.bin_dir) == 0, "prepare after lock release")
        check(worker(root, "cancel", options.bin_dir) == 0, "cancel unpublished preparation")
        no_staged_copies(next((root / "data").glob(".external-master-cancelled-*")))
        record(f"lock-{target}")

    check(coordinator_hash == hashlib.sha256(MODULE_PATH.read_bytes()).hexdigest(), "coordinator fixed throughout campaign")
    check(binaries_hash == {name: COORDINATOR.file_hash(options.bin_dir / name) for name in binaries_hash},
          "binaries fixed throughout campaign")
    (work / "summary.json").write_text(json.dumps({"passed": len(results), "failed": 0,
        "kind": "deterministic process crashes under WSL2 on one physical host",
        "coordinator_sha256": coordinator_hash, "binaries_sha256": binaries_hash}, indent=2))


if __name__ == "__main__":
    main()
