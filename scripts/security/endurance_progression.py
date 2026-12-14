"""Persist and supervise a sequential paced VM campaign using one pinned candidate."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import tarfile
import time


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def save(path, value):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


@contextmanager
def locked(root):
    with (root / "queue.lock").open("a+b") as lock:
        lock.seek(0, os.SEEK_END)
        if lock.tell() == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            if os.name == "nt":
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


def read_queue(root):
    plan = load(root / "plan.json")
    state = load(root / "state.json")
    if sha256(root / "plan.json") != state["plan_sha256"]:
        raise ValueError("registered queue plan changed")
    for name, expected in plan["frozen_files"].items():
        if sha256(Path(name)) != expected:
            raise ValueError("frozen harness or verifier changed")
    return plan, state


def candidate(root, state):
    path = root / "candidate.json"
    if state["candidate_sha256"] is None:
        raise ValueError("waiting for a verified final signed candidate")
    if sha256(path) != state["candidate_sha256"]:
        raise ValueError("selected candidate registration changed")
    selected = load(path)
    for field in ("archive", "bin_dir", "verification_receipt"):
        if not isinstance(selected.get(field), str) or not selected[field]:
            raise ValueError("candidate registration needs explicit artifact paths")
    for field in ("archive_sha256", "verification_receipt_sha256", "citadel-api_sha256", "citadel_sha256"):
        if not isinstance(selected.get(field), str) or not re.fullmatch("[0-9a-f]{64}", selected[field]):
            raise ValueError("candidate registration needs exact SHA-256 hashes")
    if not re.fullmatch("[0-9a-f]{40}", selected.get("source_commit", "")) or selected.get("dependency_profile") not in ("software-patched", "source-lock"):
        raise ValueError("candidate source or dependency profile is invalid")
    archive = Path(selected["archive"])
    if sha256(archive) != selected["archive_sha256"]:
        raise ValueError("selected signed artifact hash differs")
    receipt = Path(selected["verification_receipt"])
    if sha256(receipt) != selected["verification_receipt_sha256"]:
        raise ValueError("artifact verification receipt differs")
    lines = receipt.read_text().strip().splitlines()
    if not lines:
        raise ValueError("artifact verification receipt is empty")
    verification = json.loads(lines[-1])
    if verification["verified"] is not True or verification["source_commit"] != selected["source_commit"] or verification["dependency_profile"] != selected["dependency_profile"]:
        raise ValueError("artifact verification identity differs")
    with tarfile.open(archive) as bundle:
        provenance = json.load(bundle.extractfile("candidate/provenance.json"))
        manifest = json.load(bundle.extractfile("candidate/manifest.json"))
        if provenance["source_commit"] != selected["source_commit"] or provenance["dependency_profile"] != selected["dependency_profile"]:
            raise ValueError("signed artifact provenance differs")
        for name in ("citadel-api", "citadel"):
            expected = selected[name + "_sha256"]
            if manifest["files"]["bin/" + name] != expected:
                raise ValueError("signed binary manifest differs")
            member = bundle.extractfile("candidate/bin/" + name)
            if hashlib.file_digest(member, "sha256").hexdigest() != expected or sha256(Path(selected["bin_dir"]) / name) != expected:
                raise ValueError("exact signed executable differs")
    return selected


def next_job(plan, state):
    for index, job in enumerate(state["jobs"]):
        if job["state"] == "PASS":
            continue
        if job["state"] != "QUEUED":
            return None, "existing attempt is " + job["state"]
        if index and state["jobs"][index - 1]["state"] != "PASS":
            return None, "previous candidate stage has not passed"
        return index, None
    return None, "all registered stages verified"


def preflight(root):
    plan, state = read_queue(root)
    index, reason = next_job(plan, state)
    if index is None:
        return dict(ready=False, reason=reason)
    for previous in range(index):
        receipt = root / plan["jobs"][previous]["id"] / "verification.json"
        if sha256(receipt) != state["jobs"][previous]["verification_sha256"]:
            return dict(ready=False, reason="previous verification receipt changed")
    try:
        selected = candidate(root, state)
    except (ValueError, OSError, KeyError, tarfile.TarError) as error:
        return dict(ready=False, reason=str(error))
    held = load(Path(plan["held_supervisor_status"]))
    if held["state"] not in ("FINISHED", "INCOMPLETE"):
        return dict(ready=False, reason="held campaign still active or unresolved")
    for path in plan["required_paths"]:
        if not Path(path).exists():
            return dict(ready=False, reason="required VM input unavailable")
    for drive in plan["space_roots"]:
        if shutil.disk_usage(drive).free < plan["minimum_free_bytes"]:
            return dict(ready=False, reason="free space below registered threshold")
    trial = root / plan["jobs"][index]["id"] / "trial"
    if trial.exists():
        return dict(ready=False, reason="existing trial must be retained and reviewed")
    return dict(ready=True, index=index, job=plan["jobs"][index], candidate_source=selected["source_commit"])


def linux(path):
    text = str(path)
    windows = PureWindowsPath(text)
    if windows.drive:
        return "/mnt/" + windows.drive[0].lower() + "/" + "/".join(windows.parts[1:])
    return text


def verify_result(root, index):
    plan, state = read_queue(root)
    if index is None or not 0 <= index < len(state["jobs"]) or state["jobs"][index]["state"] == "QUEUED":
        raise ValueError("select an existing registered attempt")
    if any(job["state"] != "PASS" for job in state["jobs"][:index]):
        raise ValueError("previous candidate stage has not passed")
    selected = candidate(root, state)
    job = plan["jobs"][index]
    directory = root / job["id"]
    exited = load(directory / "exit.json")
    if exited["returncode"] != 0:
        raise ValueError("VM harness exited unsuccessfully")
    verifier = Path(plan["verifier"])
    specification = importlib.util.spec_from_file_location("frozen_endurance_verifier", verifier)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    result = module.verify(directory / "trial", job["seconds"], job["seed"],
                           selected["citadel-api_sha256"], selected["citadel_sha256"])
    save(directory / "verification.json", result)
    state["jobs"][index]["state"] = "PASS"
    state["jobs"][index]["verification_sha256"] = sha256(directory / "verification.json")
    save(root / "state.json", state)
    return result


def run_next(root):
    with locked(root):
        readiness = preflight(root)
        if not readiness["ready"]:
            return readiness
        plan, state = read_queue(root)
        selected = candidate(root, state)
        index = readiness["index"]
        job = plan["jobs"][index]
        directory = root / job["id"]
        directory.mkdir()
        state["jobs"][index].update(state="STARTING", started_utc=datetime.now(timezone.utc).isoformat())
        save(root / "state.json", state)
    environment = [
        "CITADEL_VM_ACCEL=kvm", "CITADEL_VM_NETWORK=tap",
        "CITADEL_VM_DISK_ROOT=" + linux(directory / "disks"),
        "CITADEL_A6_SECONDS=" + str(job["seconds"]), "CITADEL_A6_CONCURRENCY=1",
        "CITADEL_A6_PACED=1", "CITADEL_A6_SEED=" + str(job["seed"]), "CITADEL_A6_LIFECYCLE=1",
    ]
    command = ["wsl", "-d", plan["distribution"], "-u", "root", "--cd", linux(plan["harness_root"]), "--",
               "/usr/bin/env", *environment, "unshare", "--net", "/usr/bin/python3",
               linux(Path(plan["harness_root"]) / "scripts/security/sustained_credential_vm.py"),
               linux(plan["vm_base"]), linux(plan["guest_root"]),
               linux(Path(selected["bin_dir"]) / "citadel-api"), linux(Path(selected["bin_dir"]) / "citadel"),
               "scripts/security/distributed_credential_guest.py", linux(directory / "trial")]
    save(directory / "command.json", command)
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)
    try:
        with (directory / "harness.log").open("xb") as log:
            child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, creationflags=flags)
            while True:
                returncode = child.poll()
                with locked(root):
                    plan, state = read_queue(root)
                    state["jobs"][index].update(state="RUNNING", child_pid=child.pid,
                                                checked_utc=datetime.now(timezone.utc).isoformat())
                    save(root / "state.json", state)
                if returncode is not None:
                    break
                time.sleep(30)
        save(directory / "exit.json", dict(returncode=returncode, ended_utc=datetime.now(timezone.utc).isoformat()))
        with locked(root):
            return verify_result(root, index)
    except BaseException as error:
        with locked(root):
            plan, state = read_queue(root)
            state["jobs"][index].update(state="INCOMPLETE", error=str(error))
            save(root / "state.json", state)
        raise
    finally:
        if os.name == "nt":
            ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "preflight", "bind", "verify", "run-next", "run-sequence"))
    parser.add_argument("queue", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--index", type=int)
    args = parser.parse_args()
    root = args.queue.resolve()
    if args.action == "status":
        plan, state = read_queue(root)
        result = dict(state=state, preflight=preflight(root), held=load(Path(plan["held_supervisor_status"])))
    elif args.action == "preflight":
        result = preflight(root)
    elif args.action == "bind":
        if args.candidate is None:
            raise ValueError("bind requires --candidate registration.json")
        with locked(root):
            plan, state = read_queue(root)
            if state["candidate_sha256"] is not None or any(job["state"] != "QUEUED" for job in state["jobs"]):
                raise ValueError("candidate already selected or campaign already started")
            registration = args.candidate.read_bytes()
            save(root / "candidate.json", json.loads(registration))
            state["candidate_sha256"] = sha256(root / "candidate.json")
            candidate(root, state)
            save(root / "state.json", state)
            result = dict(bound=True, candidate_sha256=state["candidate_sha256"])
    elif args.action == "verify":
        with locked(root):
            result = verify_result(root, args.index)
    else:
        result = run_next(root)
        while args.action == "run-sequence" and result.get("result") == "PASS":
            result = run_next(root)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        print(json.dumps(dict(result="BLOCKED", reason=str(error))))
        raise SystemExit(2)
