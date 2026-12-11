"""Run mixed stored-invoice traffic and lifecycle operations on three Linux VMs."""
import asyncio
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import authority_vm


async def export_file(vm, guest_path, output):
    code = f"import gzip; b=gzip.compress(open({guest_path!r},'rb').read()); open('/local/a6-transfer.gz','wb').write(b); print(len(b))"
    length = int((await vm.python(code))["stdout"])
    compressed = bytearray()
    for offset in range(0, length, 24000):
        part = await vm.python(f"import base64; f=open('/local/a6-transfer.gz','rb'); f.seek({offset}); print(base64.b64encode(f.read(24000)).decode())")
        compressed.extend(base64.b64decode(part["stdout"].strip(), validate=True))
    output.write_bytes(gzip.decompress(compressed))
    return hashlib.sha256(output.read_bytes()).hexdigest()


async def control(vm, action, **fields):
    payload = base64.b64encode(json.dumps(dict(action=action, **fields)).encode()).decode()
    result = await vm.command(["python3", "/workload-controls.py", payload])
    lines = [line for line in result["stdout"].splitlines() if line.startswith("A6_CONTROL ")]
    if len(lines) != 1:
        raise RuntimeError("invalid workload control receipt")
    return json.loads(lines[0][11:])


async def workload_trial(guests, output, facts):
    duration = int(os.environ.get("CITADEL_A6_SECONDS", "300"))
    concurrency = int(os.environ.get("CITADEL_A6_CONCURRENCY", "4"))
    seed = int(os.environ.get("CITADEL_A6_SEED", "90701"))
    lifecycle = os.environ.get("CITADEL_A6_LIFECYCLE", "1") == "1"
    paced = os.environ.get("CITADEL_A6_PACED", "0")
    if paced not in ("0", "1"):
        raise ValueError("CITADEL_A6_PACED must be 0 or 1")
    label = "mixed"
    events = []

    async def event(name, role, operation):
        started = time.monotonic_ns()
        result = await operation
        ended = time.monotonic_ns()
        row = dict(event=name, role=role, host_start_ns=started, host_end_ns=ended, result=result)
        events.append(row)
        (output / "control-events.json").write_text(json.dumps(events, indent=2))
        print("A6_EVENT " + json.dumps(row), flush=True)
        return result

    await guests["first"].scenario("prepare")
    for vm in guests.values():
        await vm.scenario("start")
    revoked = await guests["first"].scenario("revoke", target="warmed")
    assert revoked["status"] == 200, revoked
    for vm in guests.values():
        for index in (0, 1):
            valid = await vm.scenario("read", index=index, token="reader")
            assert valid["status"] == 200 and valid["exact"], valid
        denied = await vm.scenario("read", index=2, token="warmed")
        assert denied["status"] == 401 and not denied["exact"], denied
    created = await guests["first"].scenario("create", alias="load-revoke")
    assert created["status"] == 201, created
    for vm in guests.values():
        await control(vm, "copy-fixture")
        permitted = await vm.scenario("read", index=3, token="load-revoke")
        assert permitted["status"] == 200 and permitted["exact"], permitted
    before = {}
    for role, vm in guests.items():
        before[role] = await control(vm, "disk", paths=["/local"])
    before["authority"] = await control(guests["first"], "disk", paths=["/shared", "/shared/checkpoint"])
    for role, vm in guests.items():
        snapshot = await vm.command(["sh", "-c", "cat /proc/net/rpc/nfs /proc/self/mountstats"])
        (output / f"{role}.nfs-before.json").write_text(json.dumps(snapshot, indent=2))
    host_load_start = time.monotonic_ns()
    await asyncio.gather(*(event("workload-launch", role, control(vm, "launch", seconds=duration, paced=paced == "1",
        concurrency=concurrency, seed=seed + index, label=label)) for index, (role, vm) in enumerate(guests.items())))
    if lifecycle:
        await asyncio.sleep(min(60, duration / 4))
        for role, vm in guests.items():
            result = await event("rotate-under-load", role, control(vm, "rotate"))
            assert result["status"] == 200, result
            result = await event("backup-under-load", role, control(vm, "backup"))
            assert result["returncode"] == 0 and result["bytes"] > 0, result
            result = await event("rotated-roundtrip-under-load", role, control(vm, "sentinel"))
            assert result["exact"], result
        result = await event("revoke-under-load", "first", control(guests["first"], "scenario",
            command=dict(action="revoke", target="load-revoke")))
        assert result["status"] == 200, result
        for role, vm in guests.items():
            result = await event("revoke-verified-under-load", role, control(vm, "scenario",
                command=dict(action="read", index=3, token="load-revoke")))
            assert result["status"] == 401 and not result["exact"], result
    summaries = {}
    remaining = set(guests)
    deadline = time.monotonic() + duration + 240
    while remaining:
        for role in sorted(remaining):
            state = await control(guests[role], "status", label=label)
            if state["completed"]:
                summaries[role] = state["summary"]
                remaining.remove(role)
            elif state["failed"]:
                (output / f"{role}.worker-failure.json").write_text(json.dumps(state, indent=2))
                raise RuntimeError("guest workload failed: " + role)
        if remaining:
            if time.monotonic() > deadline:
                raise RuntimeError("workload completion timed out")
            await asyncio.sleep(5)
    host_load_end = time.monotonic_ns()
    for role, vm in guests.items():
        snapshot = await vm.command(["sh", "-c", "cat /proc/net/rpc/nfs /proc/self/mountstats"])
        (output / f"{role}.nfs-after.json").write_text(json.dumps(snapshot, indent=2))
    raw = {}
    for role, vm in guests.items():
        for suffix in ("requests.jsonl", "resources.jsonl", "summary.json"):
            destination = output / f"{role}.{suffix}"
            raw[destination.name] = await export_file(vm, f"/local/a6/{label}.{suffix}", destination)
    after = {}
    for role, vm in guests.items():
        after[role] = await control(vm, "disk", paths=["/local"])
    after["authority"] = await control(guests["first"], "disk", paths=["/shared", "/shared/checkpoint"])
    if lifecycle:
        for role, vm in guests.items():
            restored = await event("offline-backup-restore", role, control(vm, "restore"))
            assert restored["restore_returncode"] == 0, restored
    result = dict(duration_seconds=duration, concurrency_per_service=concurrency, base_seed=seed,
                  lifecycle_enabled=lifecycle,
                  host_load_start_ns=host_load_start, host_load_end_ns=host_load_end,
                  summaries=summaries, disk_before=before, disk_after=after, raw_sha256=raw)
    (output / "workload-results.json").write_text(json.dumps(result, indent=2))
    assert all(summary["correctness_passed"] for summary in summaries.values()), summaries
    print("A6_WORKLOAD " + json.dumps(result), flush=True)
    return events


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without Python optimization")
    script = Path(__file__).resolve().parent
    asyncio.run(authority_vm.main(workload_trial, [
        (script / "sustained_credential_guest.py", "workload.py"),
        (script / "sustained_credential_controls.py", "workload-controls.py"),
        (script / "distributed_credential_guest.py", "distributed_credential_guest.py"),
    ]))
