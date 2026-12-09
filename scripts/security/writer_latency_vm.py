"""Measure real credential revocation acknowledgements during mixed VM traffic."""
import asyncio
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import authority_vm
from sustained_credential_vm import control, export_file


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


async def writer(vm, action, **fields):
    payload = base64.b64encode(json.dumps(dict(action=action, **fields)).encode()).decode()
    result = await vm.command(["python3", "/writer.py", payload])
    lines = [line for line in result["stdout"].splitlines() if line.startswith("W1_RESULT ")]
    if len(lines) != 1:
        raise RuntimeError("missing writer measurement receipt")
    reply = json.loads(lines[0][10:])
    if not reply["ok"]:
        raise RuntimeError("guest writer command failed")
    return reply["result"]


async def writer_trial(guests, output, facts):
    duration = int(os.environ.get("CITADEL_WRITER_SECONDS", "480"))
    count = int(os.environ.get("CITADEL_WRITER_COUNT", "32"))
    concurrency = int(os.environ.get("CITADEL_WRITER_CONCURRENCY", "4"))
    warmup = float(os.environ.get("CITADEL_WRITER_WARMUP", "20"))
    spacing = float(os.environ.get("CITADEL_WRITER_SPACING", "10"))
    seed = int(os.environ.get("CITADEL_WRITER_SEED", "90701"))
    first_writer = os.environ.get("CITADEL_WRITER_FIRST", "first")
    if not (1 <= count <= 64 and 60 <= duration <= 1200 and first_writer in guests):
        raise ValueError("invalid writer measurement profile")
    roles = (first_writer, next(role for role in guests if role != first_writer))
    label = "writer-mixed"
    events, trials = [], []
    result = dict(duration_seconds=duration, concurrency_per_service=concurrency, base_seed=seed,
                  warmup_seconds=warmup, trial_spacing_seconds=spacing, requested_trials=count, first_writer=first_writer,
                  summaries={}, raw_sha256={}, passed=False,
                  host_measurement_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())

    def save():
        (output / "writer-events.json").write_text(json.dumps(events, indent=2))
        (output / "writer-trials.json").write_text(json.dumps(trials, indent=2))
        (output / "writer-results.json").write_text(json.dumps(result, indent=2))

    async def event(name, role, operation, trial=None):
        row = dict(event=name, role=role, trial=trial, started_utc=utc_now(), host_start_ns=time.monotonic_ns())
        events.append(row)
        try:
            row["result"] = await operation
            return row
        except BaseException as error:
            row["error_type"] = type(error).__name__
            raise
        finally:
            row.update(host_end_ns=time.monotonic_ns(), finished_utc=utc_now())

    async def timed_writer(name, role, action, index=None):
        fields = {} if index is None else dict(index=index)
        return await event(name, role, writer(guests[role], action, **fields), index)

    save()
    await guests["first"].scenario("prepare")
    await asyncio.gather(*(vm.scenario("start") for vm in guests.values()))
    revoked = await guests["first"].scenario("revoke", target="warmed")
    if revoked["status"] != 200:
        raise RuntimeError("could not prepare revoked workload control")
    prepared = await event("prepare", "first", writer(guests["first"], "writer-prepare", count=count))
    if prepared["result"]["count"] != count:
        raise RuntimeError("incorrect target credential count")
    for role, vm in guests.items():
        await control(vm, "copy-fixture")
        for index in range(count):
            checked = await timed_writer("initial-prevalidate", role, "writer-prevalidate", index)
            if checked["result"]["status"] != 200 or not checked["result"]["exact"]:
                raise RuntimeError("target credential did not read before load")
    save()
    for role, vm in guests.items():
        snapshot = await vm.command(["sh", "-c", "cat /proc/net/rpc/nfs /proc/self/mountstats"])
        (output / f"{role}.nfs-before.json").write_text(json.dumps(snapshot, indent=2))
    result["host_load_start_ns"] = time.monotonic_ns()
    load_started = True
    try:
        await asyncio.gather(*(event("workload-launch", role, control(vm, "launch", seconds=duration,
            concurrency=concurrency, seed=seed + offset, label=label))
            for offset, (role, vm) in enumerate(guests.items())))
        result["schedule_anchor_host_ns"] = time.monotonic_ns()
        await asyncio.sleep(warmup)
        for index in range(count):
            scheduled = result["schedule_anchor_host_ns"] + int((warmup + spacing * index) * 1e9)
            await asyncio.sleep(max(0, (scheduled - time.monotonic_ns()) / 1e9))
            for role, vm in guests.items():
                state = await control(vm, "status", label=label)
                if state["completed"] or state["failed"]:
                    raise RuntimeError("workload stopped before revocation campaign completed")
            if time.monotonic_ns() - result["host_load_start_ns"] > (duration - 30) * 1e9:
                raise RuntimeError("insufficient remaining workload budget for next revocation")
            trial = dict(index=index, scheduled_host_start_ns=scheduled, writer_role=roles[index % 2], prevalidate={}, post_ack_probe={}, survivor={})
            trials.append(trial)
            checked = await asyncio.gather(*(timed_writer("prevalidate", role, "writer-prevalidate", index) for role in guests))
            trial["prevalidate"] = {row["role"]: row for row in checked}
            if any(row["result"]["status"] != 200 or not row["result"]["exact"] for row in checked):
                raise RuntimeError("target not readable immediately before revocation")
            trial["revoke"] = await timed_writer("revoke", trial["writer_role"], "writer-revoke", index)
            if not trial["revoke"]["result"]["acknowledged"]:
                raise RuntimeError("revocation was not acknowledged")
            probes = await asyncio.gather(*(timed_writer("post-ack-probe", role, "writer-probe", index) for role in guests))
            trial["post_ack_probe"] = {row["role"]: row for row in probes}
            if any(row["result"]["status"] != 401 or row["result"]["plaintext_returned"] for row in probes):
                raise RuntimeError("revoked credential returned an incorrect response after acknowledgement")
            healthy = await asyncio.gather(*(timed_writer("survivor", role, "writer-survivor", index) for role in guests))
            trial["survivor"] = {row["role"]: row for row in healthy}
            if any(row["result"]["status"] != 200 or not row["result"]["exact"] for row in healthy):
                raise RuntimeError("healthy credential failed during revocation campaign")
            save()
        remaining = set(guests)
        deadline = time.monotonic() + duration + 120
        while remaining:
            for role in sorted(remaining):
                state = await control(guests[role], "status", label=label)
                if state["completed"]:
                    result["summaries"][role] = state["summary"]
                    remaining.remove(role)
                elif state["failed"]:
                    raise RuntimeError("mixed workload failed")
            if remaining:
                if time.monotonic() > deadline:
                    raise RuntimeError("workload completion timed out")
                await asyncio.sleep(5)
        result["host_load_end_ns"] = time.monotonic_ns()
        if not all(summary["correctness_passed"] for summary in result["summaries"].values()):
            raise RuntimeError("mixed workload correctness failed")
        result["passed"] = True
    except BaseException as error:
        result["error_type"] = type(error).__name__
        raise
    finally:
        if load_started:
            for role, vm in guests.items():
                try:
                    snapshot = await vm.command(["sh", "-c", "cat /proc/net/rpc/nfs /proc/self/mountstats"])
                    (output / f"{role}.nfs-after.json").write_text(json.dumps(snapshot, indent=2))
                    for suffix in ("requests.jsonl", "resources.jsonl", "summary.json"):
                        destination = output / f"{role}.{suffix}"
                        result["raw_sha256"][destination.name] = await export_file(vm, f"/local/a6/{label}.{suffix}", destination)
                except Exception as error:
                    result.setdefault("retention_errors", {})[role] = type(error).__name__
        save()
    return events


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without Python optimization")
    script = Path(__file__).resolve().parent
    asyncio.run(authority_vm.main(writer_trial, [
        (script / "sustained_credential_guest.py", "workload.py"),
        (script / "sustained_credential_controls.py", "workload-controls.py"),
        (script / "distributed_credential_guest.py", "distributed_credential_guest.py"),
        (script / "writer_latency_guest.py", "writer.py"),
    ]))
