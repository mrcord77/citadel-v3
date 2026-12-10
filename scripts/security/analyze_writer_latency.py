"""Validate repeated revocation under load using each clock only within its owner."""
import argparse
from collections import Counter
import datetime
import hashlib
import json
import re
from pathlib import Path

from analyze_integrated_workload import distribution, guest_content_checks, runtime_profile

ROLES = ("first", "second")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def interval(row, start, end):
    a, b = row[start], row[end]
    require(type(a) is int and type(b) is int and 0 <= a <= b, "invalid monotonic interval")
    return a, b


def timed_result(event):
    host = interval(event, "host_start_ns", "host_end_ns")
    started = datetime.datetime.fromisoformat(event["started_utc"])
    ended = datetime.datetime.fromisoformat(event["finished_utc"])
    require(started.tzinfo is not None and ended.tzinfo is not None and started <= ended,
            "missing or reversed UTC record")
    result = event["result"]
    guest = interval(result, "start_monotonic_ns", "end_monotonic_ns")
    require(abs((guest[1] - guest[0]) / 1e6 - result["elapsed_ms"]) <= 1e-6,
            "inconsistent guest HTTP duration")
    require(guest[1] - guest[0] <= host[1] - host[0], "guest operation exceeds host envelope")
    return result, host, guest


def read_outcome(result, status, exact):
    require(result["status"] == status and result["exact"] is exact
            and result["plaintext_returned"] is exact, "incorrect plaintext or denial outcome")
    expected = result["expected_plaintext_sha256"]
    require(isinstance(expected, str) and re.fullmatch(r"[a-f0-9]{64}", expected),
            "missing expected plaintext digest")
    require(result["plaintext_sha256"] == expected if exact else result["plaintext_sha256"] is None,
            "plaintext digest disagrees with claimed outcome")


def workload(directory, result, role):
    summary = read(directory / f"{role}.summary.json")
    request_file = directory / f"{role}.requests.jsonl"
    raw = [json.loads(line) for line in request_file.read_bytes().splitlines() if line.strip()]
    for suffix in ("requests.jsonl", "summary.json", "resources.jsonl"):
        path = directory / f"{role}.{suffix}"
        require(hashlib.sha256(path.read_bytes()).hexdigest() == result["raw_sha256"][path.name],
                "raw workload hash mismatch")
    require(summary["completed"] == summary["dispatched"] == len(raw)
            and summary["outstanding"] == 0 and len(raw) > 0, "incomplete workload evidence")
    require(summary["verified"] == sum(row["verified"] is True for row in raw),
            "workload verification count disagrees with retained requests")
    require(summary["seconds"] == 480 and summary["concurrency"] == 4
            and summary["seed"] == 90701 + ROLES.index(role), "unexpected workload budget or seed")
    preflight_passed = bool(summary["preflight"]) and all(x["verified"] is True for x in summary["preflight"])
    content = guest_content_checks(raw)
    failures = []
    resources = [json.loads(line) for line in (directory / f"{role}.resources.jsonl").read_bytes().splitlines() if line.strip()]
    require(resources, "missing resource samples")
    window = interval(summary, "start_monotonic_ns", "end_monotonic_ns")
    require(window[1] - window[0] >= 480 * 10**9, "short workload")

    for row in raw:
        a, b = interval(row, "start_monotonic_ns", "end_monotonic_ns")
        require(window[0] <= a <= b <= window[1], "request outside workload interval")
        require(abs((b - a) / 1e6 - row["elapsed_ms"]) <= 1e-6, "invalid workload duration")
        correct = (row["verified"] is True and row["status"] == row["expected_status"]
                   and not row.get("transport_error")
                   and (row["operation"] == "encrypt" or row["exact"] is (row["status"] == 200)))
        if not correct:
            failures.append({key: row.get(key) for key in (
                "worker", "sequence", "operation", "alias", "start_monotonic_ns", "end_monotonic_ns",
                "status", "expected_status", "verified", "exact", "transport_error")})
    passed = (not failures and summary["correctness_passed"] is True and preflight_passed
              and not summary["sampling_errors"] and content["passed"])
    audit = dict(passed=passed, request_count=len(raw), verified_count=summary["verified"],
                 failed_request_count=len(failures), failed_requests=failures,
                 summary_correctness_passed=summary["correctness_passed"], preflight_passed=preflight_passed,
                 sampling_errors=summary["sampling_errors"], content_checks=content)
    return raw, window, audit


def require_overlapping_traffic(raw, guest, operation):
    require(any(row["verified"] is True and row["status"] == row["expected_status"]
                and row["start_monotonic_ns"] < guest[1]
                and row["end_monotonic_ns"] > guest[0] for row in raw),
            f"no verified workload request overlapped {operation}")


def summarize_directory(directory, expected_api, expected_cli):
    directory = Path(directory)
    result = read(directory / "writer-results.json")
    require(isinstance(result["host_measurement_sha256"], str)
            and re.fullmatch(r"[a-f0-9]{64}", result["host_measurement_sha256"]),
            "missing host measurement identity")
    require(not result.get("retention_errors"), "host evidence retention error")
    environment = read(directory / "environment.json")
    manifest = read(directory / "input-manifest.json")
    profile, boots = runtime_profile(result, manifest, environment)
    require(profile["api_sha256"] == expected_api and profile["cli_sha256"] == expected_cli,
            "unexpected executing binary")
    require(profile["duration_seconds"] == 480 and profile["concurrency_per_service"] == 4
            and profile["base_seed"] == 90701 and profile["acceleration"] == "kvm"
            and profile["network"] == "tap", "unexpected experiment profile")
    require(read(directory / "infrastructure-pass.json")["passed"] is True, "infrastructure failed")
    traffic = {role: workload(directory, result, role) for role in ROLES}
    trials = read(directory / "writer-trials.json")
    require(len(trials) == 32 and result["requested_trials"] == 32,
            "expected 32 retained revocation trials")
    require(result["warmup_seconds"] == 20 and result["trial_spacing_seconds"] == 10,
            "unexpected control schedule")
    events = read(directory / "writer-events.json")
    prepared = [event for event in events if event["event"] == "prepare"]
    require(len(prepared) == 1 and prepared[0]["result"]["complete"] is True
            and prepared[0]["result"]["count"] == 32, "missing credential preparation")
    credentials = prepared[0]["result"]["credentials"]
    require(len(credentials) == 32 and len({c["key_id"] for c in credentials}) == 32
            and len({c["alias"] for c in credentials}) == 32, "prepared credential identities repeat")
    ids, aliases = set(), set()
    revokes, observed, per_role = [], [], Counter()
    records = []
    first_writer = trials[0]["writer_role"]
    require(first_writer in ROLES and first_writer == result["first_writer"], "unknown writer")
    previous_end = result["host_load_start_ns"]
    for index, trial in enumerate(trials):
        require(trial["index"] == index, "missing or reordered trial")
        role = trial["writer_role"]
        require(role == ROLES[(ROLES.index(first_writer) + index) % 2], "writer order is not alternating")
        require(trial["revoke"] in events, "revocation missing from event register")
        revoke, ack_host, ack_guest = timed_result(trial["revoke"])
        require(all(revoke[k] == credentials[index][k] for k in ("index", "alias", "key_id")),
                "revoked identity differs from prepared manifest")
        require(trial["revoke"]["role"] == role, "writer identity mismatch")
        require(revoke["index"] == index and revoke["status"] == 200
                and revoke["acknowledged"] is True, "revocation did not acknowledge")
        require(revoke["response_status"] == "revoked" and revoke["response_key_id"] == revoke["key_id"],
                "acknowledgement body differs from target credential")
        require(revoke["key_id"] not in ids and revoke["alias"] not in aliases,
                "credential reused between revocations")
        require(isinstance(revoke["key_id"], str) and re.fullmatch(r"ck_[a-f0-9]{16}", revoke["key_id"])
                and revoke["alias"] == f"writer-target-{index:04d}", "invalid public credential identity")
        ids.add(revoke["key_id"])
        aliases.add(revoke["alias"])
        per_role[role] += 1
        phase_results = {}
        trial_start, trial_end = ack_host
        for phase, status, exact in (("prevalidate", 200, True), ("post_ack_probe", 401, False),
                                     ("survivor", 200, True)):
            require(set(trial[phase]) == set(ROLES), "missing replica probe")
            phase_results[phase] = {}
            for replica in ROLES:
                event = trial[phase][replica]
                require(event in events and event["trial"] == index, "probe missing from event register")
                reply, host, guest = timed_result(event)
                require(event["role"] == replica, "probe role differs from evidence")
                read_outcome(reply, status, exact)
                if phase == "survivor":
                    require(reply["alias"] == "reader", "survivor probe did not use the healthy reader")
                if phase != "survivor":
                    require(reply["index"] == index and reply["key_id"] == revoke["key_id"]
                            and reply["alias"] == revoke["alias"], "probe credential differs from revoked one")
                    reference = trial["prevalidate"]["first"]["result"]
                    require(reply["record_index"] == reference["record_index"]
                            and reply["expected_plaintext_sha256"] == reference["expected_plaintext_sha256"],
                            "record differs between prevalidation and post-ack probe")
                raw, window, _ = traffic[replica]
                require(window[0] <= guest[0] <= guest[1] <= window[1], "probe outside active workload")
                require_overlapping_traffic(raw, guest, "probe")
                require(any(r["end_monotonic_ns"] <= guest[0] for r in raw)
                        and any(r["start_monotonic_ns"] >= guest[1] for r in raw),
                        "missing verified traffic before or after probe")
                if index == 0:
                    require(guest[0] - window[0] >= 20 * 10**9, "insufficient workload warmup")
                if phase == "prevalidate":
                    require(host[1] <= ack_host[0], "prevalidation followed revocation")
                else:
                    require(host[0] >= ack_host[1], "post-ack request started before acknowledgement receipt")
                trial_start = min(trial_start, host[0])
                trial_end = max(trial_end, host[1])
                phase_results[phase][replica] = host
        require(previous_end <= trial_start <= trial_end <= result["host_load_end_ns"],
                "trials overlap or exceed measurement envelope")
        previous_end = trial_end
        own_window = traffic[role][1]
        require(own_window[0] <= ack_guest[0] <= ack_guest[1] <= own_window[1], "writer outside load")
        require_overlapping_traffic(traffic[role][0], ack_guest, "admin acknowledgement")
        require(not revoke.get("transport_error"), "revocation transport failed")
        revokes.append(ack_guest[1] - ack_guest[0])
        upper = max(p[1] for p in phase_results["post_ack_probe"].values()) - ack_host[1]
        observed.append(upper)
        records.append(dict(index=index, writer_role=role, credential_id=revoke["key_id"],
                            admin_http_ms=revokes[-1] / 1e6, both_denials_observed_ms=upper / 1e6))
    require(per_role == {"first": 16, "second": 16}, "unbalanced writer count")
    admin, denials = distribution(revokes), distribution(observed)
    budgets = dict(admin_p95=admin["p95_ms"] <= 2000, admin_max=admin["max_ms"] < 10000,
                   observed_denial_p95=denials["p95_ms"] <= 3000)
    background = {role: traffic[role][2] for role in ROLES}
    background_passed = all(audit["passed"] for audit in background.values())
    functional_passed = background_passed and result["passed"] is True
    budget_passed = all(budgets.values())
    return dict(functional_passed=functional_passed, control_passed=True, control_failure_count=0,
                background_workload_passed=background_passed, background_workload=background,
                failure_count=sum(audit["failed_request_count"] for audit in background.values()),
                host_campaign_passed=result["passed"], host_error_type=result.get("error_type"),
                evidence_integrity_passed=True, overall_passed=functional_passed and budget_passed,
                local_budget_passed=budget_passed,
                budget_checks=budgets, admin_http=admin, host_ack_to_both_denials=denials,
                boot_ids=boots, profile=profile, first_writer=first_writer, trials=records,
                input_identity=dict(kernel=manifest["kernel_sha256"], initrd=manifest["base_initrd_sha256"],
                                    runner=manifest["host_runner_sha256"], measurement=result["host_measurement_sha256"],
                                    files=manifest["files"]),
                traffic={role: len(traffic[role][0]) for role in ROLES})


def analyze(directories, expected_api, expected_cli):
    require(len(directories) == 2, "expected two confirmation sessions")
    sessions = {}
    all_boots = set()
    credential_ids = set()
    for directory in map(Path, directories):
        require(directory.name not in sessions, "duplicate session name")
        session = summarize_directory(directory, expected_api, expected_cli)
        require(not all_boots.intersection(session["boot_ids"]), "guest boot reused")
        all_boots.update(session["boot_ids"])
        identities = {trial["credential_id"] for trial in session["trials"]}
        require(not credential_ids.intersection(identities), "credential identity reused across sessions")
        credential_ids.update(identities)
        sessions[directory.name] = session
    require(len({s["first_writer"] for s in sessions.values()}) == 2, "starting writer order not reversed")
    require(len({json.dumps(s["profile"], sort_keys=True) for s in sessions.values()}) == 1,
            "confirmation profiles differ")
    require(len({json.dumps(s["input_identity"], sort_keys=True) for s in sessions.values()}) == 1,
            "executables or measuring scripts differ between confirmation sessions")
    functional_passed = all(s["functional_passed"] for s in sessions.values())
    budget_passed = all(s["local_budget_passed"] for s in sessions.values())
    return dict(functional_passed=functional_passed,
                control_passed=all(s["control_passed"] for s in sessions.values()),
                background_workload_passed=all(s["background_workload_passed"] for s in sessions.values()),
                evidence_integrity_passed=True,
                overall_passed=functional_passed and budget_passed,
                failure_count=sum(s["failure_count"] for s in sessions.values()),
                limits=dict(admin_http_p95_ms=2000, admin_http_max_exclusive_ms=10000,
                            host_ack_to_both_denials_p95_ms=3000),
                local_budget_passed=budget_passed,
                sessions=sessions,
                interpretation="Post-ack timing bounds when the two first probes returned denial, including orchestration. No transition time or instantaneous propagation is inferred.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sessions", type=Path, nargs=2)
    parser.add_argument("--api-sha256", required=True)
    parser.add_argument("--cli-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = analyze(args.sessions, args.api_sha256, args.cli_sha256)
    except (ValueError, KeyError, OSError, TypeError) as error:
        report = dict(functional_passed=False, control_passed=False, overall_passed=False,
                      evidence_integrity_passed=False, local_budget_passed=False, failure_count=1,
                      validation_error=str(error))
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    raise SystemExit(0 if report["functional_passed"] and report["local_budget_passed"] else 1)
