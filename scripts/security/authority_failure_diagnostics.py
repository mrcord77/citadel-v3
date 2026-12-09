"""Verify opaque HTTP dependency failures and sanitized operator diagnostics."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("api", type=Path)
parser.add_argument("cli", type=Path)
parser.add_argument("output", type=Path)
args = parser.parse_args()
args.output.mkdir(exist_ok=False)
result = dict(passed=False, api_sha256=hashlib.sha256(args.api.read_bytes()).hexdigest(),
              cli_sha256=hashlib.sha256(args.cli.read_bytes()).hexdigest(), decisions=[])


def save():
    (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")


def require(case, condition, **details):
    result["decisions"].append(dict(case=case, passed=bool(condition), **details))
    save()
    if not condition:
        raise AssertionError(case)


with tempfile.TemporaryDirectory(prefix="citadel-dependency-diagnostics-") as temporary:
    root = Path(temporary)
    (root / "shared").mkdir()
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    os.environ.update(CITADEL_A5_LOCAL=str(root / "local"), CITADEL_A5_SHARED=str(root / "shared"),
                      CITADEL_A5_PORT=str(port), CITADEL_A5_API=str(args.api.resolve()),
                      CITADEL_A5_CLI=str(args.cli.resolve()))
    import distributed_credential_guest as guest

    original_environment = guest.environment

    def environment(external=True):
        return dict(original_environment(external), CITADEL_LOG_FORMAT="json")

    guest.environment = environment
    stages = {"credentials": "credential_snapshot", "journal": "revocation_snapshot"}
    allowed_fields = {"message", "stage", "failure", "error_kind", "os_error"}
    failure_fingerprints = []

    def read_exact(case, index):
        reply = guest.execute(dict(action="read", index=index, token="reader"))
        require(case, reply["status"] == 200 and reply["exact"], status=reply["status"], exact=reply["exact"])

    def diagnostic_events(offset, expected_stage):
        deadline = time.monotonic() + 5
        while True:
            events = []
            payload = (guest.LOCAL / "api.log").read_bytes()[offset:]
            for line in payload.splitlines():
                try:
                    parsed = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                fields = parsed.get("fields", {})
                if fields.get("message") != "authority dependency unavailable":
                    continue
                require("sanitized-fields-" + expected_stage, set(fields) == allowed_fields,
                        field_names=sorted(fields))
                events.append({key: fields[key] for key in sorted(allowed_fields)})
            if any(event["stage"] == expected_stage for event in events) or time.monotonic() >= deadline:
                return events
            time.sleep(0.05)

    try:
        prepared = guest.prepare()
        require("prepare", prepared["records"] == 32 and prepared["distinct_messages"] == 32)
        guest.start()
        read_exact("baseline-exact", 0)
        for ordinal, (dependency, stage) in enumerate(stages.items()):
            offset = (guest.LOCAL / "api.log").stat().st_size
            hidden = guest.execute(dict(action="hide", name=dependency))
            require("hide-" + dependency, hidden["absent_after_hide"], absent_after_hide=hidden["absent_after_hide"])
            try:
                fixture = json.loads((guest.SHARED / "fixture/state.json").read_bytes())
                filename = "api-keys.json" if dependency == "credentials" else "revocations.json"
                path = guest.SHARED / dependency / filename
                require("absent-before-" + dependency, guest.path_is_missing(path))
                status, body = guest.call("POST", "/api/v1/records/invoice/decrypt", "reader",
                                          dict(blob=fixture["records"][ordinal], aad="billing", context="a5"))
                absent = guest.path_is_missing(path)
                plaintext_returned = isinstance(body, dict) and "plaintext" in body
                fingerprint = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
                require("opaque-http-" + dependency, status == 503 and body is None and absent and not plaintext_returned,
                        status=status, parsed_body_is_none=body is None, plaintext_returned=plaintext_returned,
                        dependency_absent_after=absent, parsed_response_fingerprint=fingerprint)
                failure_fingerprints.append(fingerprint)
                events = diagnostic_events(offset, stage)
                expected = [event for event in events if event["stage"] == stage]
                require("operator-event-" + dependency,
                        bool(expected) and all(event["failure"] == "io" and event["error_kind"] == "NotFound"
                                               and event["os_error"] == "Some(2)" for event in expected),
                        events=events)
            finally:
                restored = guest.execute(dict(action="show", name=dependency))
                require("restore-" + dependency, restored["absent_before_restore"], absent_before_restore=restored["absent_before_restore"])
            read_exact("recovered-exact-" + dependency, ordinal + 1)
        # Simulate a publisher holding its normal lock across a missing lookup.
        # Wait for the actual reader to observe the miss before restoring the file.
        credentials = guest.SHARED / "credentials/api-keys.json"
        with ThreadPoolExecutor(max_workers=1) as pool, Path(str(credentials) + ".lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            offset = (guest.LOCAL / "api.log").stat().st_size
            staged = credentials.with_name("credentials-publisher-window")
            credentials.rename(staged)
            require("publisher-window-open", guest.path_is_missing(credentials))
            try:
                pending = pool.submit(guest.execute, dict(action="read", index=3, token="reader"))
                deadline = time.monotonic() + 5
                observed = False
                while time.monotonic() < deadline:
                    lines = (guest.LOCAL / "api.log").read_bytes()[offset:].splitlines()
                    for line in lines:
                        try:
                            fields = json.loads(line).get("fields", {})
                        except (ValueError, UnicodeDecodeError):
                            continue
                        if (fields.get("message") == "credential authority lookup failed"
                                and fields.get("stage") == "credential_file"
                                and fields.get("error_kind") == "NotFound"):
                            observed = True
                            break
                    if observed:
                        break
                    time.sleep(0.02)
                require("reader-observed-missing-publication", observed and not pending.done())
            finally:
                try:
                    staged.rename(credentials)
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)
            reply = pending.result(timeout=10)
            require("same-request-reopened-fresh-authority", reply["status"] == 200 and reply["exact"],
                    status=reply["status"], exact=reply["exact"])
        require("same-public-response", len(set(failure_fingerprints)) == 1)
        result["passed"] = True
        save()
    except BaseException as error:
        result["error_type"] = type(error).__name__
        save()
        raise
    finally:
        guest.stop()
print(json.dumps(dict(passed=result["passed"], checks=len(result["decisions"]), api_sha256=result["api_sha256"])))
