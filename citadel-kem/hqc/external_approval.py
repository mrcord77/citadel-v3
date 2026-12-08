"""Rehearse fresh off-host approvals against the enrolled API's real tenant read."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import tempfile
import time

from native_api import check, request, run


class LocalSigner:
    """CI version. The guest rehearsal replaces this with independent Linux kernels."""

    def __init__(self, binary, directory, uid):
        self.command = ["/usr/bin/setpriv", f"--reuid={uid}", f"--regid={uid}",
                        "--clear-groups", binary]
        directory.mkdir(mode=0o700)
        os.chown(directory, uid, uid)
        self.seed = str(directory / "seed")
        self.public = subprocess.check_output(self.command + ["keygen", self.seed], text=True).strip()

    def sign(self, challenge, deployment, approved):
        result = subprocess.run(self.command + ["sign", self.seed, deployment, approved],
                                input=json.dumps(challenge), text=True, capture_output=True, timeout=15)
        if result.returncode:
            assert "differs from independently approved" in result.stderr, result.stderr
            return None
        return result.stdout.strip()


def rehearse(signers, hold_open, api, trial, key_file, original, live, altered, serving,
             removed, migration, approve, local_accounts, read, expected):
    deployment = secrets.token_hex(32)
    anchor = trial.with_name(trial.name + ".custody")
    trust = anchor / "external.json"
    live = dict(live, CITADEL_REQUIRE_CUSTODY_APPROVAL="external")
    altered = dict(altered, CITADEL_REQUIRE_CUSTODY_APPROVAL="external")
    service = check.APPLICATION
    cmd = ["/usr/bin/setpriv", f"--reuid={service}", f"--regid={service}", "--clear-groups", api]
    nonces = set()
    previous = []

    def pins(keys):
        trust.write_text(json.dumps(dict(deployment=deployment, public_keys=keys)))

    def deny_before_challenge(reason):
        p = subprocess.run(cmd, env=live, input="", capture_output=True, text=True, timeout=10)
        assert p.returncode and reason in p.stderr and "CITADEL_CUSTODY_CHALLENGE " not in p.stdout

    def attempt(env, digest, mode, *, offline=False, readable=True):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with subprocess.Popen(cmd + (["--migrate-live-keks"] if offline else []),
                              env=dict(env, CITADEL_PORT=str(port), RUST_LOG="off"),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True) as process:
            try:
                line = process.stdout.readline()
                assert line.startswith("CITADEL_CUSTODY_CHALLENGE "), (line, process.poll())
                challenge = json.loads(line.split(" ", 1)[1])
                assert challenge["proposal"] == digest and challenge["deployment"] == deployment
                assert challenge["nonce"] not in nonces
                nonces.add(challenge["nonce"])
                if mode == "deadline":
                    start = time.monotonic()
                    assert process.wait(315) and "external custody response deadline" in process.stderr.read()
                    elapsed = time.monotonic() - start
                    assert 295 <= elapsed <= 315
                    print(json.dumps(dict(case=mode, seconds=round(elapsed, 2), result="DENIED")), flush=True)
                    return
                if mode == "replay":
                    responses = previous.copy()
                elif mode in ("first-only", "second-only"):
                    i = 0 if mode == "first-only" else 1
                    only = signers[i].sign(challenge, deployment, digest)
                    assert signers[1-i].sign(challenge, deployment, serving) is None
                    responses = [only, only]
                elif mode == "missing":
                    responses = [signers[0].sign(challenge, deployment, digest)]
                elif mode == "wrong-deployment":
                    assert signers[1].sign(challenge, "00"*32, digest) is None
                    responses = []
                else:
                    responses = [k.sign(challenge, deployment, digest) for k in signers]
                    previous[:] = responses
                if mode == "withdraw":
                    approve(local_accounts[0], removed)
                process.stdin.write("".join(r + "\n" for r in responses))
                process.stdin.close()
                if mode != "both":
                    reason = "missing or malformed" if mode in ("missing", "wrong-deployment") else "invalid external custody signature"
                    if mode == "withdraw":
                        reason = "two current matching custody approvals required"
                    assert process.wait(15) and reason in process.stderr.read()
                    if mode == "withdraw":
                        approve(local_accounts[0], serving)
                elif offline:
                    assert process.wait(30) == 0, process.stderr.read()
                else:
                    until = time.monotonic() + 15
                    while time.monotonic() < until:
                        try:
                            if request(port, "GET", "/health", "")[0] == 200:
                                break
                        except OSError:
                            pass
                        time.sleep(.05)
                    else:
                        raise AssertionError("approved API failed to start")
                    result = read(port)
                    assert (result == expected if readable else result[0] == 400), result
                print(json.dumps(dict(case=mode, action="migrate" if offline else "serve",
                                      expected_read=readable if mode=="both" and not offline else None,
                                      decision="ACCEPTED" if mode=="both" else "DENIED")), flush=True)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(10)

    deny_before_challenge("external custody authorities unavailable")
    keys = [s.public for s in signers]
    assert keys[0] != keys[1]
    pins([keys[0], keys[0]])
    deny_before_challenge("distinct ML-DSA-65 custody keys")
    pins(keys)
    key_file.write_bytes(original)
    attempt(live, serving, "both", readable=False)
    for uid in local_accounts:
        approve(uid, removed)
    attempt(altered, removed, "first-only")
    attempt(altered, removed, "second-only")
    assert key_file.read_bytes() == original
    for uid in local_accounts:
        approve(uid, migration)
    attempt(live, migration, "both", offline=True)
    for uid in local_accounts:
        approve(uid, serving)
    attempt(live, serving, "both")
    attempt(live, serving, "replay")
    attempt(live, serving, "missing")
    attempt(live, serving, "wrong-deployment")
    attempt(live, serving, "withdraw")
    if hold_open:
        attempt(live, serving, "deadline")
    attempt(live, serving, "both")
    print(json.dumps(dict(result="PASS", fresh_challenges=len(nonces),
                          authorities=[hashlib.sha256(bytes.fromhex(k)).hexdigest() for k in keys],
                          stale_restore_read_denied=True, one_authority_change_denied=True,
                          replay_denied=True, migrated_record_exact=True)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api")
    parser.add_argument("provider")
    parser.add_argument("custodian")
    parser.add_argument("--guest-image", type=Path, help="boot two isolated QEMU signers from this initrd")
    parser.add_argument("--hold-open", action="store_true", help="qualify the actual five-minute response deadline")
    args = parser.parse_args()
    os.umask(0o022)

    def timeout(*_):
        raise TimeoutError("external approval rehearsal deadline")

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(600 if args.hold_open else 240)
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        witness = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/dev/shm")))
        base.chmod(0o711)
        if args.guest_image:
            from approval_guest import GuestSigner
            signers = [stack.enter_context(GuestSigner(args.guest_image)) for _ in range(2)]
            assert signers[0].boot_id != signers[1].boot_id
        else:
            import shutil
            binary = shutil.copy(args.custodian, base / "signer")
            signers = [LocalSigner(binary, base / f"signer-{i}", 49201+i) for i in range(2)]
        run(base, witness, 0, args.api, args.provider,
            external=lambda *a: rehearse(signers, args.hold_open, *a))


if __name__ == "__main__":
    main()
