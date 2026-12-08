"""Fixture adapter for existing external signers and the verified inspector relay."""
import json
import os
import shutil
from pathlib import Path
import subprocess
import time

from native_api import check

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"


def external_inspect_trial(binary, snapshot, payload, environment, signers,
                           deployment, proposal_digest, uid=check.APPLICATION, evidence=None):
    """Use existing fixture identities; create no signing authority or grant."""
    import sys
    sys.path.insert(0, str(EXAMPLES))
    from create_release_request import read_line

    if evidence is not None:
        evidence = Path(evidence)
        evidence.mkdir(parents=True, exist_ok=True)
    relay_code = Path(binary).parent / "inspection-relay-code"
    relay_code.mkdir(mode=0o755, exist_ok=True)
    shutil.copy(EXAMPLES / "create_release_request.py", relay_code / "create_release_request.py")
    previous = []
    nonces = set()

    def attempt(mode):
        challenge_r, challenge_w = os.pipe()
        response_r, response_w = os.pipe()
        program = (
            "import json,sys; from pathlib import Path; "
            f"sys.path.insert(0,{str(relay_code)!r}); "
            "from create_release_request import inspect_api; "
            "payload=json.load(sys.stdin); "
            "report=inspect_api(Path(sys.argv[1]),Path(sys.argv[2]),payload,"
            "custody_input_fd=int(sys.argv[3]),custody_output_fd=int(sys.argv[4])); "
            "print(json.dumps(report))"
        )
        command = ["/usr/bin/setpriv", f"--reuid={uid}", f"--regid={uid}",
                   "--clear-groups", "python3", "-c", program,
                   str(binary), str(snapshot), str(response_r), str(challenge_w)]
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=environment,
            pass_fds=(response_r, challenge_w),
        )
        os.close(response_r)
        os.close(challenge_w)
        try:
            process.stdin.write(json.dumps(payload).encode())
            process.stdin.close()
            process.stdin = None
            line = read_line(challenge_r, time.monotonic()+30, 2048)
            assert line.startswith(b"CITADEL_CUSTODY_CHALLENGE "), line
            challenge = json.loads(line.split(b" ",1)[1])
            assert challenge["deployment"] == deployment
            assert challenge["proposal"] == proposal_digest
            assert challenge["nonce"] not in nonces
            nonces.add(challenge["nonce"])
            if mode == "replay":
                responses = previous.copy()
            elif mode == "first-only":
                signature = signers[0].sign(challenge, deployment, proposal_digest)
                responses = [signature, signature]
            elif mode == "missing-second":
                responses = [signers[0].sign(challenge, deployment, proposal_digest)]
            else:
                responses = [s.sign(challenge, deployment, proposal_digest) for s in signers]
                previous[:] = responses
            assert all(responses)
            os.write(response_w, "".join(s+"\n" for s in responses).encode())
            os.close(response_w)
            response_w = None
            stdout, stderr = process.communicate(timeout=40)
            if evidence is not None:
                index = len(nonces)
                (evidence / f"external-{index}-{mode}.json").write_text(json.dumps(dict(
                    mode=mode, input=payload, challenge=challenge, responses=responses,
                    public_keys=[s.public for s in signers], returncode=process.returncode,
                    stdout=stdout.decode(), stderr=stderr.decode(),
                ), indent=2))
            if mode == "both":
                assert process.returncode == 0, stderr.decode()
                report = json.loads(stdout)
                assert report["verification"] == "authenticated-candidate-components-v1"
                assert report["object_id"] == payload["record_id"]
                result = report
            else:
                assert process.returncode != 0, (mode, stdout)
                assert not stdout, (mode, stdout)
                result = None
            print(json.dumps(dict(case="external inspector "+mode,
                                  accepted=mode=="both", stdout_report=bool(stdout))), flush=True)
            return result
        except Exception:
            if process.poll() is None:
                process.kill()
            stdout, stderr = process.communicate(timeout=5)
            if evidence is not None:
                (evidence / f"external-{len(nonces)+1}-{mode}-relay-error.json").write_text(
                    json.dumps(dict(mode=mode, returncode=process.returncode,
                                    stdout=stdout.decode(), stderr=stderr.decode()), indent=2))
            print(json.dumps(dict(case="external inspector "+mode+" relay error",
                                  returncode=process.returncode,
                                  stdout=stdout.decode(), stderr=stderr.decode())), flush=True)
            raise
        finally:
            if response_w is not None:
                os.close(response_w)
            os.close(challenge_r)
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    report = attempt("both")
    attempt("replay")
    attempt("first-only")
    attempt("missing-second")
    assert attempt("both") == report
    print(json.dumps(dict(external_inspector_relay="PASS", fresh_challenges=len(nonces),
                          independent_existing_signers=2, replay_denied=True,
                          one_signer_denied=True, missing_second_denied=True)), flush=True)
    return report
