"""Exercise request-bound publication against actual provider-authorized reads."""
import argparse
from contextlib import ExitStack
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.request

from bound_release import publish as bound_publish
from dual_custody import provider
from external_approval import LocalSigner
from native_api import check, request, run
from release_trial import publish


class Trial:
    provider = staticmethod(partial(provider, release=True))

    def __init__(self, signers, verifier, trusted_dir):
        self.signers, self.verifier, self.trusted_dir = signers, verifier, trusted_dir

    def __call__(self, base, witnesses, service, endpoints, port, write, body,
                 writer, read, fields, reader, outsider, message, *rest):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{write}",
            headers={"Authorization": f"Bearer {writer}", "Content-Type": "application/json"},
            data=json.dumps(body).encode(),
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            targets = [{"witness": (witnesses / name / "witness-id").read_text(),
                        "version": endpoints[i][1],
                        "sha256": response.headers[f"citadel-{kind}-ciphertext-sha256"]}
                       for i, (name, kind) in enumerate((("x", "xwing"), ("h", "hqc")))]
            blob = json.load(response)
        now = int(time.time())
        approved = dict(format="citadel-release-request-v1", deployment="11"*32,
                        tenant="trusted-customer", object_id="invoice-17", revision=4,
                        source_sha256=hashlib.sha256(b"independent source snapshot").hexdigest(),
                        operation="record-create", destination=blob["protected_key"]["key_id"],
                        start=now-5, end=now+300, targets=targets)
        approved_path = self.trusted_dir / "approved.json"
        approved_path.write_text(json.dumps(approved))
        receipts = []
        for i, signer in enumerate(self.signers):
            pin = witnesses / ("x", "h")[i] / targets[i]["version"] / "release-keys.json"
            publish(pin, {"public_keys": [s.public for s in self.signers]})
        for i, signer in enumerate(self.signers):
            # Signers have independently received the approved file.
            local = Path(signer.seed).parent / "approved.json"
            shutil.copy(approved_path, local)
            for field in ("tenant", "object_id", "operation", "destination"):
                proposal = dict(approved, **{field: "other"})
                refused = subprocess.run(signer.command[:-1] + [str(self.verifier), "sign", signer.seed, str(local)],
                                         input=json.dumps(proposal), text=True, capture_output=True)
                assert refused.returncode and "differs from independently approved" in refused.stderr
            signed = subprocess.check_output(
                signer.command[:-1] + [str(self.verifier), "sign", signer.seed, str(local)],
                input=json.dumps(approved), text=True)
            path = self.trusted_dir / f"receipt-{i}.json"
            path.write_text(signed)
            receipts.append(path)
        # An application-controlled request catalog cannot authorize publication.
        os.chown(approved_path, check.APPLICATION, check.APPLICATION)
        try:
            bound_publish(self.verifier, approved_path, witnesses / "x", 0, receipts)
        except ValueError as error:
            assert "root-controlled" in str(error)
        else:
            raise AssertionError("application-owned approval catalog accepted")
        finally:
            os.chown(approved_path, 0, 0)
        try:
            bound_publish(self.verifier, approved_path, witnesses / "h", 0, receipts)
        except ValueError as error:
            assert "different witness" in str(error)
        else:
            raise AssertionError("different actual witness accepted")
        payload = dict(fields, blob=blob)
        assert request(port, "POST", read, reader, payload)[0] == 503
        bound_publish(self.verifier, approved_path, witnesses / "x", 0, receipts)
        assert request(port, "POST", read, reader, payload)[0] == 503
        bound_publish(self.verifier, approved_path, witnesses / "h", 1, receipts)
        assert request(port, "POST", read, reader, payload) == (200, {"plaintext": message})
        bad = json.loads(receipts[1].read_text())
        bad["request"]["tenant"] = "other-tenant"
        tampered = self.trusted_dir / "tampered.json"
        tampered.write_text(json.dumps(bad))
        try:
            bound_publish(self.verifier, approved_path, witnesses / "x", 0, [receipts[0], tampered])
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("tampered request receipt accepted")
        print(json.dumps(dict(result="PASS", sign_context_substitutions_denied=8,
                              missing_leases_denied=True, one_provider_denied=True,
                              both_approved_exact_plaintext=True, altered_receipt_denied=True,
                              application_owned_catalog_denied=True, wrong_actual_witness_denied=True)), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "provider", "custodian", "request_signer"):
        parser.add_argument(name)
    args = parser.parse_args()
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        base.chmod(0o711)
        witness = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/dev/shm")))
        trusted = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/root")))
        # Verifier must also be accessible to the fixture signer UIDs.
        trusted.chmod(0o755)
        verifier = Path(shutil.copy(args.request_signer, trusted / "request-signer"))
        signer_binary = shutil.copy(args.custodian, base / "custodian")
        signers = [LocalSigner(signer_binary, base / f"signer-{i}", 49201+i) for i in range(2)]
        # /root is private, so use a root-controlled path in /tmp for the fixture executable.
        verifier = Path(shutil.copy(verifier, base / "request-signer"))
        run(base, witness, 0, args.api, args.provider,
            release_trial=Trial(signers, verifier, trusted))
