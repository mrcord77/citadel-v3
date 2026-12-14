"""Queue integrity and scheduling controls, using synthetic artifact metadata only."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import endurance_progression as queue


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.verifier = self.root / "verifier.py"
        self.verifier.write_text("# Frozen synthetic scheduling fixture\n")
        self.held = self.root / "held.json"
        queue.save(self.held, dict(state="FINISHED"))
        self.plan = dict(frozen_files={str(self.verifier): queue.sha256(self.verifier)},
                         held_supervisor_status=str(self.held), required_paths=[str(self.verifier)],
                         space_roots=[str(self.root)], minimum_free_bytes=1,
                         jobs=[dict(id="01-hour", seconds=3600, seed=122401),
                               dict(id="02-day", seconds=86400, seed=122501),
                               dict(id="03-three-days", seconds=259200, seed=122601)])
        queue.save(self.root / "plan.json", self.plan)
        self.state = dict(plan_sha256=queue.sha256(self.root / "plan.json"), candidate_sha256=None,
                          jobs=[dict(state="QUEUED") for _ in self.plan["jobs"]])
        queue.save(self.root / "state.json", self.state)

    def bind_synthetic_candidate(self):
        binaries = self.root / "bin"
        binaries.mkdir()
        files = {}
        for name in ("citadel-api", "citadel"):
            path = binaries / name
            path.write_bytes(("synthetic queue fixture " + name).encode())
            files["bin/" + name] = queue.sha256(path)
        archive = self.root / "candidate.tar.gz"
        identity = dict(source_commit="a" * 40, dependency_profile="software-patched")
        with tarfile.open(archive, "w:gz") as bundle:
            for name, value in {"manifest.json": json.dumps(dict(files=files)).encode(),
                                "provenance.json": json.dumps(identity).encode(),
                                "bin/citadel-api": (binaries / "citadel-api").read_bytes(),
                                "bin/citadel": (binaries / "citadel").read_bytes()}.items():
                info = tarfile.TarInfo("candidate/" + name)
                info.size = len(value)
                bundle.addfile(info, io.BytesIO(value))
        verification = self.root / "verified.json"
        queue.save(verification, dict(verified=True, **identity))
        # The production receipt uses one compact JSON line after OpenSSL output.
        verification.write_text(json.dumps(dict(verified=True, **identity)) + "\n")
        registration = dict(archive=str(archive), archive_sha256=queue.sha256(archive),
                            bin_dir=str(binaries), verification_receipt=str(verification),
                            verification_receipt_sha256=queue.sha256(verification), **identity,
                            **{name + "_sha256": files["bin/" + name] for name in ("citadel-api", "citadel")})
        queue.save(self.root / "candidate.json", registration)
        self.state["candidate_sha256"] = queue.sha256(self.root / "candidate.json")
        queue.save(self.root / "state.json", self.state)
        return registration

    def test_missing_candidate_never_launches(self):
        with patch.object(queue.subprocess, "Popen") as process:
            result = queue.run_next(self.root)
            self.assertFalse(result["ready"])
            process.assert_not_called()
        self.assertTrue(all(job["state"] == "QUEUED" for job in queue.load(self.root / "state.json")["jobs"]))

    def test_held_campaign_blocks_and_binary_changes_are_refused(self):
        registration = self.bind_synthetic_candidate()
        self.assertTrue(queue.preflight(self.root)["ready"])
        queue.save(self.held, dict(state="RUNNING"))
        self.assertFalse(queue.preflight(self.root)["ready"])
        queue.save(self.held, dict(state="FINISHED"))
        (Path(registration["bin_dir"]) / "citadel").write_bytes(b"changed")
        self.assertFalse(queue.preflight(self.root)["ready"])

    def test_order_and_failed_attempt_preserve_future_jobs(self):
        self.assertEqual(queue.next_job(self.plan, self.state)[0], 0)
        self.state["jobs"][0]["state"] = "INCOMPLETE"
        self.assertIsNone(queue.next_job(self.plan, self.state)[0])
        self.assertEqual(self.state["jobs"][1]["state"], "QUEUED")
        self.state["jobs"][0]["state"] = "PASS"
        self.assertEqual(queue.next_job(self.plan, self.state)[0], 1)
        self.state["jobs"][1]["state"] = "RUNNING"
        self.assertIsNone(queue.next_job(self.plan, self.state)[0])

    def test_existing_trial_is_retained(self):
        self.bind_synthetic_candidate()
        directory = self.root / "01-hour" / "trial"
        directory.mkdir(parents=True)
        evidence = directory / "FAIL.json"
        evidence.write_text("original failed control")
        self.assertFalse(queue.preflight(self.root)["ready"])
        self.assertEqual(evidence.read_text(), "original failed control")

    def test_frozen_verifier_and_plan_changes_fail(self):
        self.verifier.write_text("changed")
        with self.assertRaisesRegex(ValueError, "frozen"):
            queue.read_queue(self.root)
        queue.save(self.root / "plan.json", dict(self.plan, changed=True))
        with self.assertRaisesRegex(ValueError, "plan"):
            queue.read_queue(self.root)

    def test_signed_archive_hash_and_verification_receipt_must_match(self):
        registration = self.bind_synthetic_candidate()
        Path(registration["archive"]).write_bytes(b"changed archive")
        self.assertFalse(queue.preflight(self.root)["ready"])

    def test_failed_signature_verification_record_cannot_qualify(self):
        registration = self.bind_synthetic_candidate()
        verification = Path(registration["verification_receipt"])
        verification.write_text(json.dumps(dict(verified=False,source_commit=registration["source_commit"],dependency_profile=registration["dependency_profile"])) + "\n")
        registration["verification_receipt_sha256"] = queue.sha256(verification)
        queue.save(self.root / "candidate.json", registration)
        self.state["candidate_sha256"] = queue.sha256(self.root / "candidate.json")
        queue.save(self.root / "state.json", self.state)
        self.assertFalse(queue.preflight(self.root)["ready"])

    def test_previous_receipt_cannot_be_substituted(self):
        self.bind_synthetic_candidate()
        directory = self.root / "01-hour"
        directory.mkdir()
        receipt = directory / "verification.json"
        queue.save(receipt, dict(result="PASS"))
        self.state["jobs"][0] = dict(state="PASS", verification_sha256=queue.sha256(receipt))
        queue.save(self.root / "state.json", self.state)
        self.assertTrue(queue.preflight(self.root)["ready"])
        queue.save(receipt, dict(result="changed"))
        self.assertFalse(queue.preflight(self.root)["ready"])


if __name__ == "__main__":
    unittest.main()
