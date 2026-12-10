"""Verify coordination and absence evidence for the credential outage fixture."""
import fcntl
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import distributed_credential_guest as guest


class CredentialOutageFixtureTests(unittest.TestCase):
    def test_transition_waits_for_writer_and_releases_lock_before_probes(self):
        with tempfile.TemporaryDirectory() as directory:
            shared = Path(directory)
            credentials = shared / "credentials"
            credentials.mkdir()
            visible = credentials / "api-keys.json"
            visible.write_text("original fixture")
            lock_path = credentials / "api-keys.json.lock"
            started = threading.Event()
            finished = threading.Event()
            result = []

            def hide():
                started.set()
                result.append(guest.execute(dict(action="hide", name="credentials")))
                finished.set()

            with patch.object(guest, "SHARED", shared):
                with lock_path.open("a+b") as writer:
                    fcntl.flock(writer.fileno(), fcntl.LOCK_EX)
                    worker = threading.Thread(target=hide)
                    worker.start()
                    self.assertTrue(started.wait(2))
                    self.assertFalse(finished.wait(0.1))
                    self.assertTrue(visible.is_file())
                    visible.write_text("latest fixture")
                worker.join(2)
                self.assertFalse(worker.is_alive())
                self.assertTrue(result[0]["absent_after_hide"])
                self.assertTrue(guest.path_is_missing(visible))
                with lock_path.open("a+b") as probe:
                    fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                restored = guest.execute(dict(action="show", name="credentials"))
                self.assertTrue(restored["absent_before_restore"])
                self.assertEqual(visible.read_text(), "latest fixture")

    def test_absence_evidence_propagates_io_errors(self):
        class UnreadablePath:
            def lstat(self):
                raise PermissionError("fixture permission denied")

        with self.assertRaises(PermissionError):
            guest.path_is_missing(UnreadablePath())


if __name__ == "__main__":
    unittest.main()
