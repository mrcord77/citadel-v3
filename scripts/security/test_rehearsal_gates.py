"""Review regressions. Run as root in disposable Linux."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import http.server
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("health", ROOT / "scripts/ops/provider_health.py")
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)


@unittest.skipUnless(os.geteuid() == 0, "requires root-owned fixtures")
class TrustTests(unittest.TestCase):
    def test_manifest_permissions(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bindings.json"
            path.write_text("[]")
            path.chmod(0o644)
            self.assertEqual(health.trusted_file(path), path)
            for mode in (0o666, 0o1666, 0o1622):
                path.chmod(mode)
                with self.subTest(mode=oct(mode)), self.assertRaises(ValueError):
                    health.trusted_file(path)

    def test_regular_file_and_ancestors(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            with self.assertRaises(ValueError):
                health.trusted_file(base)
            path = base / "bindings.json"
            path.write_text("[]")
            link = base / "link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                health.trusted_file(link)
            base.chmod(0o777)
            with self.assertRaises(ValueError):
                health.trusted_file(path)
            base.chmod(0o1777)
            self.assertEqual(health.trusted_file(path), path)

    def test_occupied_healthy_port_cannot_pass_persistence(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')
            def log_message(self, *_):
                pass
        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                result = subprocess.run(["bash", ROOT / "scripts/security/persistence_server_test.sh"],
                    env=dict(os.environ, CITADEL_TEST_PORT=str(server.server_port),
                             CITADEL_TEST_BINARY="/bin/true"), capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Server healthy", result.stdout)
                self.assertIn("Address already in use", result.stderr)
            finally:
                server.shutdown()
                worker.join()


if __name__ == "__main__":
    unittest.main()
