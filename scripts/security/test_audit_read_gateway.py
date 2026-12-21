"""Exercise dispatch decisions without storing credentials or records."""
import unittest
from unittest.mock import patch
from audit_read_gateway import Pool


class Process:
    def poll(self):
        return None


class GatewayTests(unittest.TestCase):
    def pool(self):
        pool = Pool(lambda port: True)
        for port in (1, 2):
            self.assertTrue(pool.enroll(port, Process()))
        return pool

    def test_audit_unavailable_uses_next_and_recovered_returns(self):
        pool = self.pool()
        def route(port, method, path, key, body=None):
            if method == "GET":
                return (503 if port == 1 else 200), {}
            return 200, {"plaintext": "invoice"}
        with patch("audit_read_gateway.request", side_effect=route) as call:
            self.assertEqual(pool.read("/read", "key", {})[1]["plaintext"], "invoice")
            self.assertEqual([a.args[0] for a in call.call_args_list if a.args[1] == "POST"], [2])
        with patch("audit_read_gateway.request", return_value=(200, {})) as call:
            pool.read("/read", "key", {})
            self.assertEqual([a.args[0] for a in call.call_args_list if a.args[1] == "POST"], [1])

    def test_never_retry_authorization_rejection(self):
        pool = self.pool()
        def route(port, method, *args):
            return (200 if method == "GET" else 401), {}
        with patch("audit_read_gateway.request", side_effect=route) as call:
            self.assertEqual(pool.read("/read", "old", {})[0], 401)
            self.assertEqual(sum(a.args[1] == "POST" for a in call.call_args_list), 1)

    def test_authority_changed_during_read_withholds_plaintext(self):
        pool = self.pool()
        pool.challenge = unittest.mock.Mock(side_effect=[True, False])
        with patch("audit_read_gateway.request", return_value=(200, {"plaintext": "invoice"})):
            status, value = pool.read("/read", "key", {})
            self.assertEqual(status, 503)
            self.assertNotIn("plaintext", value)

    def test_mid_read_failure_retries_only_the_eligible_peer(self):
        pool = self.pool()
        def route(port, method, *args):
            if method == "GET":
                return 200, {}
            if port == 1:
                return 503, {"plaintext": "unverified"}
            return 200, {"plaintext": "expected"}
        with patch("audit_read_gateway.request", side_effect=route):
            self.assertEqual(pool.read("/read", "key", {}), (200, {"plaintext": "expected"}))

    def test_all_stale_fail_closed(self):
        pool = self.pool()
        pool.challenge = lambda port: False
        with patch("audit_read_gateway.request", return_value=(200, {})) as call:
            self.assertEqual(pool.read("/read", "key", {})[0], 503)
            self.assertFalse(any(a.args[1] == "POST" for a in call.call_args_list))


if __name__ == "__main__":
    unittest.main()
