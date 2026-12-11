"""Linux-only disposable G12 process rehearsal; never starts a network listener.

Pass the exact citadel-api *test executable*, not a server binary. Uses synthetic
credentials compiled into integration tests and independently constructed AES
invoices. All artifacts (including failures) remain in a new output directory.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from native_aes_import_fixture import wrap

WORKER = "integration::native_import_process_worker"
MATERIAL = bytes(range(32))  # Public synthetic customer fixture, never a secret.
AAD = b"customer-invoice-g12"
PLAINTEXT = b"original customer invoice before import publication\x00\xff"


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoice(key_id, domain, nonce):
    """Independent encoding of the documented managed AES authenticated identity."""
    aad = b"\xffcitadel-managed-aes256gcm-v1"
    for value in (key_id.encode(), domain.encode()):
        aad += len(value).to_bytes(8, "big") + value
    aad += (1).to_bytes(4, "big") + len(AAD).to_bytes(8, "big") + AAD
    return {"format": "citadel-managed-aes256gcm-v1", "key_id": key_id,
            "key_version": 1, "nonce_hex": nonce.hex(),
            "ciphertext_hex": AESGCM(MATERIAL).encrypt(nonce, PLAINTEXT, aad).hex()}


def request(method, path, body=None):
    result = {"method": method, "path": path}
    if body is not None:
        result["body"] = body
    return result


class Rehearsal:
    def __init__(self, binary, root, cli):
        self.cli = cli
        self.binary, self.root = binary, root
        self.process = None
        self.generation = 0
        self.sequence = 0
        self.outcomes = []
        self.commands = []
        self.store = root / "store"
        root.mkdir(parents=True, exist_ok=False)
        (root / "disposable-marker").write_bytes(b"G12 synthetic only\n")
        for name in ("journal", "checkpoint", "requests", "fixtures"):
            (root / name).mkdir()
        (root / "store-path").write_text(str(self.store), encoding="utf8")

    def record(self, name, **detail):
        self.outcomes.append({"case": name, "time": datetime.now(timezone.utc).isoformat(), **detail})
        write(self.root / "outcomes.json", self.outcomes)

    def wait_file(self, path, timeout=45):
        deadline = time.monotonic() + timeout
        while not path.exists():
            if self.process.poll() is not None:
                raise RuntimeError(f"worker exited {self.process.returncode}; see worker log")
            if time.monotonic() >= deadline:
                raise TimeoutError(str(path))
            time.sleep(.01)

    def offline_archive(self, action):
        assert self.process is None
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(CITADEL_NATIVE_IMPORT_REHEARSAL=str(self.root),
                   CITADEL_NATIVE_ARCHIVE_ACTION=action, CITADEL_NATIVE_IMPORT_TEST_CLI=str(self.cli))
        output = self.root / (action + ".log")
        with output.open("wb") as log:
            result = subprocess.run([str(self.binary), "--exact", WORKER, "--ignored", "--nocapture",
                                     "--test-threads=1"], env=env, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT, timeout=90)
        assert result.returncode == 0, f"{action} failed; see {output}"

    def start(self):
        assert self.process is None
        for name in ("worker-ready", "barrier-reached"):
            (self.root / name).unlink(missing_ok=True)
        for path in self.root.glob("response-*.json"):
            path.unlink()  # Responses already retained under requests/.
        self.sequence = 0
        self.generation += 1
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env["CITADEL_NATIVE_IMPORT_REHEARSAL"] = str(self.root)
        argv = [str(self.binary), "--exact", WORKER, "--ignored", "--nocapture", "--test-threads=1"]
        self.commands.append({"argv": argv, "generation": self.generation})
        write(self.root / "commands.json", self.commands)
        self.log = (self.root / f"worker-{self.generation}.log").open("wb")
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=self.log,
                                        stderr=subprocess.STDOUT, env=env)
        self.wait_file(self.root / "worker-ready")
        assert int((self.root / "worker-ready").read_text()) == self.process.pid

    def stop(self, kill=False):
        if self.process is None:
            return
        process = self.process
        if kill:
            process.kill()
        else:
            process.stdin.close()
        try:
            code = process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
        finally:
            self.log.close()
            self.process = None
        self.record("process-exit", generation=self.generation, pid=process.pid,
                    signal="SIGKILL" if kill else None, exit=code)
        assert code == (-9 if kill else 0), code

    def send(self, requests):
        sequence = self.sequence
        self.sequence += 1
        write(self.root / "requests" / f"{self.generation}-{sequence}-request.json", requests)
        self.process.stdin.write((json.dumps(requests) + "\n").encode())
        self.process.stdin.flush()
        return sequence

    def receive(self, sequence):
        path = self.root / f"response-{sequence}.json"
        self.wait_file(path)
        result = json.loads(path.read_bytes())
        write(self.root / "requests" / f"{self.generation}-{sequence}-response.json", result)
        return result

    def call(self, method, path, body=None, statuses=(200,)):
        result = self.receive(self.send([request(method, path, body)]))[0]
        assert result["status"] in statuses, (method, path, result)
        return result["body"]

    def arm(self, phase):
        (self.root / "barrier-reached").unlink(missing_ok=True)
        (self.root / "hold-phase").write_text(phase, encoding="utf8")

    def cut(self, phase, req):
        self.arm(phase)
        self.send([req])
        self.wait_file(self.root / "barrier-reached")
        assert (self.root / "barrier-reached").read_text() == phase
        # Snapshot only after the marker proves the intended durable boundary.
        catalog = json.loads((self.store / "resource-collections.json").read_bytes())
        write(self.root / f"cut-{phase}-{self.generation}-catalog.json", catalog)
        self.stop(kill=True)
        (self.root / "hold-phase").unlink()
        self.record("cut", phase=phase, status="observed", generation=self.generation)
        return catalog

    def setup(self):
        self.start()
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting"):
            result = self.call("POST", "/api/keys", {"name": kind, "key_type": kind,
                                                    "parent_id": parent}, (201,))
            parent = result["key_id"]
            self.call("POST", f"/api/keys/{parent}/activate", {})
            if kind == "Domain":
                self.domain = parent
        self.parent = parent
        self.call("POST", f"/api/v2/kms/keys/{parent}/retention",
                  {"action": "enroll", "inventory_id": "disposable-g12", "declared_complete": True})
        self.ring = f"tenants/{self.domain}/projects/p/locations/local/key-rings/r"
        for path, name in (("tenants", self.domain), (f"tenants/{self.domain}/projects", "p"),
                           (f"tenants/{self.domain}/projects/p/locations", "local"),
                           (f"tenants/{self.domain}/projects/p/locations/local/key-rings", "r")):
            self.call("POST", f"/api/v2/kms/{path}", {"id": name}, (201,))
        self.policy = {"deployment_location": "local", "grants": [
            {"principal": "ck_bootstrap", "ring": self.ring, "parent_key": parent}]}
        self.stop()
        write(self.root / "location.json", self.policy)
        self.start()

    def prepare(self, name, cut=None, lifetime=3600):
        path = f"/api/v2/kms/{self.ring}/native-import-jobs/{name}"
        intent = {"name": name, "expires_unix": int(time.time()) + lifetime}
        if cut:
            catalog = self.cut(cut, request("POST", path, intent))
            before = catalog["imports"][path.removeprefix("/api/v2/kms/")]
            self.start()
        prepared = self.call("POST", path, intent)
        if cut:
            assert prepared["descriptor"]["key_id"] == before["scope"]["key_id"]
            if cut == "prepared":
                # Descriptor bytes must survive, not a newly generated recipient.
                assert prepared["descriptor_utf8"].encode() == bytes(before["recipient"]["descriptor"])
        raw = prepared["descriptor_utf8"].encode()
        assert hashlib.sha256(raw).hexdigest() == prepared["descriptor_sha256"]
        packet = wrap(raw, prepared["descriptor_sha256"], MATERIAL, now_unix=int(time.time()))
        blob = invoice(prepared["descriptor"]["key_id"], self.domain,
                       hashlib.sha256(name.encode()).digest()[:12])
        fixture = {"descriptor_utf8": prepared["descriptor_utf8"], "packet": packet,
                   "blob": blob, "plaintext_hex": PLAINTEXT.hex(), "aad_hex": AAD.hex()}
        write(self.root / "fixtures" / f"{name}.json", fixture)
        return path, fixture

    def decrypt(self, fixture):
        blob = fixture["blob"]
        result = self.call("POST", f"/api/v2/kms/keys/{blob['key_id']}/symmetric-decrypt",
                           {"blob": blob, "aad_hex": fixture["aad_hex"]})
        assert result["plaintext_hex"] == fixture["plaintext_hex"], result

    def complete(self, path, fixture):
        result = self.call("POST", path + "/submit", {"packet": fixture["packet"]})
        assert result["phase"] == "completed", result
        assert result["result"] == {"key_id": fixture["blob"]["key_id"], "version": 1}
        self.decrypt(fixture)
        return result["result"]

    def run(self):
        self.setup()
        originals = []
        for phase in ("reserved", "prepared", "staged", "publishing", "native-write", "completed"):
            path, fixture = self.prepare("cut-" + phase, phase if phase in ("reserved", "prepared") else None)
            if phase not in ("reserved", "prepared"):
                catalog = self.cut(phase, request("POST", path + "/submit", {"packet": fixture["packet"]}))
                job = catalog["imports"][path.removeprefix("/api/v2/kms/")]
                assert job["phase"] == ("publishing" if phase == "native-write" else phase)
                native = self.store / "keys" / (fixture["blob"]["key_id"] + ".json")
                assert native.exists() == (phase in ("native-write", "completed"))
                self.start()
            result = self.complete(path, fixture)
            assert self.complete(path, fixture) == result
            originals.append((path, fixture, result))
            self.record("restart-" + phase, status="passed", key_id=result["key_id"])

        path, fixture = self.prepare("concurrent-identical")
        req = request("POST", path + "/submit", {"packet": fixture["packet"]})
        responses = self.receive(self.send([req] * 4))
        assert all(r["status"] == 200 and r["body"]["phase"] == "completed" for r in responses), responses
        assert len({r["body"]["result"]["key_id"] for r in responses}) == 1
        self.decrypt(fixture)
        self.record("concurrent-identical", status="passed", count=4)

        path, fixture = self.prepare("concurrent-conflicting")
        raw = fixture["descriptor_utf8"].encode()
        different = wrap(raw, hashlib.sha256(raw).hexdigest(), MATERIAL, now_unix=int(time.time()))
        responses = self.receive(self.send([
            request("POST", path + "/submit", {"packet": packet})
            for packet in (fixture["packet"], different)]))
        assert sorted(r["status"] for r in responses) == [200, 409], responses
        winner = next(r["index"] for r in responses if r["status"] == 200)
        fixture["packet"] = (fixture["packet"], different)[winner]
        self.complete(path, fixture)
        self.record("concurrent-conflicting", status="passed", winner=winner)

        # Withdraw configured grant while the process is stopped at a real
        # publishing decision. Reopen must refuse progress and disclose no result.
        path, fixture = self.prepare("withdrawn")
        self.cut("publishing", request("POST", path + "/submit", {"packet": fixture["packet"]}))
        write(self.root / "location.json", {"deployment_location": "local", "grants": []})
        self.start()
        self.call("POST", path + "/submit", {"packet": fixture["packet"]}, (403,))
        self.call("GET", path, statuses=(403,))
        assert not (self.store / "keys" / (fixture["blob"]["key_id"] + ".json")).exists()
        self.stop()
        write(self.root / "location.json", self.policy)
        self.start()
        self.complete(path, fixture)
        self.record("withdrawn-grant-at-restart", status="passed")

        path, fixture = self.prepare("cancelled")
        self.call("DELETE", path)
        self.stop()
        self.start()
        assert self.call("GET", path)["phase"] == "cancelled"
        self.call("POST", path + "/submit", {"packet": fixture["packet"]}, (409,))
        self.record("cancelled-restart", status="passed")

        path, fixture = self.prepare("expired-publishing", lifetime=15)
        self.cut("publishing", request("POST", path + "/submit", {"packet": fixture["packet"]}))
        expiry = json.loads(fixture["descriptor_utf8"])["expires_unix"]
        remaining = expiry - time.time()
        assert remaining < 16
        if remaining > 0:
            time.sleep(remaining + .1)  # Real elapsed time; never alter any clock.
        self.start()
        self.call("POST", path + "/submit", {"packet": fixture["packet"]}, (409,))
        status = self.call("GET", path)
        assert status["phase"] == "publishing" and status["expired"] and status["result"] is None
        assert not (self.store / "keys" / (fixture["blob"]["key_id"] + ".json")).exists()
        self.record("expired-publishing-restart", status="passed", expires_unix=expiry)

        # Offline CLI publishes one authenticated key + catalog package. Retained authorities stay current.
        self.stop()
        self.offline_archive("create-native")
        archive_sha = digest(self.root / "import.ctdlbak")
        source = self.root / "source-detached"
        self.store.rename(source)
        self.store = self.root / "restored"
        (self.root / "store-path").write_text(str(self.store), encoding="utf8")
        self.offline_archive("restore-native")
        self.record("encrypted-native-archive", status="passed", archive_sha256=archive_sha,
                    cli_sha256=digest(self.cli))
        self.start()
        for path, fixture, result in originals:
            assert self.complete(path, fixture) == result
        self.record("source-detached-restore-original-invoices", status="passed", count=len(originals))

        # Intended stale-material control: ordinary native version rotation.
        path, fixture, _ = originals[0]
        key_id = fixture["blob"]["key_id"]
        self.call("POST", f"/api/v2/kms/keys/{key_id}/rotate", {"expected_revision": 0})
        self.stop()
        self.start()
        self.call("POST", path + "/submit", {"packet": fixture["packet"]}, (503,))
        self.record("completed-material-changed", status="passed")

        path, fixture, _ = originals[1]
        self.stop()
        missing = self.store / "keys" / (fixture["blob"]["key_id"] + ".json")
        missing.rename(self.root / "missing-native-preserved.json")
        self.start()
        self.call("POST", path + "/submit", {"packet": fixture["packet"]}, (503,))
        assert not missing.exists()
        self.record("completed-material-missing-no-regeneration", status="passed")

        path, fixture = self.prepare("stale-parent")
        self.call("POST", f"/api/v2/kms/keys/{self.parent}/rotate", {"expected_revision": 0})
        self.stop()
        self.start()
        self.call("POST", path + "/submit", {"packet": fixture["packet"]}, (503,))
        assert not (self.store / "keys" / (fixture["blob"]["key_id"] + ".json")).exists()
        self.record("stale-prepared-parent", status="passed")
        self.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-binary", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path, help="new disposable directory; must not exist")
    parser.add_argument("--cli", required=True, type=Path)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux coordinator required; no Windows/WSL fallback attempted")
    binary, root = args.test_binary.resolve(strict=True), args.out.resolve()
    if root.exists():
        parser.error("output must be new; existing evidence is never reused")
    if shutil.disk_usage(root.parent).free < 256 * 1024 * 1024:
        parser.error("at least 256 MiB free required")
    rehearsal = Rehearsal(binary, root, args.cli.resolve(strict=True))
    repo = Path(__file__).resolve().parents[2]
    metadata = {"binary_sha256": digest(binary), "argv": sys.argv,
                "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
                "scope": "test binary, native file backend, synthetic customer AES, no network",
                "storage_before": shutil.disk_usage(root)._asdict(),
                "status": "running"}
    write(root / "receipt.json", metadata)
    try:
        rehearsal.run()
        metadata["status"] = "passed-rehearsal-only"
    except Exception:
        metadata["status"] = "failed"
        metadata["failure"] = traceback.format_exc()
        rehearsal.record("rehearsal-failure", status="failed", detail=metadata["failure"])
        raise
    finally:
        if rehearsal.process is not None:
            try:
                rehearsal.stop(kill=True)
            except Exception:
                metadata["cleanup_failure"] = traceback.format_exc()
                metadata["status"] = "failed"
        metadata["files_sha256"] = {str(p.relative_to(root)): digest(p) for p in root.rglob("*")
                                    if p.is_file() and p.name != "receipt.json"}
        metadata["source_sha256"] = {str(p.relative_to(repo)): digest(p) for p in (
            Path(__file__), repo / "citadel-api/src/native_import_process_tests.rs",
            repo / "citadel-api/src/native_import_jobs.rs", repo / "Cargo.lock")}
        write(root / "receipt.json", metadata)


if __name__ == "__main__":
    main()
