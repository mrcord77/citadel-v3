"""Disposable Linux research fixture. Run as root with SERVICE XWING_CLIENT HQC_CLIENT."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop"))
import check

LABEL = b"citadel-lab/X-Wing+HQC-1-v5.1/SHA3-256/01"
CONTEXT = b"tenant-a/invoices/key-v1/record-12"
PLAINTEXT = b"independent custody\0\xff"


def combine(secrets_, cts, pks):
    fields = [*secrets_, *cts, *pks]
    if list(map(len, fields)) != [32, 32, 1120, 4433, 1216, 2241]:
        raise ValueError("component absent or incorrect length")
    return hashlib.sha3_256(b"".join(fields) + LABEL).digest()


@contextlib.contextmanager
def provider(base, witness, algorithm, uid, service, release=False, client_uid=check.APPLICATION, prefix=(), existing=False):
    profile = "release" if release else "guarded"
    authority, seed = base / "authority", base / "seed"
    if existing:
        version = (base / "provider-version").read_text()
    else:
        base.mkdir(mode=0o755)
        authority.mkdir(mode=0o755)
        witness.mkdir(mode=0o755)
        subprocess.run([service, "init-witness", witness], check=True)
        with os.fdopen(os.open(seed, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400), "wb") as f:
            subprocess.run([service, f"generate-{profile}", algorithm, witness], stdout=f, check=True)
        os.chown(seed, uid, uid)
        version = subprocess.check_output([service, f"enroll-{profile}", algorithm, seed, authority, witness], text=True).strip()
        (base / "provider-version").write_text(version)
        shutil.copytree(authority, base / "saved-authority")
        shutil.copy2(seed, base / "saved-seed")
    sock = base / "socket"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(sock))
        sock.chmod(0o666)
        listener.listen()
        cmd = [*prefix, *check.as_uid(uid, service, f"serve-{profile}", algorithm, seed, authority, str(client_uid), witness)]
        bootstrap = "import os,sys;os.dup2(int(sys.argv[1]),3,inheritable=True);os.set_inheritable(3,True);os.execvp(sys.argv[2],sys.argv[2:])"
        def start():
            return subprocess.Popen([sys.executable, "-c", bootstrap, str(listener.fileno()), *cmd], pass_fds=(listener.fileno(),))
        proc = start()
        def restore(disabled=False):
            nonlocal proc
            if disabled:
                subprocess.run([service, "disable-guarded", authority, version, witness], check=True)
            proc.terminate()
            proc.wait(timeout=5)
            authority.rename(base / ("disabled-authority" if disabled else "first-authority"))
            seed.unlink()
            shutil.copy2(base / "saved-seed", seed)
            os.chown(seed, uid, uid)
            shutil.copytree(base / "saved-authority", authority)
            proc = start()
        try:
            yield sock, version, restore
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def run(index, service, xwing, hqc):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory(dir="/dev/shm") as w, contextlib.ExitStack() as resources:
        base, witness = Path(tmp), Path(w)
        base.chmod(0o711)
        witness.chmod(0o711)
        endpoints, kem_cts, sender_keys, pks = [], [], [], []
        for name, client, uid in [("xwing", xwing, 49051), ("hqc-1-v5.1", hqc, 49054)]:
            endpoint = resources.enter_context(provider(base / name, witness / name, name, uid, service))
            sock, version, _ = endpoint
            pk = check.request(sock, version, "public-key")
            assert version == name + "-" + hashlib.sha256(pk).hexdigest()
            work = base / (name + "-sender")
            work.mkdir(mode=0o700)
            (work / "public").write_bytes(pk)
            subprocess.run([client, name, work], check=True)
            kem_cts.append((work / "ciphertext").read_bytes())
            sender_keys.append((work / "sender-secret").read_bytes())
            pks.append(pk)
            endpoints.append(endpoint)
        def obtain(i, ct, status=200):
            sock, version, _ = endpoints[i]
            return check.request(sock, version, "decapsulate", ct, status=status)
        key = combine(sender_keys, kem_cts, pks)
        dek = AESGCM.generate_key(bit_length=256)
        wrap_nonce, data_nonce = secrets.token_bytes(12), secrets.token_bytes(12)
        wrapped = AESGCM(key).encrypt(wrap_nonce, dek, CONTEXT)
        record = AESGCM(dek).encrypt(data_nonce, PLAINTEXT, CONTEXT)
        def open_record(keys, context=CONTEXT):
            recovered = AESGCM(combine(keys, kem_cts, pks)).decrypt(wrap_nonce, wrapped, context)
            return AESGCM(recovered).decrypt(data_nonce, record, context)
        received = [obtain(i, ct) for i, ct in enumerate(kem_cts)]
        assert received == sender_keys and open_record(received) == PLAINTEXT
        for i in range(2):
            altered = bytearray(kem_cts[i])
            altered[-1] ^= 1
            wrong = received.copy()
            wrong[i] = obtain(i, altered)
            try:
                open_record(wrong)
            except InvalidTag:
                pass
            else:
                raise AssertionError("accepted wrong component")
        try:
            open_record(received, b"tenant-b/invoices/key-v1/record-12")
        except InvalidTag:
            pass
        else:
            raise AssertionError("accepted wrong context")
        # Restore a persisted encrypted object plus both provider credentials
        # and primary authorities; each current witness stays independently mounted.
        backup = base / "encrypted-record"
        backup.write_text(json.dumps([x.hex() for x in [*kem_cts, wrap_nonce, data_nonce, wrapped, record]]))
        for endpoint in endpoints:
            endpoint[2]()
        ct1, ct2, wrap_nonce, data_nonce, wrapped, record = map(bytes.fromhex, json.loads(backup.read_text()))
        kem_cts = [ct1, ct2]
        pks = [check.request(sock, ver, "public-key") for sock, ver, _ in endpoints]
        for (sock, ver, _), pk in zip(endpoints, pks):
            assert ver.endswith("-" + hashlib.sha256(pk).hexdigest())
        assert open_record([obtain(i, ct) for i, ct in enumerate(kem_cts)]) == PLAINTEXT
        endpoints[index][2](disabled=True)
        obtain(index, kem_cts[index], status=403)
        assert obtain(1-index, kem_cts[1-index]) == sender_keys[1-index]
        print(f"PASS both components recovered exact record after provider backup restore; wrong components and context rejected; stale primary restart denied component {index} while other component worked", flush=True)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("requires disposable Linux with distinct UIDs")
    os.umask(0o022)
    for i in range(2):
        run(i, *map(os.path.abspath, sys.argv[1:]))
