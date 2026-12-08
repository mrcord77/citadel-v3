"""Local provider-read capacity only. Usage: SERVICE XWING_CLIENT HQC_CLIENT.
Two sessions per concurrency, 16 matched fixtures, 16 warmups and 128 verified reads per cell.
"""
import contextlib
import http.client
import json
import math
import multiprocessing
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from dual_custody import check, combine, provider


class LocalConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.host)


def measure(mode, concurrency, session, items, keys, endpoints):
    os.setgroups([])
    os.setgid(check.APPLICATION)
    os.setuid(check.APPLICATION)
    def read(i):
        cts, expected = items[i % len(items)]
        start = time.perf_counter_ns()
        secrets = []
        for (sock, version, _), ct in zip(endpoints[:mode], cts):
            with contextlib.closing(LocalConnection(str(sock), timeout=10)) as conn:
                conn.request("POST", f"/v1/kem/{version}/decapsulate", body=ct, headers={"Host": "localhost"})
                resp = conn.getresponse()
                assert resp.status == 200, resp.status
                secrets.append(resp.read())
        actual = combine(secrets, cts, keys) if mode == 2 else secrets[0]
        end = time.perf_counter_ns()
        assert actual == expected[mode-1]
        return end - start
    with ThreadPoolExecutor(max_workers=concurrency) as workers:
        list(workers.map(read, range(16)))
        start = time.perf_counter_ns()
        times = list(workers.map(read, range(128)))
        elapsed = (time.perf_counter_ns()-start)/1e9
    print(json.dumps(dict(session=session, providers=mode, concurrency=concurrency,
                          exact=len(times), p95_ms=sorted(times)[math.ceil(.95*len(times))-1]/1e6,
                          reads_per_second=len(times)/elapsed, latency_ns=times)), flush=True)


def run():
    service, xwing, hqc = map(os.path.abspath, sys.argv[1:])
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory(dir="/dev/shm") as wit, contextlib.ExitStack() as stack:
        base,witness = Path(tmp),Path(wit)
        base.chmod(0o711)
        witness.chmod(0o711)
        endpoints, keys, inputs = [], [], []
        for name,client,uid in [("xwing",xwing,49051),("hqc-1-v5.1",hqc,49054)]:
            endpoint = stack.enter_context(provider(base/name, witness/name, name, uid, service))
            endpoints.append(endpoint)
            pk = check.request(endpoint[0], endpoint[1], "public-key")
            keys.append(pk)
            with tempfile.TemporaryDirectory(dir=base) as scratch:
                work = Path(scratch)
                (work/"public").write_bytes(pk)
                rows = []
                for _ in range(16):
                    subprocess.run([client,name,work], check=True)
                    rows.append(((work/"ciphertext").read_bytes(), (work/"sender-secret").read_bytes()))
                inputs.append(rows)
        items = []
        for row in zip(*inputs):
            cts, sender = zip(*row)
            items.append((cts,[sender[0],combine(sender,cts,keys)]))
        for concurrency in [1,4]:
            for session,order in enumerate([(1,2),(2,1)],1):
                for mode in order:
                    child = multiprocessing.get_context("fork").Process(target=measure,args=(mode,concurrency,session,items,keys,endpoints))
                    child.start()
                    child.join()
                    if child.exitcode != 0:
                        raise RuntimeError("invalid capacity cell")


if __name__ == "__main__":
    os.umask(0o022)
    run()
