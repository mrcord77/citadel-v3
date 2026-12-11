"""Synthetic interop driver: public descriptor stdin, encrypted packet stdout."""
import hashlib
import json
import sys
import time

from native_aes_import_fixture import wrap

if __name__ == "__main__":
    descriptor = sys.stdin.buffer.read(8193)
    packet = wrap(descriptor, hashlib.sha256(descriptor).hexdigest(), b"\x65" * 32,
                  now_unix=int(time.time()))
    print(json.dumps(packet))
