#!/usr/bin/env python3
"""One request per process to a pinned PKCS#11 token. Secrets use stdin/stdout."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

import PyKCS11 as pkcs11

LIMIT = 2 * 1024 * 1024


def require(value, message):
    if not value:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def private_file(value):
    path = Path(value)
    require(path.is_absolute() and path.resolve(strict=True) == path, "expected canonical absolute private path")
    for parent in path.parents:
        info = parent.stat()
        require(info.st_uid in (0, os.geteuid()) and
                (not info.st_mode & 0o022 or (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)),
                "untrusted private-file parent")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
                info.st_nlink == 1 and not info.st_mode & 0o077 and info.st_size <= LIMIT,
                "expected owner-only single-link regular file")
        return stream.read(LIMIT + 1)


def load_config(path):
    config = json.loads(private_file(path), object_pairs_hook=unique)
    require(set(config) == {"module", "module_sha256", "token_serial", "wrap_key_id", "mac_key_id", "pin_file"},
            "invalid device configuration")
    require(all(isinstance(value, str) and value for value in config.values()), "invalid configuration value")
    module = Path(config["module"])
    require(module.is_absolute() and module.resolve(strict=True) == module, "expected canonical module path")
    for item in [module, *module.parents]:
        info = item.stat()
        sticky_parent = item != module and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        require(info.st_uid in (0, os.geteuid()) and (not info.st_mode & 0o022 or sticky_parent),
                "untrusted module or parent")
    require(module.is_file() and re.fullmatch(r"[a-f0-9]{64}", config["module_sha256"]) and
            hashlib.sha256(module.read_bytes()).hexdigest() == config["module_sha256"], "module digest mismatch")
    for field in ("wrap_key_id", "mac_key_id"):
        require(re.fullmatch(r"[a-f0-9]{2,128}", config[field]) and len(config[field]) % 2 == 0,
                "invalid key object ID")
    require(config["wrap_key_id"] != config["mac_key_id"], "device key IDs must differ")
    pin = private_file(config["pin_file"]).decode("utf8").rstrip("\n")
    require(pin and "\n" not in pin and "\r" not in pin and "\x00" not in pin, "invalid PIN file")
    binding = {key: config[key] for key in ("token_serial", "wrap_key_id", "mac_key_id")}
    binding["format"] = "citadel-device-root-identity-v1"
    identity = hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return config, pin, identity


def find_key(session, identifier):
    objects = session.findObjects([(pkcs11.CKA_ID, bytes.fromhex(identifier))])
    require(len(objects) == 1, "missing or ambiguous key object")
    return objects[0]


def validate_key(session, key, aes):
    expected = {
        pkcs11.CKA_CLASS: pkcs11.CKO_SECRET_KEY,
        pkcs11.CKA_KEY_TYPE: pkcs11.CKK_AES if aes else pkcs11.CKK_GENERIC_SECRET,
        pkcs11.CKA_TOKEN: True, pkcs11.CKA_PRIVATE: True,
        pkcs11.CKA_SENSITIVE: True, pkcs11.CKA_EXTRACTABLE: False,
        pkcs11.CKA_ALWAYS_SENSITIVE: True, pkcs11.CKA_NEVER_EXTRACTABLE: True,
        pkcs11.CKA_LOCAL: True, pkcs11.CKA_MODIFIABLE: False, pkcs11.CKA_COPYABLE: False,
        pkcs11.CKA_ENCRYPT: aes, pkcs11.CKA_DECRYPT: aes,
        pkcs11.CKA_WRAP: False, pkcs11.CKA_UNWRAP: False, pkcs11.CKA_DERIVE: False,
        pkcs11.CKA_SIGN: not aes, pkcs11.CKA_VERIFY: False,
        pkcs11.CKA_VALUE_LEN: 32,
    }
    actual = session.getAttributeValue(key, list(expected))
    require(actual == list(expected.values()), "device key attributes violate custody policy")


def create_keys(session, config):
    identifiers = [config["wrap_key_id"], config["mac_key_id"]]
    require(all(not session.findObjects([(pkcs11.CKA_ID, bytes.fromhex(i))]) for i in identifiers),
            "configured object ID already exists; inspect interrupted initialization")
    for field, aes in (("wrap_key_id", True), ("mac_key_id", False)):
        attrs = {
            pkcs11.CKA_CLASS: pkcs11.CKO_SECRET_KEY,
            pkcs11.CKA_KEY_TYPE: pkcs11.CKK_AES if aes else pkcs11.CKK_GENERIC_SECRET,
            pkcs11.CKA_ID: bytes.fromhex(config[field]), pkcs11.CKA_LABEL: "citadel-" + field,
            pkcs11.CKA_TOKEN: True, pkcs11.CKA_PRIVATE: True,
            pkcs11.CKA_SENSITIVE: True, pkcs11.CKA_EXTRACTABLE: False,
            pkcs11.CKA_MODIFIABLE: False, pkcs11.CKA_COPYABLE: False,
            pkcs11.CKA_ENCRYPT: aes, pkcs11.CKA_DECRYPT: aes,
            pkcs11.CKA_WRAP: False, pkcs11.CKA_UNWRAP: False, pkcs11.CKA_DERIVE: False,
            pkcs11.CKA_SIGN: not aes, pkcs11.CKA_VERIFY: False, pkcs11.CKA_VALUE_LEN: 32,
        }
        mechanism = pkcs11.CKM_AES_KEY_GEN if aes else pkcs11.CKM_GENERIC_SECRET_KEY_GEN
        session.generateKey(list(attrs.items()), pkcs11.Mechanism(mechanism, None))


def hex_input(request, name, maximum=512 * 1024):
    value = request[name]
    require(isinstance(value, str) and len(value) <= maximum * 2 and
            re.fullmatch(r"(?:[a-f0-9]{2})*", value), "invalid hexadecimal request field")
    return bytes.fromhex(value)


def binding(request, identity):
    kid, version = request["key_id"], request["version"]
    require(isinstance(kid, str) and 0 < len(kid.encode()) <= 1024 and "\x00" not in kid,
            "invalid key ID")
    require(type(version) is int and 0 < version <= 0xffffffff, "invalid key version")
    value = kid.encode()
    return b"citadel-device-wrap-v1\x00" + bytes.fromhex(identity) + struct.pack(">I", len(value)) + value + struct.pack(">I", version)


def serve(config_path, request):
    config, pin, identity = load_config(config_path)
    require(isinstance(request, dict), "expected request object")
    operation = request.get("operation")
    fields = {"init": {"operation"}, "probe": {"operation"},
              "wrap": {"operation", "key_id", "version", "plaintext_hex"},
              "unwrap": {"operation", "key_id", "version", "ciphertext_hex"},
              "mac": {"operation", "message_hex"}}
    require(operation in fields and set(request) == fields[operation], "invalid operation or request fields")
    library = pkcs11.PyKCS11Lib()
    library.load(config["module"])
    slots = [slot for slot in library.getSlotList(tokenPresent=True)
             if library.getTokenInfo(slot).serialNumber.strip() == config["token_serial"]]
    require(len(slots) == 1, "missing or ambiguous configured token")
    slot = slots[0]
    session = library.openSession(slot, pkcs11.CKF_SERIAL_SESSION | pkcs11.CKF_RW_SESSION)
    try:
        session.login(pin)
        if operation == "init":
            create_keys(session, config)
        wrap = find_key(session, config["wrap_key_id"])
        mac = find_key(session, config["mac_key_id"])
        validate_key(session, wrap, True)
        validate_key(session, mac, False)
        # Bind the configured objects to their actual generated keys. A token
        # reinitialized with the same serial/IDs has a different identity.
        wrap_check = bytes(session.encrypt(wrap, b"citadel-device-wrap-identity-v1",
            pkcs11.AES_GCM_Mechanism(bytes(12), b"citadel-device-identity-v1", 128)))
        mac_check = bytes(session.sign(mac, b"citadel-device-mac-identity-v1",
            pkcs11.Mechanism(pkcs11.CKM_SHA256_HMAC, None)))
        identity = hashlib.sha256(bytes.fromhex(identity) + wrap_check + mac_check).hexdigest()
        if operation in ("init", "probe"):
            return {"provider": "pkcs11-v1", "hardware_backed": bool(library.getSlotInfo(slot).flags & pkcs11.CKF_HW_SLOT),
                    "non_exportable": True, "identity": identity}
        if operation == "mac":
            value = hex_input(request, "message_hex")
            # Domain separates Citadel credential verification from other MAC uses.
            result = session.sign(mac, b"citadel-device-credential-v1\x00" + value,
                                  pkcs11.Mechanism(pkcs11.CKM_SHA256_HMAC, None))
            return {"mac_hex": bytes(result).hex(), "identity": identity}
        aad = binding(request, identity)
        if operation == "wrap":
            value = hex_input(request, "plaintext_hex")
            require(value, "empty secret material")
            iv = bytes(session.generateRandom(12))
            while iv == bytes(12):
                iv = bytes(session.generateRandom(12))
            result = bytes(session.encrypt(wrap, value, pkcs11.AES_GCM_Mechanism(iv, aad, 128)))
            return {"ciphertext_hex": (iv + result).hex(), "identity": identity}
        packet = hex_input(request, "ciphertext_hex")
        require(len(packet) > 28, "truncated wrapped material")
        result = session.decrypt(wrap, packet[12:], pkcs11.AES_GCM_Mechanism(packet[:12], aad, 128))
        return {"plaintext_hex": bytes(result).hex(), "identity": identity}
    finally:
        session.closeSession()


def main():
    require(len(sys.argv) == 2, "usage: device_root_provider.py PRIVATE_CONFIG_JSON")
    raw = sys.stdin.buffer.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "oversized request")
    result = serve(sys.argv[1], json.loads(raw, object_pairs_hook=unique))
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # PKCS#11 errors, request bytes, PINs and plaintext never enter logs.
        print("device root operation unavailable", file=sys.stderr)
        sys.exit(1)
