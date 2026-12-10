#!/usr/bin/env python3
"""Exercise the actual helper with a disposable SoftHSM token and negative controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import PyKCS11 as pkcs11


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.work_dir.resolve()
    root.mkdir(mode=0o700)
    (root / "tokens").mkdir(mode=0o700)
    soft = root / "softhsm.conf"
    soft.write_text(f"directories.tokendir = {root}/tokens\nobjectstore.backend = file\nlog.level = ERROR\n")
    os.environ["SOFTHSM2_CONF"] = str(soft)
    pin, so = secrets.token_hex(16), secrets.token_hex(16)
    subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", "citadel-test", "--so-pin", so, "--pin", pin],
                   check=True, capture_output=True)
    module = Path("/usr/lib/softhsm/libsofthsm2.so").resolve()
    library = pkcs11.PyKCS11Lib()
    library.load(str(module))
    slot = next(s for s in library.getSlotList(tokenPresent=True)
                if library.getTokenInfo(s).label.strip() == "citadel-test")
    serial = library.getTokenInfo(slot).serialNumber.strip()
    pin_path = root / "pin"
    pin_path.write_text(pin)
    config = dict(module=str(module), module_sha256=hashlib.sha256(module.read_bytes()).hexdigest(),
                  token_serial=serial, wrap_key_id="c101", mac_key_id="c102", pin_file=str(pin_path))
    config_path = root / "config.json"
    config_path.write_text(json.dumps(config))
    outcomes = []

    def check(name, request, success=True, configuration=config_path):
        result = subprocess.run(["/usr/bin/python3", str(args.helper.resolve()), str(configuration)],
                                input=json.dumps(request).encode(), capture_output=True, timeout=15)
        assert (result.returncode == 0) == success, (name, result.returncode, result.stderr)
        if not success:
            assert not result.stdout and result.stderr == b"device root operation unavailable\n", name
        outcomes.append(dict(name=name, passed=True, exit_code=result.returncode))
        return json.loads(result.stdout) if success else None

    initial = check("initialize-generated-device-keys", dict(operation="init"))
    assert not initial["hardware_backed"] and initial["non_exportable"]
    check("refuse-existing-object-initialization", dict(operation="init"), False)
    assert check("probe-identity", dict(operation="probe")) == initial
    plain = secrets.token_bytes(2400).hex()
    envelope = check("wrap-generated-secret", dict(operation="wrap", key_id="root", version=1, plaintext_hex=plain))
    recovered = check("unwrap-exact-secret", dict(operation="unwrap", key_id="root", version=1,
                                                   ciphertext_hex=envelope["ciphertext_hex"]))
    assert recovered["plaintext_hex"] == plain and recovered["identity"] == initial["identity"]
    other = check("randomized-encryption", dict(operation="wrap", key_id="root", version=1, plaintext_hex=plain))
    assert other["ciphertext_hex"] != envelope["ciphertext_hex"]
    for name, kid, version, packet in (("wrong-key-id", "other", 1, envelope["ciphertext_hex"]),
            ("wrong-version", "root", 2, envelope["ciphertext_hex"]),
            ("altered-tag", "root", 1, envelope["ciphertext_hex"][:-2] + ("00" if envelope["ciphertext_hex"][-2:] != "00" else "01"))):
        check(name, dict(operation="unwrap", key_id=kid, version=version, ciphertext_hex=packet), False)
    mac_request = dict(operation="mac", message_hex=b"synthetic-api-token".hex())
    first = check("credential-mac", mac_request)
    assert first == check("credential-mac-after-new-session", mac_request)
    relocated_module = root / "provider-relocated.so"
    shutil.copyfile(module, relocated_module)
    relocated = root / "relocated-config.json"
    relocated.write_text(json.dumps(dict(config, module=str(relocated_module))))
    moved = check("module-relocation-preserves-identity", dict(operation="probe"), configuration=relocated)
    assert moved == initial
    moved_result = check("module-relocation-preserves-existing-envelope", dict(operation="unwrap", key_id="root", version=1,
                         ciphertext_hex=envelope["ciphertext_hex"]), configuration=relocated)
    assert moved_result == recovered
    wrong = dict(config, token_serial="wrong-token")
    wrong_path = root / "wrong-config.json"
    wrong_path.write_text(json.dumps(wrong))
    check("wrong-token-serial", dict(operation="probe"), False, wrong_path)
    wrong_path.write_text(json.dumps(dict(config, module_sha256="0"*64)))
    check("wrong-module-hash", dict(operation="probe"), False, wrong_path)
    wrong_path.write_text(json.dumps(config)); wrong_path.chmod(0o644)
    check("unsafe-config-permissions", dict(operation="probe"), False, wrong_path)
    session = library.openSession(slot, pkcs11.CKF_SERIAL_SESSION | pkcs11.CKF_RW_SESSION)
    session.login(pin)
    for identifier in (config["wrap_key_id"], config["mac_key_id"]):
        key = session.findObjects([(pkcs11.CKA_ID, bytes.fromhex(identifier))])[0]
        assert session.getAttributeValue(key, [pkcs11.CKA_VALUE]) == [None]
        attrs = session.getAttributeValue(key, [pkcs11.CKA_SENSITIVE, pkcs11.CKA_EXTRACTABLE,
                                               pkcs11.CKA_NEVER_EXTRACTABLE, pkcs11.CKA_ALWAYS_SENSITIVE])
        assert attrs == [True, False, True, True]
    outcomes.append(dict(name="independent-attribute-and-export-check", passed=True))
    wrap_object = session.findObjects([(pkcs11.CKA_ID, bytes.fromhex(config["wrap_key_id"]))])[0]
    try:
        session.setAttributeValue(wrap_object, [(pkcs11.CKA_EXTRACTABLE, True)])
        raise AssertionError("device allowed export policy modification")
    except pkcs11.PyKCS11Error:
        pass
    outcomes.append(dict(name="device-refuses-extractability-change", passed=True))
    try:
        session.sign(wrap_object, b"forbidden-use", pkcs11.Mechanism(pkcs11.CKM_AES_CMAC, None))
        raise AssertionError("device allowed wrapping key signing")
    except pkcs11.PyKCS11Error:
        pass
    outcomes.append(dict(name="device-refuses-wrapping-key-signing", passed=True))
    # Recreate both keys under exactly the same token and object IDs.
    for identifier in (config["wrap_key_id"], config["mac_key_id"]):
        session.destroyObject(session.findObjects([(pkcs11.CKA_ID, bytes.fromhex(identifier))])[0])
    session.closeSession()
    replacement = check("reinitialize-same-serial-and-ids", dict(operation="init"))
    assert replacement["identity"] != initial["identity"]
    check("old-envelope-refuses-replaced-keys", dict(operation="unwrap", key_id="root", version=1,
                                                    ciphertext_hex=envelope["ciphertext_hex"]), False)
    assert check("changed-mac-after-replacement", mac_request)["mac_hex"] != first["mac_hex"]
    # Token store unavailability is enforced by the actual module/session path.
    hidden = root / "tokens-hidden"
    (root / "tokens").rename(hidden)
    check("device-unavailable", dict(operation="probe"), False)
    hidden.rename(root / "tokens")
    report = dict(passed=len(outcomes), failed=0, helper_sha256=hashlib.sha256(args.helper.read_bytes()).hexdigest(),
                  module_sha256=config["module_sha256"], token_serial=serial, outcomes=outcomes,
                  hardware_backed=False, scope="SoftHSM emulator process operations on one local Linux host")
    (root / "results.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(dict(passed=len(outcomes), failed=0, results=str(root / "results.json"))))


if __name__ == "__main__":
    main()
