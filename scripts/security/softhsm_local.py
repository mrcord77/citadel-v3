"""Run the device-root test against one disposable private software token."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import PyKCS11

if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=Path.home()) as temp:
        root = Path(temp)
        helper = root / "device_root_provider.py"
        shutil.copyfile(Path(__file__).resolve().parents[1]/"device_root_provider.py", helper)
        helper.chmod(0o700)
        (root/"tokens").mkdir()
        settings = root/"softhsm2.conf"
        settings.write_text(f"directories.tokendir = {root}/tokens\nobjectstore.backend = file\nlog.level = ERROR\n")
        os.environ["SOFTHSM2_CONF"] = str(settings)
        pin = secrets.token_hex(16)
        (root/"pin").write_text(pin)
        created = subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", "Citadel-test",
                                  "--so-pin", secrets.token_hex(16), "--pin", pin], capture_output=True)
        assert created.returncode == 0
        module = Path("/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so").resolve(strict=True)
        lib = PyKCS11.PyKCS11Lib()
        lib.load(str(module))
        serial, = [lib.getTokenInfo(slot).serialNumber.strip() for slot in lib.getSlotList(tokenPresent=True)
                   if lib.getTokenInfo(slot).label.strip() == "Citadel-test"]
        config = root/"config.json"
        config.write_text(json.dumps(dict(module=str(module),module_sha256=hashlib.sha256(module.read_bytes()).hexdigest(),
                              token_serial=serial,wrap_key_id="01",mac_key_id="02",pin_file=str(root/"pin"))))
        for action in ["init", "probe"]:
            result = json.loads(subprocess.check_output([sys.executable,helper,config],
                                input=json.dumps(dict(operation=action)).encode()))
        assert result["hardware_backed"] is False and result["non_exportable"] is True
        subprocess.run([sys.argv[1],"--ignored","--exact","actual_device_wraps_hierarchy_and_rejects_software_inventory"],
                       env=dict(os.environ,DEVICE_TEST_HELPER=str(helper),DEVICE_TEST_CONFIG=str(config)),check=True)
