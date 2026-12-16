"""Copy the Linux client runtime and its dependent libraries into a new QEMU overlay."""
import _cffi_backend
import cryptography
from pathlib import Path
import re
import shutil
import subprocess
import sys

overlay, token = (Path(value).resolve() for value in sys.argv[1:])
repo = Path(__file__).resolve().parents[2]
if not (overlay / "bin/citadel-api").is_file() or overlay == Path("/"):
    raise ValueError("expected an initialized guest overlay")
target = overlay / "token"
target.mkdir()
site = overlay / "usr/lib/python3/dist-packages"
site.mkdir(parents=True, exist_ok=True)
shutil.copytree(Path(cryptography.__file__).parent, site/"cryptography", ignore=shutil.ignore_patterns("__pycache__"))
shutil.copy2(_cffi_backend.__file__,site)
shutil.copy2(repo/"pkcs11/rehearse.py",target)
for script in ["location_admission.py", "replica_revocation.py"]:
    shutil.copy2(repo/"scripts/security"/script,target)
for name in ["client","libcitadel-pkcs11.so"]:
    shutil.copy2(token/name,target/name)
shutil.copy2("/usr/bin/pkcs11-tool",overlay/"bin")
for file in [target/"libcitadel-pkcs11.so",overlay/"bin/pkcs11-tool",*site.rglob("*.so")]:
    libraries = subprocess.check_output(["ldd",file],text=True)
    if "not found" in libraries:
        raise RuntimeError(libraries)
    for path in re.findall(r"=> (/\S+)",libraries):
        dest = overlay/path.lstrip("/")
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(path,dest)
