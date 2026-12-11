"""Run matching public-router policy contracts on retained before/after test executables."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def execute(binary, passed, failed):
    result = subprocess.run([binary,"mldsa_policy_contract","--test-threads=1","--nocapture"],capture_output=True,text=True,timeout=120)
    expected = 0 if failed == 0 else 101
    assert result.returncode == expected,(binary,result.returncode,result.stdout,result.stderr)
    assert re.search(rf"test result: (?:ok|FAILED). {passed} passed; {failed} failed; 0 ignored",result.stdout)
    return dict(exit=result.returncode,passed=passed,failed=failed,sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),stdout=result.stdout,stderr=result.stderr)


before = execute("/bin/mldsa-before-tests",0,7)
after = execute("/bin/mldsa-after-tests",7,0)
result = dict(result="PASS for intended embedded-router policy contracts",before=before,after=after,
              scope="Native software single-writer ML-DSA-65 with typed registered test policies; custom policy deployment remains separate")
Path(sys.argv[1]).write_text(json.dumps(result,indent=2)+"\n")
