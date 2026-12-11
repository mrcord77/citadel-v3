"""Run matching public-router policy contracts on retained before/after test executables."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def execute(binary, passed, failed, selected="cna_conformance"):
    result = subprocess.run([binary,selected,"--test-threads=1","--nocapture"],capture_output=True,text=True,timeout=120)
    expected = 0 if failed == 0 else 101
    assert result.returncode == expected,(binary,result.returncode,result.stdout,result.stderr)
    assert re.search(rf"test result: (?:ok|FAILED). {passed} passed; {failed} failed; 0 ignored",result.stdout)
    return dict(exit=result.returncode,passed=passed,failed=failed,sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),stdout=result.stdout,stderr=result.stderr)


before = execute("/bin/mldsa-before-tests",0,1,"historical_assertion_remains_valid_until_its_version_is_disabled")
after = execute("/bin/mldsa-after-tests",2,0)
result = dict(result="PASS for CNA declared-version conformance",before=before,after=after,
              scope="Native software CNA ML-DSA-65 declared-version verification, withdrawal, restart and concurrent rotation")
Path(sys.argv[1]).write_text(json.dumps(result,indent=2)+"\n")
