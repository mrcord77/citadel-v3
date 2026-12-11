"""Run matching public-router policy contracts on retained before/after test executables."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


POLICY_TESTS = (
    "integration::mldsa_policy_contract::actual_process_restart_retains_policy_charge",
    "integration::mldsa_policy_contract::assertions_and_raw_signatures_consume_the_same_policy_budget",
    "integration::mldsa_policy_contract::concurrent_public_signing_obeys_one_shared_budget",
    "integration::mldsa_policy_contract::expired_and_rotation_due_policies_withhold_signatures",
    "integration::mldsa_policy_contract::failed_required_audit_retains_a_conservative_signature_charge",
    "integration::mldsa_policy_contract::failed_signatures_rotation_and_restart_retain_budget",
    "integration::mldsa_policy_contract::missing_and_inapplicable_signing_policies_withhold_results",
)


def execute(binary, passed, failed):
    result = subprocess.run([binary, "--exact", *POLICY_TESTS, "--test-threads=1", "--nocapture"],capture_output=True,text=True,timeout=120)
    expected = 0 if failed == 0 else 101
    assert result.returncode == expected,(binary,result.returncode,result.stdout,result.stderr)
    assert re.search(rf"test result: (?:ok|FAILED). {passed} passed; {failed} failed; 0 ignored",result.stdout)
    return dict(exit=result.returncode,passed=passed,failed=failed,sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),stdout=result.stdout,stderr=result.stderr)


before = execute("/bin/mldsa-before-tests",0,7)
after = execute("/bin/mldsa-after-tests",7,0)
result = dict(result="PASS for intended embedded-router policy contracts",before=before,after=after,
              scope="Native software single-writer ML-DSA-65 with typed registered test policies; custom policy deployment remains separate")
Path(sys.argv[1]).write_text(json.dumps(result,indent=2)+"\n")
