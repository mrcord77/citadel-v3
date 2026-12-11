"""Execute the same full-router coherence contracts in a clean guest."""
import hashlib,json,subprocess,sys
from pathlib import Path
binary="/bin/mldsa-coherence-tests"
result=subprocess.run([binary,"mldsa_coherence_conformance","--test-threads=1","--nocapture"],capture_output=True,text=True,timeout=120)
assert result.returncode==0,(result.stdout,result.stderr)
assert "1 passed; 0 failed; 0 ignored" in result.stdout
Path(sys.argv[1]).write_text(json.dumps(dict(result="PASS",passed=1,failed=0,sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),stdout=result.stdout,stderr=result.stderr),indent=2)+"\n")
