"""Run the existing general creation campaign with its operation status checks."""
import json
import os
from pathlib import Path
import sys
import tempfile
from general_key_creation import run

if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="citadel-create-status-") as directory:
        result = run(str(Path(sys.argv[1]).resolve()), str(Path(sys.argv[2]).resolve()), Path(directory) / "state")
    Path(sys.argv[3]).write_text(json.dumps(result, indent=2) + "\n")
