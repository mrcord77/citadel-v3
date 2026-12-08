"""Export public wrapping references from a fenced Citadel file keystore to stdout."""

import argparse
import json
from pathlib import Path
import re


def export(directory):
    if not directory.is_dir():
        raise ValueError("unavailable keystore directory")
    rows = []
    for path in sorted(directory.glob("*.json")):
        if not re.fullmatch("[a-f0-9]{32}", path.stem):
            continue
        meta = json.loads(path.read_bytes())
        if meta["id"] != path.stem or not meta["versions"]:
            raise ValueError("invalid stored key identity or empty version list")
        for kv in meta["versions"]:
            material = kv["secret_key_hex"]
            parent = kv.get("wrapping_key_id")
            number = kv.get("wrapping_key_version")
            if material.startswith("ckw:"):
                mode = "parent"
            elif material == "DESTROYED":
                mode = "destroyed"
            elif material.startswith("enc:"):
                mode = "master"
            else:
                raise ValueError("unsupported secret material at key " + path.stem)
            row = dict(id=path.stem, version=kv["version"], mode=mode)
            if mode == "parent":
                row.update(wrapping_key_id=parent, wrapping_key_version=number)
            rows.append(row)
    if not rows:
        raise ValueError("no managed keys found")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(export(parser.parse_args().directory), indent=2))
