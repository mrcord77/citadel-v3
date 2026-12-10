"""Export public wrapping references from a fenced Citadel file keystore to stdout."""

import argparse
import json
from pathlib import Path
import re


def live_pins(material):
    if not isinstance(material, dict):
        return None
    if (
        set(material) != {"xwing_version", "hqc_version", "packet_hex", "payload_hex"}
        or not re.fullmatch(r"xwing-[0-9a-f]{64}", material["xwing_version"])
        or not re.fullmatch(r"hqc-1-v5\.1-[0-9a-f]{64}", material["hqc_version"])
        or len(material["packet_hex"]) != 2 * (1120 + 4433 + 60)
        or not re.fullmatch("[0-9a-f]+", material["packet_hex"])
        or not re.fullmatch("(?:[0-9a-f]{2}){28,}", material["payload_hex"])
    ):
        raise ValueError("invalid live KEK envelope")
    return material["xwing_version"], material["hqc_version"]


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
            pins = live_pins(material)
            if pins or material.startswith("ckw:"):
                mode = "parent"
            elif material == "DESTROYED":
                mode = "destroyed"
            elif material.startswith("enc:"):
                mode = "master"
            else:
                raise ValueError("unsupported secret material at key " + path.stem)
            row = dict(id=path.stem, version=kv["version"], mode=mode)
            if mode == "parent":
                if (
                    not isinstance(parent, str)
                    or not re.fullmatch("[0-9a-f]{32}", parent)
                    or type(number) is not int
                    or not 1 <= number <= 2**32 - 1
                ):
                    raise ValueError("invalid wrapping parent at key " + path.stem)
                row.update(wrapping_key_id=parent, wrapping_key_version=number)
            if pins:
                row.update(
                    mode="dual-parent", xwing_version=pins[0], hqc_version=pins[1]
                )
            rows.append(row)
    if not rows:
        raise ValueError("no managed keys found")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(export(parser.parse_args().directory), indent=2))
