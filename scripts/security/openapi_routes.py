"""Check the documented method set against a disposable Citadel process."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
from urllib.error import HTTPError
from urllib.parse import unquote
from urllib.request import Request, urlopen

import yaml

from replica_revocation import server


def methods(bound):
    root = Path(__file__).resolve().parent
    catalog = yaml.safe_load((root / "kms_collections_openapi.yaml").read_text())["paths"]
    paths = yaml.safe_load((root / "openapi.yaml").read_text())["paths"]
    linked = set()
    routes = {}
    for path, item in paths.items():
        if "$ref" in item:
            file, ptr = item["$ref"].split("#", 1)
            assert file == "kms_collections_openapi.yaml" and unquote(ptr) == "/paths/" + path.replace("/", "~1")
            item = catalog[path]
            linked.add(path)
        enabled = set()
        for verb, op in item.items():
            if verb not in {"get", "post", "put", "patch", "delete", "head", "options", "trace"}:
                continue
            feature = op.get("x-citadel-feature")
            if feature is None or (feature == "kem-records" and bound):
                enabled.add(verb.upper())
            elif feature != "kem-records":
                raise ValueError(f"unknown route registration feature {feature}")
        if "GET" in enabled:
            enabled.add("HEAD")
        routes[path] = enabled
    assert linked == set(catalog), "resource collection route missing from main OpenAPI document"
    return routes


def exercise(binary, bindings, output):
    routes = methods(bindings)
    routes["/api/route-inventory-nonexistent"] = set()
    token, master = secrets.token_hex(24), secrets.token_bytes(32)
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(), CITADEL_REPLAY_STORE="file",
               CITADEL_API_KEY_HASH=hmac.new(master,token.encode(),hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_BURST="1000")
    observed = []
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        if bindings:
            manifest = root / "bindings.json"
            manifest.write_text(json.dumps([dict(domain="1"*32,key_id="2"*32,version="xwing-"+"a"*64,
                                                 socket=str(root/"unused.sock"))]))
            manifest.chmod(0o600)
            env["CITADEL_KEM_BINDINGS"] = str(manifest)
        with server(binary, root/"store", env) as port:
            for path, expected in sorted(routes.items()):
                url = "http://127.0.0.1:" + str(port) + re.sub(r"\{[^}]+\}", "0"*32, path)
                request = Request(url, method="TRACE", headers={"Authorization":"Bearer "+token})
                try:
                    response = urlopen(request, timeout=5)
                except HTTPError as error:
                    response = error
                with response:
                    actual = set(filter(None, (v.strip() for v in response.headers.get("Allow","").split(","))))
                    passed = (response.status == 405 and actual == expected) if expected else response.status == 404
                    observed.append(dict(path=path, expected=sorted(expected), actual=sorted(actual),
                                         status=response.status, passed=passed))
    missing = [row for row in observed if not row["passed"]]
    result = dict(result="FAIL" if missing else "PASS", checks=len(observed), provider_routes=bindings,
                  api_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), observations=observed)
    output.write_text(json.dumps(result,indent=2)+"\n")
    if missing:
        raise ValueError(missing)
    print(f"PASS documented routing on {len(observed)} paths including the unregistered control")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--bindings", action="store_true")
    args = parser.parse_args()
    exercise(args.binary.resolve(), args.bindings, args.output)

