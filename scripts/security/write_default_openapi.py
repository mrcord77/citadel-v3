"""Render the contract for the default binary beside its external reference files."""
from pathlib import Path
import sys

import yaml

from openapi_routes import methods


def write_default_contract(destination):
    root = Path(__file__).resolve().parent
    if destination.resolve().parent != root or destination.name == "openapi.yaml":
        raise ValueError("Use a new filename beside openapi.yaml to preserve external references.")
    registrations = methods(False, False)
    document = yaml.safe_load((root / "openapi.yaml").read_text())
    for path, item in list(document["paths"].items()):
        enabled = registrations[path]
        if not enabled:
            del document["paths"][path]
        else:
            for method in list(item):
                if method in {"get", "post", "put", "patch", "delete", "head", "options", "trace"} and method.upper() not in enabled:
                    del item[method]
    destination.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf8")


if __name__ == "__main__":
    write_default_contract(Path(sys.argv[1]))
