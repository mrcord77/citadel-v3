"""Check real creation-status receipts against the checked-in OpenAPI contract."""

import argparse
import json
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from openapi_spec_validator import validate


def check(receipt):
    document = Path(__file__).resolve().with_name("openapi.yaml")
    spec = yaml.safe_load(document.read_text(encoding="utf-8"))
    validate(spec, base_uri=document.as_uri())
    operation = spec["paths"]["/api/v2/kms/key-creation-operations/{operation}"]["get"]
    schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
    validator = Draft202012Validator(schema)
    samples = receipt["operation_samples"]
    if receipt["result"] != "PASS" or {s["status"] for s in samples} != {"reserved", "completed"}:
        raise ValueError("need a passing recovery receipt containing both states")
    rejected = 0
    for sample in samples:
        validator.validate(sample)
        changes = {
            "cancellation_supported": True,
            "operation_id": "",
            "status": "failed",
            "operation_type": "unknown",
            "result": None if sample["status"] == "completed" else {"key_id": "00" * 16},
        }
        for field, value in changes.items():
            if validator.is_valid({**sample, field: value}):
                raise ValueError(f"schema accepted invalid {field} for {sample['status']}")
            rejected += 1
    return {"result": "PASS", "actual_status_samples": len(samples), "invalid_samples": rejected}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path, help="general-creation.json from the VM rehearsal")
    args = parser.parse_args()
    print(json.dumps(check(json.loads(args.receipt.read_text(encoding="utf-8")))))
