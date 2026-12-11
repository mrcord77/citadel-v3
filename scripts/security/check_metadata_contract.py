"""Validate fresh metadata response samples against the declared OpenAPI schemas."""

import argparse
import json
from pathlib import Path
import jsonschema
import yaml


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    document = yaml.safe_load(
        (Path(__file__).parent / "kms_metadata_postgres_openapi.yaml").read_text()
    )
    receipt = json.loads(args.receipt.read_text())
    samples = receipt["response_samples"]
    covered = set()
    for sample in samples:
        schema = {
            "$ref": "#/components/schemas/" + sample["schema"],
            "components": document["components"],
        }
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.Draft202012Validator(schema).validate(sample["body"])
        covered.add(sample["schema"])
    assert covered == {"OperationResult", "Delivery", "AckResult"}, covered
    print(
        json.dumps(dict(result="PASS", samples=len(samples), schemas=sorted(covered)))
    )
