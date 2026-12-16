"""Validate declared residency before launching or restoring a regional cell."""
import argparse
import hashlib
import json
import os
from pathlib import Path

REQUIRED = {"keys", "backups", "audit", "replicas", "maintenance", "provider"}


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def validate(manifest, policy, location):
    if not isinstance(manifest, dict) or not isinstance(policy, dict) or type(manifest.get("version")) is not int:
        raise ValueError("invalid residency input")
    if set(manifest) != {"version", "allowed_locations", "resources"} or manifest["version"] != 1:
        raise ValueError("unsupported residency manifest")
    allowed = manifest["allowed_locations"]
    if not isinstance(allowed, list) or not allowed or any(not isinstance(item, str) or not item for item in allowed):
        raise ValueError("invalid allowed locations")
    if location not in allowed or policy.get("deployment_location") != location:
        raise ValueError("deployment location refused")
    resources = manifest["resources"]
    if not isinstance(resources, dict) or set(resources) != REQUIRED:
        raise ValueError("residency inventory incomplete")
    for role, entries in resources.items():
        if not isinstance(entries, list) or not entries:
            raise ValueError("empty residency inventory: " + role)
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"id", "location"}:
                raise ValueError("invalid residency resource")
            if not isinstance(entry["id"], str) or not entry["id"] or entry["location"] not in allowed:
                raise ValueError("resource outside residency policy")
    return {"result": "PASS_DECLARED_RESIDENCY", "location": location,
            "resources": sum(len(entries) for entries in resources.values())}


def inspect_inputs(manifest_path, policy_path, location):
    manifest_bytes = manifest_path.read_bytes()
    policy_bytes = policy_path.read_bytes()
    result = validate(json.loads(manifest_bytes, object_pairs_hook=unique_object),
                      json.loads(policy_bytes, object_pairs_hook=unique_object), location)
    result.update(manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
                  policy_sha256=hashlib.sha256(policy_bytes).hexdigest())
    return result


def launch(manifest_path, policy_path, location, command):
    if not command:
        raise ValueError("missing launch command")
    inspect_inputs(manifest_path, policy_path, location)
    environment = dict(os.environ, CITADEL_KEY_HANDLE_POLICY=str(policy_path.resolve()))
    os.execvpe(command[0], command, environment)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("location")
    parser.add_argument("--launch", nargs=argparse.REMAINDER)
    arguments = parser.parse_args()
    try:
        if arguments.launch is not None:
            launch(arguments.manifest, arguments.policy, arguments.location, arguments.launch)
        result = inspect_inputs(arguments.manifest, arguments.policy, arguments.location)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, "Residency refused: " + str(error) + "\n")
    print(json.dumps(result, sort_keys=True))
