"""Reconcile declared native snapshots with existing provider dependency inventory."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile

from provider_inventory import checked_json, inspect as inspect_providers, wrapping_dependencies
from retire_tenant_provider import HQC, XWING, api_verifier


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            value.update(chunk)
    return value.hexdigest()


def descriptor(root, entry, *, current=False, provider=False):
    expected = {"path", "sha256"}
    if current:
        expected.add("wrapping_inventory")
    if provider:
        expected.add("application")
    if not isinstance(entry, dict) or set(entry) != expected:
        raise ValueError("invalid declared inventory descriptor")
    if not isinstance(entry["path"], str) or not isinstance(entry["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", entry["sha256"]):
        raise ValueError("invalid declared inventory path or checksum")
    path = (root / entry["path"]).resolve(strict=True)
    if not path.is_file() or digest(path) != entry["sha256"]:
        raise ValueError("declared inventory checksum mismatch")
    return path


def public_versions(report):
    """Translate the authenticated CLI allowlist to the existing graph representation."""
    if not isinstance(report, dict) or set(report) != {"format", "archive_sha256", "key_count", "versions", "native_imports"}:
        raise ValueError("unexpected native archive inventory fields")
    if report["format"] != "citadel-archive-wrapping-inventory-v1" or not isinstance(report["versions"], list):
        raise ValueError("unsupported native archive inventory")
    rows = []
    for version in report["versions"]:
        if not isinstance(version, dict):
            raise ValueError("invalid native wrapping row")
        expected = {"key_id", "version", "mode", "parent_id", "parent_version"}
        if version.get("mode") == "dual-parent":
            expected.update(("xwing_version", "hqc_version"))
        if set(version) != expected:
            raise ValueError("unexpected native wrapping fields")
        mode = {"external-master": "master", "parent": "parent", "dual-parent": "dual-parent", "destroyed": "destroyed"}.get(version["mode"])
        if mode is None:
            raise ValueError("native wrapping mode needs a supported inventory adapter")
        row = dict(id=version["key_id"], version=version["version"], mode=mode)
        if mode in ("parent", "dual-parent"):
            row.update(wrapping_key_id=version["parent_id"], wrapping_key_version=version["parent_version"])
        elif mode != "destroyed" and (version["parent_id"] is not None or version["parent_version"] is not None):
            raise ValueError("unexpected parent on a root wrapping mode")
        if mode == "dual-parent":
            row.update(xwing_version=version["xwing_version"], hqc_version=version["hqc_version"])
        rows.append(row)
    if type(report["key_count"]) is not int or report["key_count"] != len({row["id"] for row in rows}):
        raise ValueError("native key count disagrees with wrapping inventory")
    return rows


def archive_inventory(cli, archive, expected_hash):
    # Keep CLI diagnostics private. Only its authenticated, allowlisted public
    # result can reach the operator report. The master remains in the environment.
    with tempfile.TemporaryFile() as output:
        result = subprocess.run([str(cli), "backup", "wrapping-inventory", str(archive)],
                                stdout=output, stderr=subprocess.DEVNULL, timeout=120)
        if result.returncode:
            raise ValueError("native archive authentication or inventory failed")
        if output.tell() > 16 * 1024 * 1024:
            raise ValueError("native public inventory exceeds 16 MiB")
        output.seek(0)
        report = json.load(output)
    if report.get("archive_sha256") != expected_hash:
        raise ValueError("native archive changed during inspection")
    rows = public_versions(report)
    return report, rows


def canonical(rows):
    return sorted(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows)


def inspect(manifest, cli, logical_key, provider_version, verify=None):
    if not re.fullmatch("[0-9a-f]{32}", logical_key) or not re.fullmatch(f"(?:{XWING}|{HQC})", provider_version):
        raise ValueError("invalid dependency query")
    if manifest.stat().st_size > 1024 * 1024:
        raise ValueError("operator manifest exceeds 1 MiB")
    manifest_bytes = manifest.read_bytes()
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    declaration = json.loads(manifest_bytes)
    if not isinstance(declaration, dict) or set(declaration) not in (
        {"format", "current_native", "retained_native"},
        {"format", "current_native", "retained_native", "provider_catalog"},
    ) or declaration["format"] != "citadel-operator-inventory-v1":
        raise ValueError("expected an explicit v1 operator inventory")
    retained = declaration["retained_native"]
    if not isinstance(retained, list) or len(retained) > 255:
        raise ValueError("declare at most 255 retained native snapshots")
    root = manifest.parent
    references, snapshots, seen = [], [], set()
    current_rows = None
    for index, entry in enumerate([declaration["current_native"], *retained]):
        path = descriptor(root, entry, current=index == 0)
        if path in seen:
            raise ValueError("duplicate native snapshot path")
        seen.add(path)
        report, rows = archive_inventory(cli, path, entry["sha256"])
        scope = "current-native-snapshot" if index == 0 else "retained-native-" + str(index)
        nodes, dependencies = wrapping_dependencies(rows, logical_key, scope, provider_version)
        if index == 0:
            export = entry["wrapping_inventory"]
            exported_path = descriptor(root, export)
            if exported_path.stat().st_size > 16 * 1024 * 1024:
                raise ValueError("wrapping export exceeds 16 MiB")
            exported = checked_json(root, export)
            if canonical(rows) != canonical(exported):
                raise ValueError("current native snapshot disagrees with declared wrapping export")
            current_rows = rows
        references.extend(dict(source=scope, **item) for item in dependencies)
        imports = report["native_imports"]
        if not isinstance(imports, list):
            raise ValueError("invalid native import inventory")
        for job in imports:
            if set(job) != {"key_id", "job_id", "phase", "parent_id", "retained_wrapping_version"}:
                raise ValueError("unexpected native import fields")
            if any(not isinstance(job[field], str) or not re.fullmatch("[0-9a-f]{32}", job[field]) for field in ("key_id", "job_id", "parent_id")):
                raise ValueError("invalid native import identity")
            if job["phase"] not in ("reserved", "prepared", "staged", "publishing", "completed", "cancelled"):
                raise ValueError("unsupported native import phase")
            version = job["retained_wrapping_version"]
            if version is not None and (type(version) is not int or version < 1 or (job["parent_id"], version) not in nodes):
                raise ValueError("native import has an unaccounted retained parent version")
            if job["parent_id"] == logical_key:
                references.append(dict(source=scope, native_import=job))
        snapshots.append(dict(role=scope, archive_sha256=entry["sha256"], key_count=report["key_count"],
                              versions=rows, native_imports=imports))
    provider_report = {"status": "not-declared"}
    if "provider_catalog" in declaration:
        entry = declaration["provider_catalog"]
        catalog = descriptor(root, entry, provider=True)
        if catalog.stat().st_size > 1024 * 1024:
            raise ValueError("provider catalog exceeds 1 MiB")
        scope = json.loads(catalog.read_bytes())
        applications = [app for app in scope["applications"] if app["name"] == entry["application"]]
        if len(applications) != 1:
            raise ValueError("provider application missing or ambiguous")
        exported = checked_json(catalog.parent, applications[0]["key_stores"][0])
        if canonical(current_rows) != canonical(exported):
            raise ValueError("provider current wrapping export disagrees with native snapshot")
        provider_report = inspect_providers(catalog, logical_key, provider_version,
                                            verify if verify is not None else api_verifier())
        if digest(catalog) != entry["sha256"]:
            raise ValueError("provider catalog changed during inspection")
        references.extend(dict(source="provider-catalog", **item) for item in provider_report["dependencies"])
    if digest(manifest) != manifest_hash:
        raise ValueError("operator manifest changed during inspection")
    return dict(format="citadel-operator-inventory-report-v1", status="dependencies-found" if references else "no-references-in-declared-inputs",
                logical_key=logical_key, provider_version=provider_version, manifest_sha256=manifest_hash,
                coverage="declared-inputs-only", current_scope="frozen-native-snapshot",
                external_copies="not-enumerated", retirement_decision="not-assessed",
                native_snapshots=snapshots, provider_inventory=provider_report, dependencies=references)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("logical_key")
    parser.add_argument("provider_version")
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = inspect(args.manifest.resolve(), args.cli.resolve(), args.logical_key, args.provider_version)
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(json.dumps(dict(status="incomplete", error=str(error), coverage="declared-inputs-only", retirement_decision="not-assessed")))
        raise SystemExit(2)
    print(json.dumps(result, indent=2))
    raise SystemExit(1 if result["dependencies"] else 0)
