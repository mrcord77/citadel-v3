"""Inspect dependency coverage before planned provider retirement. See GUARDED_RECOVERY.md."""

import argparse
from contextlib import ExitStack, closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile

from archive_wrapping_key import recover
from export_wrapping_inventory import live_pins
from retire_tenant_provider import HQC, XWING, api_verifier, scan


def resolve_items(root, entries):
    if not isinstance(entries, list):
        raise ValueError("expected a list of inventory paths")
    paths = [(root / entry).resolve(strict=True) for entry in entries]
    if len(set(paths)) != len(paths):
        raise ValueError("duplicate inventory path")
    return set(paths)


def checked_json(root, entry):
    data = (root / entry["path"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError("catalog input checksum mismatch: " + entry["path"])
    return json.loads(data)


def ancestry(keys):
    parents = {}
    for row in keys:
        key, parent = row["id"], row["parent_id"]
        if key in parents or not re.fullmatch("[0-9a-f]{32}", key):
            raise ValueError("duplicate or invalid key")
        if (parent is None) != (row["key_type"] == "Root"):
            raise ValueError("invalid root relationship")
        parents[key] = parent
    chains = {}
    for key in parents:
        chain = []
        current = key
        while current is not None:
            if current in chain or current not in parents:
                raise ValueError("incomplete or cyclic key hierarchy at " + key)
            chain.append(current)
            current = parents[current]
        chains[key] = chain
    return chains


def wrapping_dependencies(rows, target, scope_name, version):
    if not isinstance(rows, list) or not rows:
        raise ValueError("empty or malformed wrapping inventory: " + scope_name)
    parents = {}
    destroyed = set()
    references = []
    for row in rows:
        node = (row["id"], row["version"])
        if (
            not re.fullmatch("[0-9a-f]{32}", node[0])
            or type(node[1]) is not int
            or node[1] < 1
            or node in parents
        ):
            raise ValueError("invalid wrapping node in " + scope_name)
        if row["mode"] == "dual-parent":
            if not re.fullmatch(XWING, row["xwing_version"]) or not re.fullmatch(
                HQC, row["hqc_version"]
            ):
                raise ValueError("invalid live KEK provider pins")
            if version in (row["xwing_version"], row["hqc_version"]):
                references.append(
                    dict(key_store=scope_name, live_kek=node, provider_version=version)
                )
        if row["mode"] in ("parent", "dual-parent"):
            parent = (row["wrapping_key_id"], row["wrapping_key_version"])
            if (
                not re.fullmatch("[0-9a-f]{32}", parent[0])
                or type(parent[1]) is not int
                or parent[1] < 1
            ):
                raise ValueError("invalid wrapping parent")
        elif row["mode"] in ("master", "destroyed"):
            parent = None
        else:
            raise ValueError("unsupported wrapping mode")
        if row["mode"] == "destroyed":
            destroyed.add(node)
        parents[node] = parent
    for node in parents:
        chain = [node]
        parent = parents[node]
        while parent is not None:
            if parent in chain or parent not in parents or parent in destroyed:
                raise ValueError("missing or cyclic wrapping version in " + scope_name)
            chain.append(parent)
            parent = parents[parent]
        if any(kid == target for kid, _ in chain[1:]):
            references.append(dict(key_store=scope_name, wrapping_chain=chain))
    return parents, references


def inspect(catalog, target, version, verify, disable=None):
    if not re.fullmatch("[0-9a-f]{32}", target) or not re.fullmatch(
        f"(?:{XWING}|{HQC})", version
    ):
        raise ValueError("invalid retirement target")
    root = catalog.parent
    scope = json.loads(catalog.read_bytes())
    if scope["format"] != "citadel-provider-inventory-v1" or not scope["applications"]:
        raise ValueError("expected a populated v1 catalog")
    references = []
    scanned = []
    names = set()
    with ExitStack() as stack:
        for app in scope["applications"]:
            name = app["name"]
            if not name or name in names:
                raise ValueError("missing or duplicate application name")
            names.add(name)
            inventory_path = root / app["inventory"]
            files = json.loads(inventory_path.read_bytes())
            dbroot = inventory_path.parent
            live = (dbroot / files["live"]).resolve(strict=True)
            if live != (root / app["live"]).resolve(strict=True):
                raise ValueError("live store differs from independent catalog: " + name)
            expected = resolve_items(root, app["retained"])
            actual = resolve_items(dbroot, [item["path"] for item in files["backups"]])
            if actual != expected or live in actual:
                raise ValueError("retained store coverage mismatch: " + name)
            keys = checked_json(root, app["keys"])
            chains = ancestry(keys)
            versions = {}
            snapshots = app["key_stores"]
            if not isinstance(snapshots, list) or not snapshots:
                raise ValueError("missing wrapping inventory")
            for i, snapshot in enumerate(snapshots):
                nodes, deps = wrapping_dependencies(
                    checked_json(root, snapshot), target, snapshot["path"], version
                )
                if i == 0:
                    versions = nodes
                    if any((row["id"], row["version"]) not in nodes for row in keys):
                        raise ValueError("current key version missing from export")
                    if set(chains) != {key for key, _ in versions}:
                        raise ValueError("live key inventory coverage mismatch")
                references.extend(dict(application=name, **ref) for ref in deps)
            bindings = checked_json(root, app["bindings"])
            if not isinstance(bindings, list):
                raise ValueError("invalid binding manifest")
            if "live_kek_bindings" in app:
                bindings = bindings + checked_json(root, app["live_kek_bindings"])
            for row in bindings:
                kid = row["key_id"]
                if kid not in chains or row["domain"] not in chains[kid]:
                    raise ValueError("unknown binding key or domain")
                if not re.fullmatch(XWING, row["version"]) or (
                    "hqc" in row and not re.fullmatch(HQC, row["hqc"]["version"])
                ):
                    raise ValueError("invalid binding version")
                if target in chains[kid] or version in (
                    row["version"],
                    row.get("hqc", {}).get("version"),
                ):
                    references.append(
                        dict(application=name, binding=kid, ancestry=chains[kid])
                    )

            archives = app["cold_key_archives"]
            if not isinstance(archives, list):
                raise ValueError("expected the catalog of cold KEK archives")
            for entry in archives:
                archive = checked_json(root, entry)

                def read_chunk(route, body):
                    blob = body["blob"]
                    frame = blob["protected_key"]
                    key = frame["key_id"]
                    if (key, frame["key_version"]) not in versions:
                        raise ValueError("missing recovery key version")
                    if target in chains[key] or version in (
                        blob["provider_version"],
                        blob["hqc_version"],
                    ):
                        references.append(
                            dict(
                                application=name,
                                key_archive=entry["path"],
                                recovery_key=key,
                            )
                        )
                    return verify(3, route.split("/")[-2], body)

                restored = json.loads(recover(archive, read_chunk))
                if target in (restored["id"], restored["parent_id"]) or any(
                    v.get("wrapping_key_id") == target
                    or version in (live_pins(v["secret_key_hex"]) or ())
                    for v in restored["versions"]
                ):
                    references.append(
                        dict(
                            application=name,
                            key_archive=entry["path"],
                            source_key=restored["id"],
                        )
                    )
                scanned.append(
                    dict(
                        application=name,
                        key_archive=entry["path"],
                        authenticated_chunks=len(archive["chunks"]),
                    )
                )

            def inspect_db(db, store):
                count = 0

                def visit(fmt, rid, payload):
                    nonlocal count
                    blob = payload["blob"]
                    frame = blob["protected_key"] if fmt >= 2 else blob
                    chain = chains[frame["key_id"]]
                    if (chain[0], frame["key_version"]) not in versions:
                        raise ValueError("record uses an unaccounted key version")
                    if target in chain or version in (
                        blob.get("provider_version"),
                        blob.get("hqc_version"),
                    ):
                        references.append(
                            dict(
                                application=name,
                                store=str(store),
                                record=rid,
                                ancestry=chain,
                                key_version=frame["key_version"],
                            )
                        )
                    verify(fmt, rid, payload)
                    count += 1

                scan(db, None, "", visit)
                scanned.append(
                    dict(
                        application=name, store=str(store), authenticated_records=count
                    )
                )

            db = stack.enter_context(
                closing(sqlite3.connect(live.as_uri() + "?mode=rw", uri=True))
            )
            db.execute("BEGIN IMMEDIATE")
            inspect_db(db, live)
            for entry in files["backups"]:
                path = (dbroot / entry["path"]).resolve(strict=True)
                if any(Path(str(path) + s).exists() for s in ("-wal", "-journal")):
                    raise ValueError("backup is not a standalone cold snapshot")
                with tempfile.TemporaryDirectory() as tmp:
                    frozen = Path(tmp) / "backup.db"
                    digest = hashlib.sha256()
                    with path.open("rb") as src, frozen.open("xb") as dst:
                        while chunk := src.read(1024 * 1024):
                            digest.update(chunk)
                            dst.write(chunk)
                    if digest.hexdigest() != entry["sha256"]:
                        raise ValueError("backup checksum mismatch")
                    with closing(
                        sqlite3.connect(frozen.as_uri() + "?mode=ro", uri=True)
                    ) as archive:
                        inspect_db(archive, path)
        if disable is not None and not references:
            disable()
    return dict(
        status="dependencies-found"
        if references
        else "no-references-in-declared-catalog",
        stores=scanned,
        dependencies=references,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("logical_key")
    parser.add_argument("provider_version")
    parser.add_argument(
        "--disable",
        nargs=3,
        metavar=("BINARY", "AUTHORITY", "WITNESS"),
        help="run guarded disable under the live locks only after a clear scan",
    )
    args = parser.parse_args()
    try:
        disable = None
        if args.disable:
            binary, authority, witness = args.disable

            def disable():
                subprocess.run(
                    [
                        binary,
                        "disable-guarded",
                        authority,
                        args.provider_version,
                        witness,
                    ],
                    check=True,
                )

        report = inspect(
            args.catalog,
            args.logical_key,
            args.provider_version,
            api_verifier(),
            disable,
        )
        if disable and not report["dependencies"]:
            report["status"] = "provider-disabled"
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error) as exc:
        print(json.dumps(dict(status="incomplete", error=str(exc))))
        raise SystemExit(2)
    print(json.dumps(report, indent=2))
    raise SystemExit(1 if report["dependencies"] else 0)
