#!/usr/bin/env python3
"""Build and verify a signed Linux release candidate using an external trust key."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import uuid


def run(command, cwd=None, env=None):
    return subprocess.check_output(command, cwd=cwd, env=env, text=True).strip()


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def read_json_stream(value):
    decoder = json.JSONDecoder()
    values = []
    value = value.lstrip()
    while value:
        item, end = decoder.raw_decode(value)
        values.append(item)
        value = value[end:].lstrip()
    return values


def provider_build_info(binary, module):
    compiler = run(["go", "env", "GOVERSION"], module)
    info = run(["go", "version", "-m", str(binary)], module)
    if info.splitlines()[0] != f"{binary}: {compiler}":
        raise ValueError("Packaged Go provider and selected module compiler differ")
    return compiler, info


def build(args):
    if platform.system() != "Linux":
        raise ValueError("Build on Linux for the Linux software-provider candidate")
    repo = args.repo.resolve()
    output = args.output.resolve()
    key = args.signing_key.resolve()
    if output.is_relative_to(repo) or key.is_relative_to(repo) or key.is_relative_to(output):
        raise ValueError("Keep candidate output and the signing key outside the source checkout, and the key outside the candidate")
    if run(["git", "status", "--porcelain", "--untracked-files=all"], repo):
        raise ValueError("Commit candidate inputs before building")
    revision = run(["git", "rev-parse", "HEAD"], repo)
    if output.exists():
        raise ValueError("Choose a new output directory")
    if args.dependency_profile == "source-lock":
        build_from_sources(args, repo, revision, output, key, repo)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="citadel-profile-",dir=output.parent) as folder:
        prepared = Path(folder) / "prepared"
        tool = repo / "scripts/dependency_profiles.py"
        evidence = json.loads(run([sys.executable,str(tool),"prepare","--profile",args.dependency_profile,
                                   "--repo",str(repo),"--revision",revision,"--output",str(prepared)]))
        build_from_sources(args, repo, revision, output, key, prepared, evidence["receipt_sha256"])


def build_from_sources(args, repo, revision, output, key, rust_source, profile_hash=None):
    output.mkdir(parents=True)
    (output / "bin").mkdir()
    environment = os.environ.copy()
    target = args.target.resolve()
    environment["CARGO_TARGET_DIR"] = str(target)
    rust_command = ["cargo", "build", "--locked", "--release", "-p", "citadel-api", "-p", "citadel-cli", "-p", "citadel-keystore", "--bin", "citadel-api", "--bin", "citadel", "--bin", "citadel-rekey-artifact", "--bin", "hash-apikey"]
    subprocess.run(rust_command, cwd=rust_source, env=environment, check=True)
    for name in ("citadel-api", "citadel", "citadel-rekey-artifact", "hash-apikey"):
        shutil.copy2(target / "release" / name, output / "bin" / name)
    go_command = ["go", "build", "-mod=readonly", "-trimpath", "-o", str(output / "bin/citadel-kem"), "."]
    subprocess.run(go_command, cwd=repo / "citadel-kem", check=True)
    subprocess.run(["git", "archive", "--format=tar", "--output", str(output / "source.tar"), revision], cwd=repo, check=True)
    (output / "tools").mkdir()
    for relative in ("scripts/release/candidate.py", "scripts/release/rehearse.py", "scripts/release/README.md", "scripts/offline_master_rekey.py", "scripts/device_root_provider.py"):
        shutil.copy2(repo / relative, output / "tools" / Path(relative).name)
    metadata = json.loads(run(["cargo", "metadata", "--locked", "--format-version", "1"], rust_source, environment))
    modules = read_json_stream(run(["go", "list", "-mod=readonly", "-m", "-json", "all"], repo / "citadel-kem"))
    go_graph = run(["go", "mod", "graph"], repo / "citadel-kem")
    write_json(output / "cargo-metadata.json", metadata)
    write_json(output / "go-modules.json", modules)
    (output / "go-module-graph.txt").write_text(go_graph + "\n")
    (output / "cargo-default-tree.txt").write_text(run(["cargo", "tree", "--locked", "-e", "normal,build", "-p", "citadel-api", "-p", "citadel-cli", "-p", "citadel-keystore"], rust_source, environment) + "\n")
    go_compiler, binary_info = provider_build_info(output / "bin/citadel-kem", repo / "citadel-kem")
    (output / "go-binary-modules.txt").write_text(binary_info + "\n")
    created = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    packages = []
    rust_ids = {}
    for index, package in enumerate(metadata["packages"]):
        rust_ids[package["id"]] = f"SPDXRef-Rust-{index}"
        packages.append({"SPDXID": f"SPDXRef-Rust-{index}", "name": package["name"],
                         "versionInfo": package["version"], "downloadLocation": package["source"] or "NOASSERTION",
                         "filesAnalyzed": False, "licenseConcluded": "NOASSERTION",
                         "licenseDeclared": package["license"] or "NOASSERTION",
                         "copyrightText": "NOASSERTION"})
    for index, module in enumerate(modules):
        packages.append({"SPDXID": f"SPDXRef-Go-{index}", "name": module["Path"],
                         "versionInfo": module.get("Version", revision), "downloadLocation": "NOASSERTION",
                         "filesAnalyzed": False, "licenseConcluded": "NOASSERTION",
                         "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION"})
    described = [rust_ids[member] for member in metadata["workspace_members"]]
    described.extend(f"SPDXRef-Go-{index}" for index, module in enumerate(modules) if module.get("Main"))
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": identifier}
                     for identifier in described]
    for node in metadata["resolve"]["nodes"]:
        relationships.extend({"spdxElementId": rust_ids[node["id"]], "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": rust_ids[dependency]}
                             for dependency in node["dependencies"])
    go_ids = {module["Path"] + ("@" + module["Version"] if "Version" in module else ""): f"SPDXRef-Go-{index}"
              for index, module in enumerate(modules)}
    for line in go_graph.splitlines():
        parent, dependency = line.split()
        if parent in go_ids and dependency in go_ids:
            relationships.append({"spdxElementId": go_ids[parent], "relationshipType": "DEPENDS_ON",
                                  "relatedSpdxElement": go_ids[dependency]})
    write_json(output / "sbom.spdx.json", {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Citadel Linux candidate resolved dependency inventory",
        "documentNamespace": f"https://github.com/mrcord77/citadel-v3/sbom/{uuid.uuid4()}",
        "creationInfo": {"created": created, "creators": ["Tool: citadel-candidate.py"]},
        "comment": "Includes the full resolved Cargo workspace graph, including development and optional dependencies. Go modules describe the default software service. This inventory does not assert every listed package is linked into every binary.",
        "documentDescribes": described, "packages": packages, "relationships": relationships})
    if run(["git", "status", "--porcelain", "--untracked-files=all"], repo) or run(["git", "rev-parse", "HEAD"], repo) != revision:
        raise ValueError("Source checkout changed during the build; discard this unsigned candidate")
    if profile_hash:
        verified_profile = json.loads(run([sys.executable,str(repo/"scripts/dependency_profiles.py"),"verify",
                                           "--source",str(rust_source),"--receipt-sha256",profile_hash]))
        if verified_profile["profile"] != args.dependency_profile:
            raise ValueError("Prepared dependency profile differs")
        shutil.copy2(rust_source/"profile-receipt.json",output/"dependency-profile.json")
    commands = [rust_command, go_command]
    write_json(output / "provenance.json", {
        "schema": "citadel-local-candidate-v1", "source_commit": revision,
        "source_repository": "https://github.com/mrcord77/citadel-v3",
        "created": created, "builder": "local operator", "platform": platform.platform(),
        "rustc": run(["rustc", "-Vv"]), "cargo": run(["cargo", "-V"]),
        "go": run(["go", "version"], repo / "citadel-kem"), "provider_compiler": go_compiler, "openssl": run(["openssl", "version"]),
        "go_environment": json.loads(run(["go", "env", "-json", "GOOS", "GOARCH", "CGO_ENABLED", "GOFLAGS", "GOTOOLCHAIN"], repo / "citadel-kem")),
        "rust_environment": {name: environment.get(name, "") for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET")},
        "commands": commands, "features": "default Rust workspace; default Go software provider",
        "dependency_profile": args.dependency_profile, "dependency_profile_receipt_sha256": profile_hash,
        "cargo_lock_sha256": digest(rust_source / "Cargo.lock"),
        "go_sum_sha256": digest(repo / "citadel-kem/go.sum"),
        "assurance": "Operator-signed local build record. No hosted builder or reproducible-build claim."})
    manifest = {str(path.relative_to(output)): digest(path) for path in sorted(output.rglob("*")) if path.is_file()}
    write_json(output / "manifest.json", {"schema": "citadel-manifest-v2", "files": manifest})
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key),
                    "-in", str(output / "manifest.json"), "-out", str(output / "manifest.sig")], check=True)
    print(json.dumps({"candidate": str(output), "source_commit": revision, "files": len(manifest)}))


def signer_status(public_key, policy_file, directory):
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(public_key),
                                   "-outform", "DER", "-pubout"])
    fingerprint = hashlib.sha256(der).hexdigest()
    if policy_file is None:
        return fingerprint, "unchecked"
    path = policy_file.resolve()
    if path.is_relative_to(directory):
        raise ValueError("Load the signer policy from independently controlled storage")
    policy = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict) or policy.get("schema") != "citadel-release-revocations-v1":
        raise ValueError("Unsupported release signer policy")
    revoked = policy.get("revoked_spki_sha256")
    if not isinstance(revoked, list) or any(not isinstance(item, str) or
            not re.fullmatch("[0-9a-f]{64}", item) for item in revoked):
        raise ValueError("Invalid revoked signer list")
    expires = policy.get("expires_utc")
    if not isinstance(expires, str):
        raise ValueError("Missing signer policy expiry")
    deadline = datetime.datetime.fromisoformat(expires.replace("Z", "+00:00"))
    if deadline.tzinfo is None or deadline <= datetime.datetime.now(datetime.timezone.utc):
        raise ValueError("Expired or ambiguous signer policy")
    if fingerprint in revoked:
        raise ValueError("Release signer has been revoked")
    return fingerprint, "checked"


def verify(args):
    directory = args.candidate.resolve()
    spki, revocation = signer_status(args.public_key.resolve(), args.signer_policy, directory)
    subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(args.public_key.resolve()),
                    "-in", str(directory / "manifest.json"), "-sigfile", str(directory / "manifest.sig")], check=True)
    manifest = json.loads((directory / "manifest.json").read_text())
    if manifest["schema"] not in {"citadel-manifest-v1", "citadel-manifest-v2"}:
        raise ValueError("Unsupported manifest schema")
    expected = manifest["files"]
    required = {"source.tar", "provenance.json", "sbom.spdx.json", "bin/citadel", "bin/citadel-api", "bin/citadel-kem", "bin/citadel-rekey-artifact", "tools/candidate.py", "tools/offline_master_rekey.py"}
    if manifest["schema"] == "citadel-manifest-v2":
        required.update({"bin/hash-apikey", "tools/device_root_provider.py"})
    if not isinstance(expected, dict) or not required.issubset(expected):
        raise ValueError("Manifest lacks required candidate files")
    actual = set()
    for path in directory.rglob("*"):
        if path.is_symlink():
            raise ValueError("Candidate contains a symbolic link")
        if path.is_file():
            actual.add(path.relative_to(directory).as_posix())
    if actual != set(expected) | {"manifest.json", "manifest.sig"}:
        raise ValueError("Candidate file inventory differs from signed manifest")
    for name, checksum in expected.items():
        path = directory / name
        if not path.resolve().is_relative_to(directory) or digest(path) != checksum:
            raise ValueError(f"File checksum or path failed for {name}")
    provenance = json.loads((directory / "provenance.json").read_text())
    if provenance["source_commit"] != args.source_commit:
        raise ValueError("Candidate source commit differs from the independently expected commit")
    profile = provenance.get("dependency_profile", "source-lock")
    if args.expected_dependency_profile and profile != args.expected_dependency_profile:
        raise ValueError("Candidate dependency profile differs from independently expected profile")
    if profile == "software-patched":
        name = "dependency-profile.json"
        if name not in expected or provenance.get("dependency_profile_receipt_sha256") != expected[name]:
            raise ValueError("Missing or inconsistent signed dependency profile receipt")
        receipt = json.loads((directory/name).read_text())
        if (receipt["source_revision"],receipt["profile"],receipt["lock_sha256"]) != (args.source_commit,profile,provenance["cargo_lock_sha256"]):
            raise ValueError("Signed dependency profile is inconsistent with build provenance")
    elif profile != "source-lock" or "dependency-profile.json" in expected:
        raise ValueError("Unsupported or inconsistent release profile")
    print(json.dumps({"verified": True, "source_commit": args.source_commit,
                      "dependency_profile":profile, "files": len(expected), "signer_revocation": revocation, "signer_spki_sha256": spki,
                      "public_key_sha256": digest(args.public_key.resolve())}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser("build")
    builder.add_argument("--repo", type=Path, required=True)
    builder.add_argument("--output", type=Path, required=True)
    builder.add_argument("--target", type=Path, required=True)
    builder.add_argument("--signing-key", type=Path, required=True)
    builder.add_argument("--dependency-profile",choices=["source-lock","software-patched"],default="source-lock")
    verifier = commands.add_parser("verify")
    verifier.add_argument("--candidate", type=Path, required=True)
    verifier.add_argument("--public-key", type=Path, required=True)
    verifier.add_argument("--source-commit", required=True)
    verifier.add_argument("--expected-dependency-profile", choices=["source-lock","software-patched"])
    verifier.add_argument("--signer-policy", type=Path, help="independently installed, expiring signer revocation list")
    args = parser.parse_args()
    if args.command == "build":
        build(args)
    else:
        verify(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, subprocess.CalledProcessError, OSError) as error:
        print(f"Candidate check failed: {error}", file=sys.stderr)
        sys.exit(1)
