#!/usr/bin/env bash
# Explicit coordinator replay; no CI edits, downloads, listeners or deployment.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:?Usage: bash scripts/security/replay_native_import_process.sh NEW_OUTPUT_DIRECTORY}
if [[ -e "$out" ]]; then
  echo "Refusing existing output: $out" >&2
  exit 2
fi
mkdir -p "$out"
out=$(cd "$out" && pwd)
python=${CITADEL_TEST_PYTHON:-python3}
git rev-parse HEAD > "$out/revision.txt"
git diff --binary HEAD > "$out/source.patch"
git status --short > "$out/status.txt"
df -h . > "$out/storage.txt"
# Reuse coordinator CARGO_HOME/CARGO_TARGET_DIR and its exact selected feature
# profile. Extra cargo flags may be supplied after the output argument.
shift
set +e
cargo test --offline -p citadel-api --bin citadel-api native_import_process_worker \
  --no-run --message-format=json "$@" > "$out/build.jsonl" 2> "$out/build.stderr"
build_status=$?
set -e
printf '%s\n' "$build_status" > "$out/build.exit"
if [[ "$build_status" != 0 ]]; then exit "$build_status"; fi
binary=$("$python" - "$out/build.jsonl" <<'PY'
import json, sys
artifacts = []
for line in open(sys.argv[1], encoding="utf8"):
    value = json.loads(line)
    if (value.get("reason") == "compiler-artifact" and value.get("executable")
            and value["target"]["name"] == "citadel-api" and value["profile"]["test"]):
        artifacts.append(value["executable"])
assert len(artifacts) == 1, artifacts
print(artifacts[0])
PY
)
cargo build -p citadel-cli --bin citadel "$@"
cli_dir=$(cargo metadata --locked --no-deps --format-version 1 | "$python" -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
set +e
"$python" scripts/security/native_import_process_rehearsal.py \
  --cli "$cli_dir/debug/citadel" --test-binary "$binary" --out "$out/rehearsal" > "$out/replay.stdout" 2> "$out/replay.stderr"
replay_status=$?
set -e
printf '%s\n' "$replay_status" > "$out/replay.exit"
exit "$replay_status"
