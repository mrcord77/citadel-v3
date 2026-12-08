#!/usr/bin/env bash
set -eu
test "$(uname -sm)" = "Linux x86_64" || { echo "requires x86-64 Linux" >&2; exit 1; }
# Use a new output directory. Fetch the implementation by immutable revision.
mkdir -- "$1"
dir=$(realpath "$1")
here=$(cd "$(dirname "$0")/.." && pwd)
rev=06567ccbad10580d78dd7863b15d23f41076d57f
git init -q "$dir/upstream"
git -C "$dir/upstream" fetch -q --depth=1 https://gitlab.com/pqc-hqc/hqc.git "$rev"
git -C "$dir/upstream" checkout -q --detach FETCH_HEAD
test "$(git -C "$dir/upstream" rev-parse HEAD)" = "$rev"
test -z "$(git -C "$dir/upstream" status --porcelain --ignored)"
src=$dir/upstream
cmake -S "$src" -B "$dir/build" -DCMAKE_BUILD_TYPE=Release -DHQC_ARCH=ref
cmake --build "$dir/build" --target hqc_1_ref -j4
incs=()
for path in src/common/hqc-1 src/common src/ref/hqc-1 src/ref lib/fips202; do incs+=("-I$src/$path"); done
cc -O2 -fPIC "${incs[@]}" -c "$here/hqc/bridge.c" -o "$dir/bridge.o"
ar rcs "$dir/libcitadel_hqc.a" "$dir/bridge.o"
export CGO_ENABLED=1 CGO_CFLAGS="-I$src/src/common/hqc-1"
export CGO_LDFLAGS="-L$dir -lcitadel_hqc -L$dir/build/src -lhqc_1_ref -L$dir/build/lib -lfips202"
cd "$here"
go build -tags hqc_v51 -o "$dir/citadel-kem" .
export CITADEL_HQC_KATS="$src/kats/ref/hqc-1/PQCkemKAT_32.rsp"
go test -v -tags hqc_v51 -count=1 ./...
