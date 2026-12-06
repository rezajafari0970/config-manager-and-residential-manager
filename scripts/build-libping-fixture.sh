#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
source_tree="${XRAY_CORE_SOURCE:?set XRAY_CORE_SOURCE to the pinned Xray checkout}"
test "$(git -C "$source_tree" rev-parse HEAD)" = a4a3dff5b20c2faae567b742c172c7b95e75c083
mkdir -p "$root/.local"
cd "$source_tree"
python3 -B "$root/scripts/verify-go-modules.py"
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o "$root/.local/libping-fixture" "$root/scripts/testdata/libping-fixture.go"
