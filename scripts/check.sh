#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash -n install.sh
python3 scripts/installer-download-test.py
python3 scripts/installer-database-test.py
test -z "$(gofmt -l cmd internal)"
python3 -B scripts/verify-go-modules-test.py
python3 -B scripts/verify-go-modules.py
go vet ./...
go test -race -timeout=30m ./...
go build -trimpath -buildvcs=false -o bin/config-compat ./cmd/config-compat
go build -trimpath -buildvcs=false -o bin/config-repair ./cmd/config-repair
go build -trimpath -buildvcs=false -o bin/config-panel ./cmd/config-panel
go build -trimpath -buildvcs=false -o bin/config-probe-plan ./cmd/config-probe-plan
go build -trimpath -buildvcs=false -o bin/config-probe-worker ./cmd/config-probe-worker
python3 scripts/client-compat-test.py
python3 scripts/live-probe-test.py
python3 scripts/payload-quality-test.py
python3 scripts/minimal-health-test.py
python3 scripts/datacenter-ipv6-witness-test.py
python3 scripts/probe-one-slots-test.py
python3 scripts/egress-coverage-test.py

node scripts/source-status-test.mjs

node scripts/client-api-test.mjs

node scripts/client-poll-test.mjs
node scripts/datacenter-visibility-test.mjs
go build -trimpath -buildvcs=false -o bin/config-egress-worker ./cmd/config-egress-worker
python3 scripts/egress-test.py
python3 scripts/egress-delivery-test.py
python3 scripts/egress-live-throughput-test.py

python3 scripts/benchmark-test.py

python3 scripts/egress-country-test.py

python3 scripts/egress-health-test.py

python3 scripts/egress-country-provider-test.py
python3 scripts/egress-network-kddi-test.py
python3 scripts/egress-network-update-test.py
python3 scripts/egress-network-test.py

node scripts/auto-policy-test.mjs

node scripts/egress-rescan-test.mjs
node scripts/egress-stats-test.mjs
python3 scripts/test-egress-admission-recovery.py

python3 scripts/artifact-archive-test.py
python3 scripts/disk-growth-audit-test.py
