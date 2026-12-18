#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
omarchy-approver/scripts/test
install -Dm755 omarchy-approver/build/agent-secret-approver bin/agent-secret-approver
digest=$(sha256sum bin/agent-secret-approver)
CGO_ENABLED=1 mise exec -- go build \
  -ldflags "-X github.com/kovyrin/agent-secret/internal/cli.approverSHA256=${digest%% *}" \
  -o bin/agent-secret ./cmd/agent-secret
