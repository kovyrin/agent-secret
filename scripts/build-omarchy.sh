#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/bundle-metadata.sh
# shellcheck disable=SC1091
source scripts/lib/bundle-metadata.sh
version=$(agent_secret_default_dev_version CHANGELOG.md)
if git describe --exact-match --tags --match "v${version%-dev}" --dirty 2>/dev/null | grep -Fxq "v${version%-dev}"; then
  version=${version%-dev}
fi
omarchy-approver/scripts/test
install -Dm755 omarchy-approver/build/agent-secret-approver bin/agent-secret-approver
digest=$(sha256sum bin/agent-secret-approver)
CGO_ENABLED=1 mise exec -- go build \
  -ldflags "-X github.com/kovyrin/agent-secret/internal/cli.approverSHA256=${digest%% *} -X github.com/kovyrin/agent-secret/internal/buildinfo.Version=$version" \
  -o bin/agent-secret ./cmd/agent-secret
