#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -x "./clouddock" ]]; then
  echo "[CloudDock] Building clouddock..."
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o clouddock ./cmd/clouddock
fi

echo "[CloudDock] Starting Backup Control Center on http://127.0.0.1:8090"
exec ./clouddock "$@"
