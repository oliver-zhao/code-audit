#!/usr/bin/env bash
set -euo pipefail
last_tag="$(git describe --tags --abbrev=0 2>/dev/null || echo "")"
range="${last_tag:+$last_tag..}HEAD"
git log --format='{"sha":"%h","subject":"%s"}' "$range"
