#!/usr/bin/env bash
set -euo pipefail

git fetch --tags

MARKETING_VERSION=$(grep -m1 'MARKETING_VERSION' clearancekit.xcodeproj/project.xcproj | grep -oE '[0-9]+\.[0-9]+')
SHORT_HASH=$(git rev-parse --short HEAD)

NEXT_INCREMENT=$(git tag --list "v${MARKETING_VERSION}.*" \
    | grep -v -- '-beta-' \
    | grep -E "^v${MARKETING_VERSION//./\\.}\.[0-9]+(-[0-9a-f]+)?$" \
    | sed -E "s/^v${MARKETING_VERSION//./\\.}\.([0-9]+).*/\1/" \
    | sort -n \
    | tail -1 \
    || true)

# The first release of a MARKETING_VERSION is patch 0 (v5.1.0); each later release adds 1.
if [ -z "$NEXT_INCREMENT" ]; then
    NEXT_INCREMENT=0
else
    NEXT_INCREMENT=$(( NEXT_INCREMENT + 1 ))
fi

TAG="v${MARKETING_VERSION}.${NEXT_INCREMENT}-${SHORT_HASH}"

git tag "$TAG"
git push origin "$TAG"

echo "$TAG"
