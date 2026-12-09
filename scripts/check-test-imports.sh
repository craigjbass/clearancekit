#!/bin/bash
# The clearancekitTests target compiles the app and opfilter sources into
# itself and has no dependency on either product target. An import of a
# product module compiles only when a DerivedData folder already holds that
# module from an earlier build, so the fault passes locally and fails on a
# clean CI build.
set -euo pipefail

cd "$(dirname "$0")/.."

FORBIDDEN_IMPORT='^[[:space:]]*(@testable[[:space:]]+)?import[[:space:]]+(clearancekit|uk_craigbass_clearancekit_opfilter)([[:space:]]|$)'

if matches=$(grep -rnE "$FORBIDDEN_IMPORT" Tests --include='*.swift'); then
  echo "error: test files must not import a product module; the test target compiles those sources directly:" >&2
  echo "$matches" >&2
  exit 1
fi

echo "Test imports: no product module imports in Tests/."
