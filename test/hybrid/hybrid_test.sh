#!/bin/bash
# Runs as a TestRunner action: on the upstream when it is up, on the primary
# otherwise. Needs bash, which the target requests explicitly.
set -euo pipefail
[[ -n "${BASH_VERSION:-}" ]]
echo "hybrid test ran under bash ${BASH_VERSION} salt=${HYBRID_SALT:-}"
