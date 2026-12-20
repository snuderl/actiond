#!/bin/bash
# Runs //tools/upstream_smoke against BuildBuddy with the developer's own
# credentials. The header comes from the `common --remote_header=` line in
# ~/.bazelrc through a Bazel credential helper (BUILDBUDDY_CREDENTIAL_HELPER)
# and reaches the binary only through environment variables: never argv,
# stdout or a file. UPSTREAM_SMOKE_HOST names the server the helper is asked
# about; pass the same host to the binary with --host=.
#
#   bazel build //tools/upstream_smoke
#   BUILDBUDDY_CREDENTIAL_HELPER=/path/to/helper tools/upstream_smoke/run.sh \
#     [--host=NAME] [--roots=embedded|system] [--execute]
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
helper=${BUILDBUDDY_CREDENTIAL_HELPER:?set BUILDBUDDY_CREDENTIAL_HELPER to a Bazel credential helper}
host=${UPSTREAM_SMOKE_HOST:-remote.buildbuddy.io}
bin=$repo/bazel-bin/tools/upstream_smoke/upstream_smoke

# The helper expects BUILDBUDDY_API_KEY as "header-name=header-value".
if [ -z "${BUILDBUDDY_API_KEY:-}" ]; then
  BUILDBUDDY_API_KEY=$(sed -n 's/^common --remote_header=//p' "$HOME/.bazelrc" | head -1)
fi
export BUILDBUDDY_API_KEY
helper_json=$(printf '{"uri":"https://%s"}\n' "$host" | "$helper")
unset BUILDBUDDY_API_KEY

eval "$(printf '%s' "$helper_json" | python3 -I -c '
import json, shlex, sys
h = json.load(sys.stdin)["headers"]
if len(h) != 1:
    sys.exit("helper returned %d headers" % len(h))
name, values = next(iter(h.items()))
print("export UPSTREAM_SMOKE_HEADER_NAME=%s" % shlex.quote(name))
print("export UPSTREAM_SMOKE_HEADER_VALUE=%s" % shlex.quote(values[0]))
')"
unset helper_json
exec "$bin" "$@"
