#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_workspace="${repo_root}/test"

usage() {
  cat >&2 <<'EOF'
usage: tools/e2e.sh <build|vm|all>

Modes:
  build   Run repository build/test checks and build the stress action tools.
  vm      Start the host actiond VM and run test/ via Bazel remote execution.
  all     Run build plus the host-appropriate e2e mode when configured.

Environment:
  ACTIOND_E2E_PORT=8980
  ACTIOND_E2E_HOST=127.0.0.1
  ACTIOND_VM_MEMORY_MIB=1024
  ACTIOND_VM_CPUS=4
  ACTIOND_VM_SCHEDULER=on
  ACTIOND_VM_CAS_IMAGE=/path/to/cas.ext4
  ACTIOND_VM_CAS_IMAGE_SIZE_MIB=8192
  ACTIOND_E2E_BARE_COUNT=160
  ACTIOND_E2E_SOURCE_DIRS=8
  ACTIOND_E2E_SOURCE_FILES_PER_DIR=32
  ACTIOND_E2E_NESTED_GROUPS=8
  ACTIOND_E2E_NESTED_FILES_PER_GROUP=96
  ACTIOND_E2E_JOBS=8
  ACTIOND_REPO_BAZEL_FLAGS="--config=remote"
  ACTIOND_E2E_REMOTE_GRPC_LOG=/path/to/remote_grpc.log
  ACTIOND_E2E_ACTIONDFS_STATS_PATH=/path/to/actiondfs_stats.txt
  ACTIOND_E2E_UPSTREAM_ECHO=1   (0 skips the upstream tunnel echo check)
  ACTIOND_E2E_UPSTREAM_CACHE=1  (0 skips the upstream cache read-through scenarios)
  ACTIOND_E2E_HYBRID=1          (0 skips the hybrid execution scenarios)
  ACTIOND_E2E_EVICTION=1        (0 skips the CAS eviction scenarios)
  ACTIOND_E2E_UPSTREAM_PORT=<ACTIOND_E2E_PORT + 1>
EOF
}

e2e_host="${ACTIOND_E2E_HOST:-127.0.0.1}"
e2e_port="${ACTIOND_E2E_PORT:-8980}"
endpoint="${e2e_host}:${e2e_port}"
e2e_server_pid=""
upstream_server_pid=""
upstream_echo_pid=""
e2e_root=""
e2e_log=""
e2e_log_label="actiond log"
last_e2e_root=""
repo_bazel_flags=()
if [[ -n "${ACTIOND_REPO_BAZEL_FLAGS:-}" ]]; then
  read -r -a repo_bazel_flags <<<"${ACTIOND_REPO_BAZEL_FLAGS}"
fi

cleanup_e2e_server() {
  local status="${1:-$?}"
  if [[ "${status}" -ne 0 && -n "${ACTIOND_E2E_ACTIONDFS_STATS_PATH:-}" ]]; then
    sleep 1.1
  fi
  if [[ "${status}" -ne 0 && -n "${e2e_log}" && -f "${e2e_log}" ]]; then
    echo "----- ${e2e_log_label} (${e2e_log}) -----" >&2
    tail -200 "${e2e_log}" >&2 || true
  fi
  if [[ "${status}" -ne 0 && -n "${ACTIOND_E2E_ACTIONDFS_STATS_PATH:-}" && -f "${ACTIOND_E2E_ACTIONDFS_STATS_PATH}" ]]; then
    echo "----- actiondfs stats (${ACTIOND_E2E_ACTIONDFS_STATS_PATH}) -----" >&2
    tail -200 "${ACTIOND_E2E_ACTIONDFS_STATS_PATH}" >&2 || true
  fi
  if [[ -n "${e2e_server_pid}" ]]; then
    kill "${e2e_server_pid}" >/dev/null 2>&1 || true
    wait "${e2e_server_pid}" >/dev/null 2>&1 || true
  fi
  stop_upstream_server
  if [[ -n "${upstream_echo_pid}" ]]; then
    kill "${upstream_echo_pid}" >/dev/null 2>&1 || true
    wait "${upstream_echo_pid}" >/dev/null 2>&1 || true
  fi
  upstream_echo_pid=""
  if [[ -n "${e2e_root}" ]]; then
    if [[ "${ACTIOND_E2E_KEEP_TMP:-0}" == "1" ]]; then
      echo "kept e2e root: ${e2e_root}" >&2
      last_e2e_root="${e2e_root}"
    else
      rm -rf "${e2e_root}"
      last_e2e_root=""
    fi
  fi
  e2e_server_pid=""
  e2e_root=""
  e2e_log=""
}

run_bazel() {
  local command="$1"
  shift
  (cd "${repo_root}" && bazel "${command}" "${repo_bazel_flags[@]}" "$@")
}

bazel_output() {
  local label="$1"
  run_bazel cquery --output=files "${label}" | tail -n 1
}

tool_label_for_arch() {
  case "$1" in
    aarch64) echo "//tools:e2e_action_tool_linux_aarch64" ;;
    x86_64) echo "//tools:e2e_action_tool_linux_x86_64" ;;
    *) echo "unsupported architecture: $1" >&2; exit 1 ;;
  esac
}

prepare_stress_workspace() {
  local arch="$1"
  local label
  label="$(tool_label_for_arch "${arch}")"

  run_bazel build "${label}"
  mkdir -p "${test_workspace}/tool"
  # -f: the copy of a Bazel output is read-only, so a rerun must replace it.
  cp -f "$(bazel_output "${label}")" "${test_workspace}/tool/action-tool"
  chmod +x "${test_workspace}/tool/action-tool"
  "${test_workspace}/tools/generate_inputs.sh"
}

wait_for_port() {
  local host="$1"
  local port="$2"
  local timeout="${3:-30}"
  local start
  start="$(date +%s)"

  while true; do
    if (echo >"/dev/tcp/${host}/${port}") >/dev/null 2>&1; then
      return 0
    fi
    if [[ -n "${e2e_server_pid}" ]] && ! kill -0 "${e2e_server_pid}" >/dev/null 2>&1; then
      echo "${e2e_log_label} exited before ${host}:${port} became ready" >&2
      return 1
    fi
    if (( "$(date +%s)" - start >= timeout )); then
      echo "timed out waiting for ${host}:${port}" >&2
      return 1
    fi
    sleep 0.2
  done
}

# Local TCP echo server standing in for the upstream: each connection gets its
# bytes back, and EOF from the client closes it. Prints the port to $1.
start_upstream_echo_server() {
  local port_file="$1"
  python3 -c '
import os, socket, sys, threading
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen(16)
with open(sys.argv[1] + ".tmp", "w") as f:
    f.write(str(listener.getsockname()[1]))
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
def echo(conn):
    with conn:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
while True:
    conn, _ = listener.accept()
    threading.Thread(target=echo, args=(conn,), daemon=True).start()
' "${port_file}" &
  upstream_echo_pid="$!"
  local waited=0
  while [[ ! -s "${port_file}" ]]; do
    if (( waited >= 100 )); then
      echo "upstream echo server did not start" >&2
      return 1
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
}

# Waits for the host's --upstream-echo-check result: guest bytes went through
# the vsock tunnel to the echo server and came back unchanged.
wait_for_upstream_echo_check() {
  local timeout="${1:-150}"
  local start
  start="$(date +%s)"
  while true; do
    if grep -q 'upstream tunnel echo check ok' "${e2e_log}"; then
      echo "upstream tunnel echo check ok"
      return 0
    fi
    if grep -q 'upstream tunnel echo check failed' "${e2e_log}"; then
      echo "upstream tunnel echo check failed" >&2
      return 1
    fi
    if (( "$(date +%s)" - start >= timeout )); then
      echo "timed out waiting for the upstream tunnel echo check" >&2
      return 1
    fi
    sleep 0.5
  done
}

run_stress_workspace() {
  local -a remote_grpc_log_flags=()
  local timeout_log="${e2e_root}/deadline-regression.log"
  if [[ -n "${ACTIOND_E2E_REMOTE_GRPC_LOG:-}" ]]; then
    remote_grpc_log_flags+=(--remote_grpc_log="${ACTIOND_E2E_REMOTE_GRPC_LOG}")
  fi

  local -a remote_common_flags=(
    --bes_backend=
    --bes_upload_mode=nowait_for_upload_complete
    --remote_executor="grpc://${endpoint}"
    --remote_cache="grpc://${endpoint}"
    --remote_default_exec_properties=libc=glibc2.35
    --noremote_accept_cached
    --remote_local_fallback=false
    --remote_upload_local_results=false
    --remote_download_outputs=toplevel
    "${remote_grpc_log_flags[@]}"
    --disk_cache=
    --jobs="${ACTIOND_E2E_JOBS:-8}"
    --spawn_strategy=remote
    --genrule_strategy=remote
  )
  local -a remote_build_flags=(
    "${remote_common_flags[@]}"
    --remote_default_exec_properties=limits.memory.bytes=536870912
    --remote_default_exec_properties=limits.cpu.cores=2
    --remote_default_exec_properties=limits.pids.max=128
  )

  (
    cd "${test_workspace}"
    bazel clean --expunge >/dev/null
    bazel build "${ACTIOND_E2E_TARGET:-//:stress_all}" "${remote_build_flags[@]}"
    bazel build //:pids_one_regression "${remote_common_flags[@]}" \
      --remote_default_exec_properties=limits.pids.max=1

    local timeout_started
    timeout_started="$(date +%s)"
    if bazel build //:timeout_regression "${remote_common_flags[@]}" --remote_retries=0 >"${timeout_log}" 2>&1; then
      echo "deadline regression unexpectedly completed its detached sleeping action" >&2
      return 1
    fi
    if (( "$(date +%s)" - timeout_started > 15 )); then
      echo "deadline regression did not terminate the detached action promptly" >&2
      return 1
    fi
    if ! grep -q 'ExecutionDeadlineExceeded' "${e2e_log}"; then
      echo "deadline regression did not report ExecutionDeadlineExceeded" >&2
      tail -100 "${timeout_log}" >&2
      return 1
    fi
    if ! grep -q 'terminated action namespace init pid=' "${e2e_log}"; then
      echo "deadline regression did not confirm terminating the detached namespace init" >&2
      tail -100 "${timeout_log}" >&2
      return 1
    fi

    bazel build //:timeout_recovery "${remote_build_flags[@]}"
  )
}

stop_upstream_server() {
  if [[ -n "${upstream_server_pid}" ]]; then
    kill "${upstream_server_pid}" >/dev/null 2>&1 || true
    wait "${upstream_server_pid}" >/dev/null 2>&1 || true
  fi
  upstream_server_pid=""
}

wait_for_log() {
  local log="$1"
  local pattern="$2"
  local timeout="${3:-120}"
  local start
  start="$(date +%s)"
  while ! grep -q "${pattern}" "${log}" 2>/dev/null; do
    if (( "$(date +%s)" - start >= timeout )); then
      echo "timed out waiting for '${pattern}' in ${log}" >&2
      return 1
    fi
    sleep 0.5
  done
}

# Count of one process kind ("remote cache hit", "remote", "internal") in the
# last "INFO: N processes: ..." summary of the Bazel output in $1.
process_count() {
  local log="$1"
  local kind="$2"
  local line count
  line="$(grep -E '^INFO: [0-9]+ process(es)?:' "${log}" | tail -n 1 || true)"
  count="$(grep -oE "[0-9]+ ${kind}(,|\.|$)" <<<"${line}" | grep -oE '^[0-9]+' || true)"
  echo "${count:-0}"
}

# The guest logs its upstream counters ("guest upstream get_action_result=N/F
# ...", calls/failures) every 10 s while they change. Prints the latest line
# once it differs from $2, waiting up to 30 s.
upstream_stats_after() {
  local log="$1"
  local previous="$2"
  local start line
  start="$(date +%s)"
  while true; do
    line="$(grep -oE 'guest upstream get_action_result=.*' "${log}" | tail -n 1 || true)"
    if [[ -n "${line}" && "${line}" != "${previous}" ]]; then
      echo "${line}"
      return 0
    fi
    if (( "$(date +%s)" - start >= 30 )); then
      echo "${line}"
      return 0
    fi
    sleep 1
  done
}

# Calls (before the slash) for one method, or bytes_received, from a stats line.
upstream_stat() {
  local line="$1"
  local key="$2"
  local value
  value="$(grep -oE " ${key}=[0-9]+" <<<" ${line}" | grep -oE '[0-9]+$' || true)"
  echo "${value:-0}"
}

# Hybrid task 2.6: a second actiond VM stands in for the upstream cache. The
# primary VM reads through to it over the real egress tunnel with the real
# gRPC client (plaintext h2c, --upstream-tls=off).
run_upstream_cache_e2e() {
  local server="$1"
  local upstream_port="${ACTIOND_E2E_UPSTREAM_PORT:-$((e2e_port + 1))}"
  local upstream_endpoint="${e2e_host}:${upstream_port}"
  local root upstream_log primary_log
  root="$(mktemp -d "${TMPDIR:-/tmp}/actiond-upstream-e2e.XXXXXX")"
  upstream_log="${root}/upstream-vm.log"
  primary_log="${root}/primary-vm.log"
  e2e_root="${root}"
  trap 'cleanup_e2e_server $?' EXIT

  # Producers whose outputs only the upstream will hold, consumers of those
  # outputs, and a fresh target for the offline check.
  local -a producers=(//:shared_generated_tree //:generated_file_set)
  local -a consumers=(//:generated_tree_reuse_01 //:generated_files_01)
  local offline_target="//:nested_files_01"
  local -a common_flags=(
    --bes_backend=
    --remote_default_exec_properties=libc=glibc2.35
    --remote_local_fallback=false
    --remote_upload_local_results=false
    --remote_download_minimal
    --disk_cache=
    --jobs="${ACTIOND_E2E_JOBS:-8}"
    --spawn_strategy=remote
    --genrule_strategy=remote
  )
  local -a via_upstream=(--remote_executor="grpc://${upstream_endpoint}" --remote_cache="grpc://${upstream_endpoint}" "${common_flags[@]}")
  local -a via_primary=(--remote_executor="grpc://${endpoint}" --remote_cache="grpc://${endpoint}" "${common_flags[@]}")

  echo "upstream cache e2e: starting the stand-in upstream VM on ${upstream_endpoint}"
  "${server}" serve-vm --listen="${upstream_endpoint}" --root="${root}/upstream" \
    --cas-image-size-mib=4096 --memory-mib="${ACTIOND_VM_MEMORY_MIB:-1024}" --cpus=2 \
    >"${upstream_log}" 2>&1 &
  upstream_server_pid="$!"
  e2e_log="${upstream_log}"
  e2e_log_label="upstream VM log"
  wait_for_port "${e2e_host}" "${upstream_port}" 180

  # (a) Populate the upstream by building against it directly.
  local a_log="${root}/a-populate.log"
  (cd "${test_workspace}" && bazel clean && bazel build "${producers[@]}" "${via_upstream[@]}") >"${a_log}" 2>&1 || {
    tail -50 "${a_log}" >&2
    return 1
  }
  local executed_a
  executed_a="$(process_count "${a_log}" remote)"
  echo "upstream cache e2e (a): upstream executed ${executed_a} actions"
  if (( executed_a < 2 )); then
    echo "(a) expected the upstream to execute the producer actions" >&2
    return 1
  fi

  echo "upstream cache e2e: starting the primary VM on ${endpoint} with --upstream=${upstream_endpoint} --upstream-tls=off"
  local -a primary_args=(
    --listen="${endpoint}"
    --root="${root}/primary"
    --cas-image-size-mib=4096
    --memory-mib="${ACTIOND_VM_MEMORY_MIB:-1024}"
    --cpus="${ACTIOND_VM_CPUS:-4}"
    --upstream="${upstream_endpoint}"
    --upstream-tls=off
  )
  if [[ -n "${ACTIOND_VM_SCHEDULER:-}" ]]; then
    primary_args+=(--scheduler="${ACTIOND_VM_SCHEDULER}")
  fi
  "${server}" serve-vm "${primary_args[@]}" >"${primary_log}" 2>&1 &
  e2e_server_pid="$!"
  e2e_log="${primary_log}"
  e2e_log_label="primary VM log"
  wait_for_port "${e2e_host}" "${e2e_port}" 180
  wait_for_log "${primary_log}" 'guest upstream ready for' 120

  # (b) Fresh primary, fresh Bazel state: every action is an upstream cache
  # hit served by the primary; nothing executes.
  local b_log="${root}/b-cache-hits.log"
  (cd "${test_workspace}" && bazel clean && bazel build "${producers[@]}" "${via_primary[@]}") >"${b_log}" 2>&1 || {
    tail -50 "${b_log}" >&2
    return 1
  }
  local hits_b executed_b stats_b
  hits_b="$(process_count "${b_log}" "remote cache hit")"
  executed_b="$(process_count "${b_log}" remote)"
  stats_b="$(upstream_stats_after "${primary_log}" "")"
  echo "upstream cache e2e (b): ${hits_b} remote cache hits, ${executed_b} executed; ${stats_b}"
  if (( executed_b != 0 || hits_b < executed_a )); then
    echo "(b) expected only upstream cache hits through the primary" >&2
    return 1
  fi
  local lookups_b
  lookups_b="$(upstream_stat "${stats_b}" get_action_result)"
  if (( lookups_b < hits_b )); then
    echo "(b) the primary did not look the hits up upstream" >&2
    return 1
  fi

  # (c) Consumers of outputs that exist only upstream: the primary pre-fetches
  # them and executes the consumers itself.
  local c_log="${root}/c-prefetch.log"
  (cd "${test_workspace}" && bazel build "${consumers[@]}" "${via_primary[@]}") >"${c_log}" 2>&1 || {
    tail -50 "${c_log}" >&2
    return 1
  }
  local executed_c stats_c blob_reads_b blob_reads_c bytes_b bytes_c writes_c
  executed_c="$(process_count "${c_log}" remote)"
  stats_c="$(upstream_stats_after "${primary_log}" "${stats_b}")"
  blob_reads_b=$(( $(upstream_stat "${stats_b}" batch_read_blobs) + $(upstream_stat "${stats_b}" read_blob) ))
  blob_reads_c=$(( $(upstream_stat "${stats_c}" batch_read_blobs) + $(upstream_stat "${stats_c}" read_blob) ))
  bytes_b="$(upstream_stat "${stats_b}" bytes_received)"
  bytes_c="$(upstream_stat "${stats_c}" bytes_received)"
  writes_c=$(( $(upstream_stat "${stats_c}" batch_update_blobs) + $(upstream_stat "${stats_c}" write_blob) + $(upstream_stat "${stats_c}" execute) ))
  echo "upstream cache e2e (c): primary executed ${executed_c} actions; ${stats_c}"
  if (( executed_c < ${#consumers[@]} )); then
    echo "(c) expected the primary to execute the consumer actions" >&2
    return 1
  fi
  if (( blob_reads_c <= blob_reads_b || bytes_c <= bytes_b )); then
    echo "(c) expected the primary to fetch the consumers' inputs from the upstream" >&2
    return 1
  fi
  if (( writes_c != 0 )); then
    echo "(c) the primary wrote to or executed on the upstream" >&2
    return 1
  fi

  # (d) Upstream gone: the primary still builds, locally and promptly.
  stop_upstream_server
  local d_log="${root}/d-offline.log"
  local budget="${ACTIOND_E2E_OFFLINE_BUDGET_S:-120}"
  local d_started d_elapsed
  d_started="$(date +%s)"
  (cd "${test_workspace}" && bazel build "${offline_target}" "${via_primary[@]}") >"${d_log}" 2>&1 || {
    tail -50 "${d_log}" >&2
    return 1
  }
  d_elapsed=$(( $(date +%s) - d_started ))
  local executed_d
  executed_d="$(process_count "${d_log}" remote)"
  echo "upstream cache e2e (d): upstream stopped; primary executed ${executed_d} actions in ${d_elapsed}s"
  if (( executed_d < 1 )); then
    echo "(d) expected the primary to execute ${offline_target} locally" >&2
    return 1
  fi
  if (( d_elapsed > budget )); then
    echo "(d) the build without the upstream took ${d_elapsed}s (budget ${budget}s)" >&2
    return 1
  fi

  cleanup_e2e_server 0
  trap - EXIT
}

# --- Hybrid execution scenarios -------------------------------------------
# A primary VM with --scheduler=on and --upstream pointing at a second actiond
# VM (plaintext) runs test/hybrid targets. Every check reads Bazel's output and
# the guests' counters from their --actiondfs-stats-path snapshots.

hybrid_root=""
hybrid_server=""
hybrid_upstream_port=""
hybrid_salt=""
hybrid_policy="remote-only-mnemonic=HybridRemoteOnly;remote-only-target-prefix=//hybrid:remote_by_label;local-only-mnemonic=HybridLocalOnly"
hybrid_clients=()
hybrid_primary_args=()

new_invocation_id() {
  uuidgen | tr 'A-Z' 'a-z'
}

start_hybrid_upstream() {
  "${hybrid_server}" serve-vm --listen="${e2e_host}:${hybrid_upstream_port}" --root="${hybrid_root}/upstream" \
    --cas-image-size-mib=4096 --memory-mib="${ACTIOND_VM_MEMORY_MIB:-1024}" --cpus=2 \
    --default-libc=glibc2.35 --default-shell=bash \
    --actiondfs-stats-path="${hybrid_root}/upstream.stats" "$@" \
    >>"${hybrid_root}/upstream-vm.log" 2>&1 &
  upstream_server_pid="$!"
  wait_for_port "${e2e_host}" "${hybrid_upstream_port}" 180
}

# Starts the primary with the fixed hybrid flags plus "$@" (remembered for
# restarts), on the same --root every time.
start_hybrid_primary() {
  if (( $# > 0 )); then
    hybrid_primary_args=("$@")
  fi
  local log="${hybrid_root}/primary-vm.$(date +%s).log"
  "${hybrid_server}" serve-vm --listen="${endpoint}" --root="${hybrid_root}/primary" \
    --cas-image-size-mib=4096 --memory-mib="${ACTIOND_VM_MEMORY_MIB:-1024}" --cpus=2 \
    --default-libc=glibc2.35 --scheduler=on \
    --upstream="${e2e_host}:${hybrid_upstream_port}" --upstream-tls=off \
    --routing-policy="${hybrid_policy}" \
    --actiondfs-stats-path="${hybrid_root}/primary.stats" \
    ${hybrid_primary_args[@]+"${hybrid_primary_args[@]}"} >"${log}" 2>&1 &
  e2e_server_pid="$!"
  e2e_log="${log}"
  e2e_log_label="hybrid primary VM log"
  wait_for_port "${e2e_host}" "${e2e_port}" 180
  wait_for_log "${log}" 'guest upstream ready for' 120
  if ! grep -q '^starting actiond VM .*kernel_args=' "${log}"; then
    echo "the host's 'starting actiond VM ... kernel_args=' line is missing from ${log}" >&2
    return 1
  fi
}

stop_hybrid_primary() {
  local signal="${1:-TERM}"
  if [[ -n "${e2e_server_pid}" ]]; then
    kill "-${signal}" "${e2e_server_pid}" >/dev/null 2>&1 || true
    wait "${e2e_server_pid}" >/dev/null 2>&1 || true
  fi
  e2e_server_pid=""
}

# Prints a stats snapshot the host wrote after this call started.
fresh_stats() {
  local file="$1"
  local marker="${hybrid_root}/stats.marker"
  local start
  touch "${marker}"
  start="$(date +%s)"
  until [[ "${file}" -nt "${marker}" ]]; do
    if (( "$(date +%s)" - start >= 15 )); then
      echo "no fresh stats snapshot in ${file}" >&2
      return 1
    fi
    sleep 0.2
  done
  cat "${file}"
}

# "<key> <N>" lines: the value of $2 in the stats text $1 (0 when absent).
stat_value() {
  awk -v key="$2" '$1 == key { value = $2 } END { print value + 0 }' <<<"$1"
}

# One field of "scheduler_invocation <id> local=N remote=N ...".
invocation_stat() {
  local line value
  line="$(grep -E "^scheduler_invocation $2 " <<<"$1" || true)"
  value="$(grep -oE " $3=[0-9]+" <<<"${line}" | grep -oE '[0-9]+$' || true)"
  echo "${value:-0}"
}

# Calls of one upstream method from the "upstream get_action_result=N/F ..." line.
upstream_call_stat() {
  upstream_stat "$(grep -E '^upstream ' <<<"$1" || true)" "$2"
}

# hybrid_bazel <workspace> <output base|""> <log> <invocation id> <command> args...
hybrid_bazel() {
  local workspace="$1" output_base="$2" log="$3" invocation_id="$4" command="$5"
  shift 5
  local -a startup=()
  if [[ -n "${output_base}" ]]; then
    startup+=(--output_base="${output_base}")
  fi
  cd "${workspace}" && exec bazel ${startup[@]+"${startup[@]}"} "${command}" \
    --invocation_id="${invocation_id}" \
    --bes_backend= \
    --remote_executor="grpc://${endpoint}" \
    --remote_cache="grpc://${endpoint}" \
    --remote_local_fallback=false \
    --remote_upload_local_results=false \
    --remote_download_outputs=toplevel \
    --disk_cache= \
    --spawn_strategy=remote \
    --genrule_strategy=remote \
    --define=hybrid_salt="${hybrid_salt}" \
    "$@" >"${log}" 2>&1
}

hybrid_fail() {
  echo "hybrid e2e $1" >&2
  if [[ -n "${2:-}" && -f "$2" ]]; then
    tail -40 "$2" >&2
  fi
  return 1
}

cleanup_hybrid_e2e() {
  local status="$1"
  local client
  # The client workspaces' Bazel servers and output bases live under the
  # e2e root; --expunge stops each server and deletes its output base.
  for client in ${hybrid_clients[@]+"${hybrid_clients[@]}"}; do
    (cd "${hybrid_root}/ws-${client}" && bazel --output_base="${hybrid_root}/output-base-${client}" clean --expunge) \
      >/dev/null 2>&1 || true
  done
  hybrid_clients=()
  cleanup_e2e_server "${status}"
}

# Value of the "scheduler_route <key> N" line in the stats text $1.
route_stat() {
  awk -v prefix="scheduler_route $2 " 'index($0, prefix) == 1 { value = $NF } END { print value + 0 }' <<<"$1"
}

# 9. Remote-first, the default with --scheduler=on: un-ruled actions run on
# the upstream, a local-only rule keeps its action on the primary, a failing
# action is reported once and not re-run locally, a wide build runs entirely
# remote, and with the upstream stopped the same kind of build passes
# locally. Runs after run_hybrid_e2e's scenarios, on the same roots.
run_hybrid_remote_first_e2e() {
  local ws="${test_workspace}"
  local up_stats="${hybrid_root}/upstream.stats"
  local pr_stats="${hybrid_root}/primary.stats"
  local id log before after up_before up_after rc started elapsed runs

  stop_hybrid_primary TERM
  stop_upstream_server
  start_hybrid_upstream
  # No --execution-mode: the default.
  hybrid_primary_args=()
  start_hybrid_primary
  wait_for_log "${e2e_log}" 'execution scheduler enabled: remote-first' 30 ||
    hybrid_fail "(9) the primary did not start in remote-first mode" "${e2e_log}"

  # 9a. An un-ruled action runs on the upstream; a local-only one does not.
  before="$(fresh_stats "${pr_stats}")"
  up_before="$(fresh_stats "${up_stats}")"
  id="$(new_invocation_id)"
  log="${hybrid_root}/9a-remote-first.log"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build //hybrid:local_independent //hybrid:local_pinned \
    --define=hybrid_salt="${hybrid_salt}-9a") || hybrid_fail "(9a) build failed" "${log}"
  after="$(fresh_stats "${pr_stats}")"
  up_after="$(fresh_stats "${up_stats}")"
  runs=$(( $(stat_value "${up_after}" execution_runs) - $(stat_value "${up_before}" execution_runs) ))
  echo "hybrid e2e (9a): local=$(invocation_stat "${after}" "${id}" local) remote=$(invocation_stat "${after}" "${id}" remote), upstream ran ${runs}"
  if (( $(invocation_stat "${after}" "${id}" local) != 1 || $(invocation_stat "${after}" "${id}" remote) != 1 || runs != 1 )) ||
    (( $(route_stat "${after}" 'remote_preferred "remote-first default"') - $(route_stat "${before}" 'remote_preferred "remote-first default"') != 1 )) ||
    (( $(route_stat "${after}" 'local_only "local-only mnemonic"') - $(route_stat "${before}" 'local_only "local-only mnemonic"') != 1 )); then
    hybrid_fail "(9a) expected the un-ruled action remote and the local-only one local" "${log}"
  fi

  # 9b. A failing action (exit 3 on the upstream) fails the build once; it is
  # not retried locally, where it would fail with "cannot execute /bin/bash".
  up_before="${up_after}"
  id="$(new_invocation_id)"
  log="${hybrid_root}/9b-failing.log"
  rc=0
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build //hybrid:fails_remote --define=hybrid_salt="${hybrid_salt}-9b") || rc=$?
  after="$(fresh_stats "${pr_stats}")"
  up_after="$(fresh_stats "${up_stats}")"
  runs=$(( $(stat_value "${up_after}" execution_runs) - $(stat_value "${up_before}" execution_runs) ))
  echo "hybrid e2e (9b): rc=${rc}, local=$(invocation_stat "${after}" "${id}" local) remote=$(invocation_stat "${after}" "${id}" remote) fallbacks_to_local=$(invocation_stat "${after}" "${id}" fallbacks_to_local), upstream ran ${runs}"
  if (( rc == 0 || runs != 1 )) || ! grep -q 'Exit 3' "${log}" || grep -q 'cannot execute' "${log}" ||
    (( $(invocation_stat "${after}" "${id}" local) != 0 || $(invocation_stat "${after}" "${id}" fallbacks_to_local) != 0 )); then
    hybrid_fail "(9b) expected one remote failure with exit 3 and no local retry" "${log}"
  fi

  # 9c. A wide build: 200 trivial actions, --jobs=200, all on the upstream.
  local -a wide=()
  local i
  for i in $(seq 1 200); do
    wide+=("//hybrid:wide_${i}")
  done
  before="${after}"
  up_before="${up_after}"
  id="$(new_invocation_id)"
  log="${hybrid_root}/9c-wide.log"
  started="${EPOCHREALTIME}"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build "${wide[@]}" --jobs=200 --define=hybrid_salt="${hybrid_salt}-9c") ||
    hybrid_fail "(9c) wide build failed" "${log}"
  elapsed="$(awk -v a="${started}" -v b="${EPOCHREALTIME}" 'BEGIN { printf "%.1f", b - a }')"
  after="$(fresh_stats "${pr_stats}")"
  up_after="$(fresh_stats "${up_stats}")"
  runs=$(( $(stat_value "${up_after}" execution_runs) - $(stat_value "${up_before}" execution_runs) ))
  echo "hybrid e2e (9c): 200 actions with --jobs=200 in ${elapsed}s: remote=$(invocation_stat "${after}" "${id}" remote) local=$(invocation_stat "${after}" "${id}" local) fallbacks_to_local=$(invocation_stat "${after}" "${id}" fallbacks_to_local) failures=$(invocation_stat "${after}" "${id}" failures), upstream ran ${runs}, find_missing_skipped +$(( $(stat_value "${after}" remote_execute_find_missing_skipped) - $(stat_value "${before}" remote_execute_find_missing_skipped) ))"
  if (( $(process_count "${log}" remote) != 200 || runs != 200 )) ||
    (( $(invocation_stat "${after}" "${id}" remote) != 200 || $(invocation_stat "${after}" "${id}" local) != 0 )) ||
    (( $(invocation_stat "${after}" "${id}" fallbacks_to_local) != 0 || $(invocation_stat "${after}" "${id}" failures) != 0 )); then
    hybrid_fail "(9c) expected all 200 actions on the upstream without errors" "${log}"
  fi

  # 9d. Upstream stopped: the same kind of build passes on the primary, and
  # promptly (no per-action connect stall).
  stop_upstream_server
  before="${after}"
  id="$(new_invocation_id)"
  log="${hybrid_root}/9d-offline.log"
  started="$(date +%s)"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build //hybrid:local_independent //hybrid:local_pinned \
    //hybrid:wide_1 //hybrid:wide_2 //hybrid:wide_3 //hybrid:wide_4 --define=hybrid_salt="${hybrid_salt}-9d") ||
    hybrid_fail "(9d) build with the upstream stopped failed" "${log}"
  elapsed=$(( $(date +%s) - started ))
  after="$(fresh_stats "${pr_stats}")"
  local offline_routes fallbacks
  offline_routes=$(( $(route_stat "${after}" 'local_only "upstream offline"') - $(route_stat "${before}" 'local_only "upstream offline"') ))
  fallbacks=$(invocation_stat "${after}" "${id}" fallbacks_to_local)
  echo "hybrid e2e (9d): upstream stopped: ${elapsed}s, local=$(invocation_stat "${after}" "${id}" local) remote=$(invocation_stat "${after}" "${id}" remote), routed offline=${offline_routes}, fallbacks after a remote attempt=${fallbacks}"
  if (( elapsed > 60 || $(invocation_stat "${after}" "${id}" local) != 6 || $(invocation_stat "${after}" "${id}" remote) != 0 )) ||
    (( offline_routes + fallbacks < 5 )); then
    hybrid_fail "(9d) expected every action to run on the primary" "${log}"
  fi
}

run_hybrid_e2e() {
  hybrid_server="$1"
  hybrid_upstream_port="${ACTIOND_E2E_UPSTREAM_PORT:-$((e2e_port + 1))}"
  hybrid_root="$(mktemp -d "${TMPDIR:-/tmp}/actiond-hybrid-e2e.XXXXXX")"
  hybrid_salt="run$(date +%s)"
  e2e_root="${hybrid_root}"
  trap 'cleanup_hybrid_e2e $?' EXIT
  local up_stats="${hybrid_root}/upstream.stats"
  local pr_stats="${hybrid_root}/primary.stats"
  local ws="${test_workspace}"
  local id log before after up_before up_after rc started elapsed

  echo "hybrid e2e: upstream VM on ${e2e_host}:${hybrid_upstream_port} (--default-shell=bash), primary on ${endpoint}"
  start_hybrid_upstream
  # Scenarios 1-8 exercise local-first routing (local, spill when queued);
  # 9 covers remote-first, the default.
  start_hybrid_primary --execution-mode=local-first
  (cd "${ws}" && bazel clean) >/dev/null 2>&1

  # 1. Remote-only by policy (mnemonic and target prefix); a local action
  # consumes the remote output; a rebuild after `bazel clean` is served from
  # the primary's own ActionCache.
  before="$(fresh_stats "${pr_stats}")"
  up_before="$(fresh_stats "${up_stats}")"
  id="$(new_invocation_id)"
  log="${hybrid_root}/1-remote-only.log"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build //hybrid:local_consume //hybrid:remote_by_label) ||
    hybrid_fail "(1) build failed" "${log}"
  after="$(fresh_stats "${pr_stats}")"
  up_after="$(fresh_stats "${up_stats}")"
  local s1_local s1_remote s1_uploaded s1_up_runs s1_reads
  s1_local="$(invocation_stat "${after}" "${id}" local)"
  s1_remote="$(invocation_stat "${after}" "${id}" remote)"
  s1_uploaded=$(( $(stat_value "${after}" remote_execute_blobs_uploaded) - $(stat_value "${before}" remote_execute_blobs_uploaded) ))
  s1_up_runs=$(( $(stat_value "${up_after}" execution_runs) - $(stat_value "${up_before}" execution_runs) ))
  s1_reads=$(( $(upstream_call_stat "${after}" batch_read_blobs) + $(upstream_call_stat "${after}" read_blob) \
    - $(upstream_call_stat "${before}" batch_read_blobs) - $(upstream_call_stat "${before}" read_blob) ))
  echo "hybrid e2e (1): primary local=${s1_local} remote=${s1_remote}, blobs uploaded=${s1_uploaded}, upstream ran ${s1_up_runs}, read-through calls=${s1_reads}"
  if (( $(process_count "${log}" remote) != 3 || s1_local != 1 || s1_remote != 2 || s1_uploaded < 1 || s1_up_runs < 2 || s1_reads < 1 )); then
    hybrid_fail "(1) expected 2 remote-only actions on the upstream and 1 local consumer" "${log}"
  fi
  if [[ ! -s "${ws}/bazel-bin/hybrid/local_consume.txt" ]]; then
    hybrid_fail "(1) the local consumer produced no output" "${log}"
  fi
  before="${after}"
  id="$(new_invocation_id)"
  log="${hybrid_root}/1-rebuild.log"
  (cd "${ws}" && bazel clean) >/dev/null 2>&1
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build //hybrid:local_consume //hybrid:remote_by_label) ||
    hybrid_fail "(1) rebuild failed" "${log}"
  after="$(fresh_stats "${pr_stats}")"
  local s1_executes
  s1_executes=$(( $(upstream_call_stat "${after}" execute) - $(upstream_call_stat "${before}" execute) ))
  echo "hybrid e2e (1): rebuild after clean: $(process_count "${log}" "remote cache hit") cache hits, ${s1_executes} upstream Execute calls"
  if (( $(process_count "${log}" "remote cache hit") != 3 || $(process_count "${log}" remote) != 0 || s1_executes != 0 )); then
    hybrid_fail "(1) the rebuild was not served from the primary's ActionCache" "${log}"
  fi

  # 3a. A TestRunner action (remote-preferred) runs on the upstream.
  up_before="$(fresh_stats "${up_stats}")"
  id="$(new_invocation_id)"
  log="${hybrid_root}/3-test-up.log"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" test //hybrid:hybrid_test --test_env=HYBRID_SALT="${hybrid_salt}-up") ||
    hybrid_fail "(3) test failed with the upstream up" "${log}"
  after="$(fresh_stats "${pr_stats}")"
  up_after="$(fresh_stats "${up_stats}")"
  echo "hybrid e2e (3): upstream up: test local=$(invocation_stat "${after}" "${id}" local) remote=$(invocation_stat "${after}" "${id}" remote)"
  if ! grep -q '//hybrid:hybrid_test .*PASSED' "${log}" ||
    (( $(invocation_stat "${after}" "${id}" local) != 0 || $(invocation_stat "${after}" "${id}" remote) < 1 )) ||
    (( $(stat_value "${up_after}" execution_runs) <= $(stat_value "${up_before}" execution_runs) )); then
    hybrid_fail "(3) expected the test to pass on the upstream" "${log}"
  fi

  # 4a. Exec-failure fallback: only the upstream has a default shell, so the
  # genrule's /bin/bash fails locally and is retried on the upstream.
  id="$(new_invocation_id)"
  log="${hybrid_root}/4-bash-up.log"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build //hybrid:needs_bash) ||
    hybrid_fail "(4) the needs_bash build failed with the upstream up" "${log}"
  after="$(fresh_stats "${pr_stats}")"
  echo "hybrid e2e (4): upstream up: fallbacks_to_remote=$(invocation_stat "${after}" "${id}" fallbacks_to_remote) remote=$(invocation_stat "${after}" "${id}" remote); $(cat "${ws}/bazel-bin/hybrid/needs_bash.txt")"
  if (( $(invocation_stat "${after}" "${id}" fallbacks_to_remote) != 1 || $(invocation_stat "${after}" "${id}" remote) != 1 )) ||
    ! grep -q "^bash=[0-9]" "${ws}/bazel-bin/hybrid/needs_bash.txt"; then
    hybrid_fail "(4) expected one local exec failure retried on the upstream" "${log}"
  fi

  stop_upstream_server

  # 2. Remote-only with the upstream stopped: a prompt FAILED_PRECONDITION
  # naming the policy reason; the local action of the same build still runs.
  id="$(new_invocation_id)"
  log="${hybrid_root}/2-remote-only-offline.log"
  started="$(date +%s)"
  rc=0
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build --keep_going --define=hybrid_salt="${hybrid_salt}-offline" \
    //hybrid:remote_produce //hybrid:local_independent) || rc=$?
  elapsed=$(( $(date +%s) - started ))
  after="$(fresh_stats "${pr_stats}")"
  echo "hybrid e2e (2): rc=${rc} in ${elapsed}s, local=$(invocation_stat "${after}" "${id}" local)"
  if (( rc == 0 || elapsed > 60 )) ||
    ! grep -q 'needs remote execution but the upstream is offline: HybridRemoteOnly' "${log}" ||
    (( $(invocation_stat "${after}" "${id}" local) != 1 )); then
    hybrid_fail "(2) expected a prompt policy failure and the local action to succeed" "${log}"
  fi

  # 3b. The test falls back to the primary.
  id="$(new_invocation_id)"
  log="${hybrid_root}/3-test-down.log"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" test //hybrid:hybrid_test --test_env=HYBRID_SALT="${hybrid_salt}-down") ||
    hybrid_fail "(3) test failed with the upstream stopped" "${log}"
  after="$(fresh_stats "${pr_stats}")"
  echo "hybrid e2e (3): upstream stopped: test local=$(invocation_stat "${after}" "${id}" local) remote=$(invocation_stat "${after}" "${id}" remote)"
  if ! grep -q '//hybrid:hybrid_test .*PASSED' "${log}" ||
    (( $(invocation_stat "${after}" "${id}" local) < 1 || $(invocation_stat "${after}" "${id}" remote) != 0 )); then
    hybrid_fail "(3) expected the test to pass on the primary" "${log}"
  fi

  # 4b. Without the upstream the client gets the original exec failure.
  id="$(new_invocation_id)"
  log="${hybrid_root}/4-bash-down.log"
  rc=0
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build //hybrid:needs_bash --define=hybrid_salt="${hybrid_salt}-offline") || rc=$?
  echo "hybrid e2e (4): upstream stopped: rc=${rc}"
  if (( rc == 0 )) || ! grep -q 'cannot execute /bin/bash' "${log}"; then
    hybrid_fail "(4) expected the local 'cannot execute /bin/bash' failure" "${log}"
  fi

  # 5. Spill: one local slot, spill after 200 ms queued.
  stop_hybrid_primary TERM
  start_hybrid_upstream
  start_hybrid_primary --execution-mode=local-first --local-slots=1 --spill-queue-wait-ms=200
  local -a slow=(//hybrid:slow_1 //hybrid:slow_2 //hybrid:slow_3 //hybrid:slow_4 //hybrid:slow_5 //hybrid:slow_6)
  id="$(new_invocation_id)"
  log="${hybrid_root}/5-spill.log"
  started="$(date +%s)"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build "${slow[@]}" --jobs=6) || hybrid_fail "(5) spill build failed" "${log}"
  elapsed=$(( $(date +%s) - started ))
  after="$(fresh_stats "${pr_stats}")"
  echo "hybrid e2e (5): ${#slow[@]} x 2 s actions in ${elapsed}s: local=$(invocation_stat "${after}" "${id}" local) spilled=$(invocation_stat "${after}" "${id}" spilled) remote=$(invocation_stat "${after}" "${id}" remote)"
  if (( $(process_count "${log}" remote) != ${#slow[@]} || elapsed > 9 )) ||
    (( $(invocation_stat "${after}" "${id}" spilled) < 1 || $(invocation_stat "${after}" "${id}" local) < 1 )); then
    hybrid_fail "(5) expected some actions to spill to the upstream" "${log}"
  fi
  stop_upstream_server
  before="${after}"
  id="$(new_invocation_id)"
  log="${hybrid_root}/5-spill-offline.log"
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build "${slow[@]}" --jobs=6 --define=hybrid_salt="${hybrid_salt}-offline") ||
    hybrid_fail "(5) build without the upstream failed" "${log}"
  after="$(fresh_stats "${pr_stats}")"
  echo "hybrid e2e (5): upstream stopped: local=$(invocation_stat "${after}" "${id}" local) spilled=$(invocation_stat "${after}" "${id}" spilled)"
  if (( $(invocation_stat "${after}" "${id}" local) != ${#slow[@]} || $(invocation_stat "${after}" "${id}" spilled) != 0 )) ||
    (( $(stat_value "${after}" scheduler_spilled) != $(stat_value "${before}" scheduler_spilled) )); then
    hybrid_fail "(5) expected every action to run locally" "${log}"
  fi

  # 6. Two clients (two copies of the workspace, two Bazel servers) against
  # one daemon with one local slot.
  local client
  for client in a b; do
    mkdir -p "${hybrid_root}/ws-${client}"
    rsync -a --exclude 'bazel-*' "${test_workspace}/" "${hybrid_root}/ws-${client}/"
    hybrid_clients+=("${client}")
  done
  local ws_a="${hybrid_root}/ws-a" ws_b="${hybrid_root}/ws-b"
  local ob_a="${hybrid_root}/output-base-a" ob_b="${hybrid_root}/output-base-b"
  local -a heavy_a=() heavy_b=()
  local i
  for i in 1 2 3 4 5 6 7 8; do
    heavy_a+=("//hybrid:heavy_a_${i}")
    heavy_b+=("//hybrid:heavy_b_${i}")
  done
  local id_a id_b pid_a pid_b rc_a rc_b log_a log_b
  set -m

  # 6a. Same targets at the same time: identical actions are merged.
  before="$(fresh_stats "${pr_stats}")"
  id_a="$(new_invocation_id)"; id_b="$(new_invocation_id)"
  log_a="${hybrid_root}/6a-a.log"; log_b="${hybrid_root}/6a-b.log"
  (hybrid_bazel "${ws_a}" "${ob_a}" "${log_a}" "${id_a}" build "${heavy_a[@]}" --define=hybrid_salt="${hybrid_salt}-6a") & pid_a=$!
  (hybrid_bazel "${ws_b}" "${ob_b}" "${log_b}" "${id_b}" build "${heavy_a[@]}" --define=hybrid_salt="${hybrid_salt}-6a") & pid_b=$!
  rc_a=0; wait "${pid_a}" || rc_a=$?
  rc_b=0; wait "${pid_b}" || rc_b=$?
  after="$(fresh_stats "${pr_stats}")"
  local started_6a merged_6a
  started_6a=$(( $(stat_value "${after}" scheduler_executions_started) - $(stat_value "${before}" scheduler_executions_started) ))
  merged_6a=$(( $(invocation_stat "${after}" "${id_a}" merged) + $(invocation_stat "${after}" "${id_b}" merged) ))
  echo "hybrid e2e (6a): rc ${rc_a}/${rc_b}; 16 requests, ${started_6a} executions, ${merged_6a} merged"
  if (( rc_a != 0 || rc_b != 0 || merged_6a < 1 || started_6a >= 16 )); then
    hybrid_fail "(6a) expected both builds to pass with merged executions" "${log_b}"
  fi

  # 6b. Different targets: the small build B, started while A runs, must not
  # wait for A to finish.
  id_a="$(new_invocation_id)"; id_b="$(new_invocation_id)"
  log_a="${hybrid_root}/6b-a.log"; log_b="${hybrid_root}/6b-b.log"
  local end_a end_b
  (
    rc=0
    (hybrid_bazel "${ws_a}" "${ob_a}" "${log_a}" "${id_a}" build "${heavy_a[@]}" --define=hybrid_salt="${hybrid_salt}-6b") || rc=$?
    echo "${EPOCHREALTIME}" >"${log_a}.end"
    exit "${rc}"
  ) & pid_a=$!
  wait_for_log "${log_a}" 'actions running' 60
  (
    rc=0
    (hybrid_bazel "${ws_b}" "${ob_b}" "${log_b}" "${id_b}" build //hybrid:heavy_b_1 //hybrid:heavy_b_2 --define=hybrid_salt="${hybrid_salt}-6b") || rc=$?
    echo "${EPOCHREALTIME}" >"${log_b}.end"
    exit "${rc}"
  ) & pid_b=$!
  rc_a=0; wait "${pid_a}" || rc_a=$?
  rc_b=0; wait "${pid_b}" || rc_b=$?
  end_a="$(cat "${log_a}.end")"; end_b="$(cat "${log_b}.end")"
  after="$(fresh_stats "${pr_stats}")"
  echo "hybrid e2e (6b): rc ${rc_a}/${rc_b}; A (8 actions) local=$(invocation_stat "${after}" "${id_a}" local), B (2 actions, started later) local=$(invocation_stat "${after}" "${id_b}" local) finished $(awk -v a="${end_a}" -v b="${end_b}" 'BEGIN { printf "%.1f", a - b }')s before A"
  if (( rc_a != 0 || rc_b != 0 )) || ! awk -v a="${end_a}" -v b="${end_b}" 'BEGIN { exit !(b < a) }' ||
    (( $(invocation_stat "${after}" "${id_b}" local) != 2 )); then
    hybrid_fail "(6b) the later, smaller build waited for the other one" "${log_b}"
  fi

  # 6c. A, the owner of the shared executions, is interrupted; B, merged onto
  # them, must still succeed.
  id_a="$(new_invocation_id)"; id_b="$(new_invocation_id)"
  log_a="${hybrid_root}/6c-a.log"; log_b="${hybrid_root}/6c-b.log"
  (hybrid_bazel "${ws_a}" "${ob_a}" "${log_a}" "${id_a}" build "${heavy_a[@]}" --define=hybrid_salt="${hybrid_salt}-6c") & pid_a=$!
  wait_for_log "${log_a}" 'actions running' 60
  (hybrid_bazel "${ws_b}" "${ob_b}" "${log_b}" "${id_b}" build "${heavy_a[@]}" --define=hybrid_salt="${hybrid_salt}-6c") & pid_b=$!
  wait_for_log "${log_b}" 'actions running' 60
  kill -INT -- "-${pid_a}"
  rc_a=0; wait "${pid_a}" || rc_a=$?
  rc_b=0; wait "${pid_b}" || rc_b=$?
  after="$(fresh_stats "${pr_stats}")"
  echo "hybrid e2e (6c): interrupted A rc=${rc_a}; B rc=${rc_b} merged=$(invocation_stat "${after}" "${id_b}" merged) local=$(invocation_stat "${after}" "${id_b}" local)"
  if (( rc_a == 0 || rc_b != 0 || $(invocation_stat "${after}" "${id_b}" merged) < 1 )) ||
    (( $(process_count "${log_b}" remote) + $(process_count "${log_b}" "remote cache hit") != 8 )); then
    hybrid_fail "(6c) the remaining client did not finish the shared actions" "${log_b}"
  fi
  set +m

  # 8. Restart the primary mid-build (SIGTERM: the host flushes the guest CAS
  # first). Bazel retries and the build finishes; an identical build after
  # `bazel clean` is all ActionCache hits. The retry flags are the ones the
  # README recommends for riding through `service restart`.
  id="$(new_invocation_id)"
  log="${hybrid_root}/8-restart.log"
  (cd "${ws}" && bazel clean) >/dev/null 2>&1
  (hybrid_bazel "${ws}" "" "${log}" "${id}" build "${heavy_b[@]}" --remote_retries=10 --remote_retry_max_delay=2s \
    --experimental_remote_cache_eviction_retries=5 \
    --define=hybrid_salt="${hybrid_salt}-8") & pid_a=$!
  wait_for_log "${log}" 'actions running' 60
  local old_log="${e2e_log}"
  stop_hybrid_primary TERM
  if ! grep -q 'stopping: guest CAS flushed' "${old_log}"; then
    hybrid_fail "(8) the primary did not flush the guest CAS on SIGTERM" "${old_log}"
  fi
  start_hybrid_primary
  rc=0; wait "${pid_a}" || rc=$?
  echo "hybrid e2e (8): build across the restart rc=${rc}: $(grep -E '^INFO: [0-9]+ process' "${log}" | tail -n 1)"
  if (( rc != 0 )); then
    hybrid_fail "(8) the build did not recover from the restart" "${log}"
  fi
  log="${hybrid_root}/8-again.log"
  (cd "${ws}" && bazel clean) >/dev/null 2>&1
  (hybrid_bazel "${ws}" "" "${log}" "$(new_invocation_id)" build "${heavy_b[@]}" --define=hybrid_salt="${hybrid_salt}-8") ||
    hybrid_fail "(8) the second build failed" "${log}"
  echo "hybrid e2e (8): second build: $(process_count "${log}" "remote cache hit") cache hits, $(process_count "${log}" remote) executed"
  if (( $(process_count "${log}" "remote cache hit") != 8 )); then
    hybrid_fail "(8) the ActionCache did not survive the restart" "${log}"
  fi

  run_hybrid_remote_first_e2e

  cleanup_hybrid_e2e 0
  trap - EXIT
}

# --- CAS eviction scenarios -----------------------------------------------
# A VM with a tiny CAS cap (--cas-max-size) and a short minimum age builds
# test/hybrid's evict_* targets (40 x 1 MiB producers, 40 x 256 KiB
# consumers) several times over the cap. Checks read Bazel's output and the
# guest's cas_eviction_* counters from its --actiondfs-stats-path snapshots.

eviction_root=""
eviction_clients=()
eviction_cap_mib=24
eviction_min_age_s=10

# Prints a stats snapshot the host wrote after this call started.
eviction_stats() {
  local file="${eviction_root}/primary.stats"
  local marker="${eviction_root}/stats.marker"
  local start
  touch "${marker}"
  start="$(date +%s)"
  until [[ "${file}" -nt "${marker}" ]]; do
    if (( "$(date +%s)" - start >= 15 )); then
      echo "no fresh stats snapshot in ${file}" >&2
      return 1
    fi
    sleep 0.2
  done
  cat "${file}"
}

# Waits up to 60 s for the evictor to bring the CAS under its cap again
# (everything is past the minimum age by then); prints the last snapshot.
eviction_settled_stats() {
  local start snapshot
  start="$(date +%s)"
  while true; do
    snapshot="$(eviction_stats)"
    if (( $(stat_value "${snapshot}" cas_eviction_bytes_used) <= $(stat_value "${snapshot}" cas_eviction_bytes_cap) )) ||
      (( "$(date +%s)" - start >= 60 )); then
      echo "${snapshot}"
      return 0
    fi
    sleep 2
  done
}

# evict_bazel <endpoint> <workspace> <output base|""> <log> args...
evict_bazel() {
  local target_endpoint="$1" workspace="$2" output_base="$3" log="$4"
  shift 4
  local -a startup=()
  if [[ -n "${output_base}" ]]; then
    startup+=(--output_base="${output_base}")
  fi
  cd "${workspace}" && exec bazel ${startup[@]+"${startup[@]}"} build \
    --bes_backend= \
    --remote_executor="grpc://${target_endpoint}" \
    --remote_cache="grpc://${target_endpoint}" \
    --remote_local_fallback=false \
    --remote_upload_local_results=false \
    --remote_download_outputs=toplevel \
    --disk_cache= \
    --spawn_strategy=remote \
    --jobs=8 \
    "$@" >"${log}" 2>&1
}

eviction_fail() {
  echo "eviction e2e $1" >&2
  if [[ -n "${2:-}" && -f "$2" ]]; then
    tail -40 "$2" >&2
  fi
  return 1
}

start_eviction_primary() {
  local log="${eviction_root}/primary-vm.$(date +%s).log"
  local -a args=(
    --listen="${endpoint}"
    --root="${eviction_root}/primary"
    --cas-image-size-mib=4096
    --memory-mib="${ACTIOND_VM_MEMORY_MIB:-1024}"
    --cpus=2
    --default-libc=glibc2.35
    --cas-max-size="${eviction_cap_mib}M"
    --cas-min-age-s="${eviction_min_age_s}"
    --actiondfs-stats-path="${eviction_root}/primary.stats"
    --scheduler=on
  )
  "${hybrid_server}" serve-vm "${args[@]}" "$@" >"${log}" 2>&1 &
  e2e_server_pid="$!"
  e2e_log="${log}"
  e2e_log_label="eviction primary VM log"
  wait_for_port "${e2e_host}" "${e2e_port}" 180
  wait_for_log "${log}" 'kernel_args=.*actiond.cas_max=' 30 ||
    eviction_fail "the primary did not pass the eviction options to the guest" "${log}"
}

cleanup_eviction_e2e() {
  local status="$1"
  local client
  for client in ${eviction_clients[@]+"${eviction_clients[@]}"}; do
    (cd "${eviction_root}/ws-${client}" && bazel --output_base="${eviction_root}/output-base-${client}" clean --expunge) \
      >/dev/null 2>&1 || true
  done
  eviction_clients=()
  cleanup_e2e_server "${status}"
}

run_eviction_e2e() {
  hybrid_server="$1"
  local upstream_port="${ACTIOND_E2E_UPSTREAM_PORT:-$((e2e_port + 1))}"
  local upstream_endpoint="${e2e_host}:${upstream_port}"
  eviction_root="$(mktemp -d "${TMPDIR:-/tmp}/actiond-eviction-e2e.XXXXXX")"
  e2e_root="${eviction_root}"
  trap 'cleanup_eviction_e2e $?' EXIT
  local ws="${test_workspace}"
  local run="evict$(date +%s)"
  local cap_bytes=$(( eviction_cap_mib * 1024 * 1024 ))
  local -a uses=() gens=()
  local i log before after rc
  for i in $(seq 1 40); do
    uses+=("//hybrid:evict_use_${i}")
    gens+=("//hybrid:evict_gen_${i}")
  done

  echo "eviction e2e: primary on ${endpoint} with --cas-max-size=${eviction_cap_mib}M --cas-min-age-s=${eviction_min_age_s}"
  start_eviction_primary
  (cd "${ws}" && bazel clean) >/dev/null 2>&1

  # E1. Three rounds of ~50 MiB each (fresh salts) against a 24 MiB cap.
  local round sums="${eviction_root}/round-1.sums"
  for round in 1 2 3; do
    log="${eviction_root}/e1-round-${round}.log"
    (evict_bazel "${endpoint}" "${ws}" "" "${log}" "${uses[@]}" \
      --define=evict_gen_salt="${run}-r${round}" --define=evict_use_salt="${run}-r${round}") ||
      eviction_fail "(E1) round ${round} failed" "${log}"
    if (( round == 1 )); then
      (cd "${ws}/bazel-bin/hybrid" && shasum evict_use_*.txt) >"${sums}"
    fi
    echo "eviction e2e (E1): round ${round}: $(process_count "${log}" remote) executed"
    sleep $(( eviction_min_age_s + 2 ))
  done
  after="$(eviction_settled_stats)"
  echo "eviction e2e (E1): used $(stat_value "${after}" cas_eviction_bytes_used) of $(stat_value "${after}" cas_eviction_bytes_cap) bytes; $(stat_value "${after}" cas_eviction_batches) batches evicted $(stat_value "${after}" cas_eviction_evicted_blobs) blobs ($(stat_value "${after}" cas_eviction_evicted_bytes) bytes) and $(stat_value "${after}" cas_eviction_evicted_action_results) action results; last batch $(stat_value "${after}" cas_eviction_last_batch_ms) ms; pins held $(stat_value "${after}" cas_eviction_pins_held)"
  if (( $(stat_value "${after}" cas_eviction_bytes_cap) != cap_bytes )); then
    eviction_fail "(E1) the guest did not apply the ${eviction_cap_mib} MiB cap" "${e2e_log}"
  fi
  if (( $(stat_value "${after}" cas_eviction_evicted_bytes) < 2 * cap_bytes || $(stat_value "${after}" cas_eviction_batches) < 1 )) ||
    (( $(stat_value "${after}" cas_eviction_bytes_used) > cap_bytes )) ||
    (( $(stat_value "${after}" cas_eviction_write_exhausted) != 0 || $(stat_value "${after}" cas_eviction_pins_held) != 0 )); then
    eviction_fail "(E1) expected the CAS to stay under its cap by evicting, with no pins left" "${e2e_log}"
  fi
  if ! grep -q 'cas eviction: .*batch freed' "${e2e_log}"; then
    eviction_fail "(E1) no eviction batch was logged" "${e2e_log}"
  fi
  if grep -q 'cas eviction: /proc/.*_reclaim' "${e2e_log}"; then
    eviction_fail "(E1) actiondfs could not release the dentries of evicted blobs" "${e2e_log}"
  fi

  # E2. Round 1 again after `bazel clean`, with Bazel's eviction retries off:
  # what was evicted re-runs, nothing is served with missing outputs, and the
  # outputs are the same as the first time.
  before="${after}"
  log="${eviction_root}/e2-rebuild.log"
  (cd "${ws}" && bazel clean) >/dev/null 2>&1
  (evict_bazel "${endpoint}" "${ws}" "" "${log}" "${uses[@]}" --experimental_remote_cache_eviction_retries=0 \
    --define=evict_gen_salt="${run}-r1" --define=evict_use_salt="${run}-r1") ||
    eviction_fail "(E2) the rebuild after eviction failed" "${log}"
  after="$(eviction_stats)"
  local dropped=$(( $(stat_value "${after}" cas_eviction_action_results_dropped_missing) - $(stat_value "${before}" cas_eviction_action_results_dropped_missing) ))
  echo "eviction e2e (E2): rebuild: $(process_count "${log}" remote) executed, $(process_count "${log}" "remote cache hit") cache hits, ${dropped} action results dropped for missing blobs"
  if (( $(process_count "${log}" remote) < 1 )); then
    eviction_fail "(E2) expected evicted actions to run again" "${log}"
  fi
  if ! (cd "${ws}/bazel-bin/hybrid" && shasum -c --quiet "${sums}"); then
    eviction_fail "(E2) the rebuilt outputs differ from the first build's" "${log}"
  fi

  # E3. Two Bazel servers build different salts at once under the cap.
  local client
  for client in a b; do
    mkdir -p "${eviction_root}/ws-${client}"
    rsync -a --exclude 'bazel-*' "${test_workspace}/" "${eviction_root}/ws-${client}/"
    eviction_clients+=("${client}")
  done
  local pid_a pid_b rc_a rc_b
  before="$(eviction_stats)"
  (evict_bazel "${endpoint}" "${eviction_root}/ws-a" "${eviction_root}/output-base-a" "${eviction_root}/e3-a.log" "${uses[@]}" \
    --define=evict_gen_salt="${run}-ca" --define=evict_use_salt="${run}-ca") & pid_a=$!
  (evict_bazel "${endpoint}" "${eviction_root}/ws-b" "${eviction_root}/output-base-b" "${eviction_root}/e3-b.log" "${uses[@]}" \
    --define=evict_gen_salt="${run}-cb" --define=evict_use_salt="${run}-cb") & pid_b=$!
  rc_a=0; wait "${pid_a}" || rc_a=$?
  rc_b=0; wait "${pid_b}" || rc_b=$?
  sleep $(( eviction_min_age_s + 2 ))
  after="$(eviction_settled_stats)"
  echo "eviction e2e (E3): two clients rc ${rc_a}/${rc_b}; +$(( $(stat_value "${after}" cas_eviction_evicted_blobs) - $(stat_value "${before}" cas_eviction_evicted_blobs) )) blobs evicted, used $(stat_value "${after}" cas_eviction_bytes_used), pins held $(stat_value "${after}" cas_eviction_pins_held)"
  if (( rc_a != 0 )); then eviction_fail "(E3) client a failed" "${eviction_root}/e3-a.log"; fi
  if (( rc_b != 0 )); then eviction_fail "(E3) client b failed" "${eviction_root}/e3-b.log"; fi
  if (( $(stat_value "${after}" cas_eviction_evicted_blobs) <= $(stat_value "${before}" cas_eviction_evicted_blobs) )) ||
    (( $(stat_value "${after}" cas_eviction_pins_held) != 0 || $(stat_value "${after}" cas_eviction_write_exhausted) != 0 )); then
    eviction_fail "(E3) expected eviction under two clients with no pins left" "${e2e_log}"
  fi

  # E4. Read-through: a stand-in upstream holds the producers' outputs. The
  # primary fetches them for the consumers, evicts them under a filler build,
  # and fetches them again for the next consumers.
  stop_hybrid_primary TERM
  "${hybrid_server}" serve-vm --listen="${upstream_endpoint}" --root="${eviction_root}/upstream" \
    --cas-image-size-mib=4096 --memory-mib="${ACTIOND_VM_MEMORY_MIB:-1024}" --cpus=2 \
    --default-libc=glibc2.35 >"${eviction_root}/upstream-vm.log" 2>&1 &
  upstream_server_pid="$!"
  wait_for_port "${e2e_host}" "${upstream_port}" 180
  log="${eviction_root}/e4-populate.log"
  (cd "${ws}" && bazel clean) >/dev/null 2>&1
  (evict_bazel "${upstream_endpoint}" "${ws}" "" "${log}" "${gens[@]}" --define=evict_gen_salt="${run}-up") ||
    eviction_fail "(E4) populating the upstream failed" "${log}"
  # The same --root: the primary also restarts on its persisted CAS here.
  # Local-first without spill, so every consumer runs on the primary.
  start_eviction_primary --upstream="${upstream_endpoint}" --upstream-tls=off \
    --execution-mode=local-first --spill-queue-wait-ms=0 --spill-queue-depth=0
  wait_for_log "${e2e_log}" 'guest upstream ready for' 120
  wait_for_log "${e2e_log}" 'cas eviction: tracking [1-9][0-9]* blobs' 60 ||
    eviction_fail "(E4) the restarted primary did not find its CAS" "${e2e_log}"

  local reads_before reads_after
  before="$(eviction_stats)"
  log="${eviction_root}/e4-consume.log"
  (cd "${ws}" && bazel clean) >/dev/null 2>&1
  (evict_bazel "${endpoint}" "${ws}" "" "${log}" "${uses[@]}" \
    --define=evict_gen_salt="${run}-up" --define=evict_use_salt="${run}-u1") ||
    eviction_fail "(E4) consuming upstream outputs failed" "${log}"
  after="$(eviction_stats)"
  reads_before=$(( $(upstream_call_stat "${before}" batch_read_blobs) + $(upstream_call_stat "${before}" read_blob) ))
  reads_after=$(( $(upstream_call_stat "${after}" batch_read_blobs) + $(upstream_call_stat "${after}" read_blob) ))
  echo "eviction e2e (E4): consumers: $(process_count "${log}" remote) executed, $(( reads_after - reads_before )) read-through calls"
  if (( reads_after <= reads_before || $(process_count "${log}" remote) < 40 )); then
    eviction_fail "(E4) expected the consumers to run on inputs read through from the upstream" "${log}"
  fi

  sleep $(( eviction_min_age_s + 2 ))
  log="${eviction_root}/e4-filler.log"
  (evict_bazel "${endpoint}" "${ws}" "" "${log}" "${uses[@]}" \
    --define=evict_gen_salt="${run}-fill" --define=evict_use_salt="${run}-fill") ||
    eviction_fail "(E4) the filler build failed" "${log}"
  sleep $(( eviction_min_age_s + 2 ))
  eviction_settled_stats >/dev/null

  before="$(eviction_stats)"
  log="${eviction_root}/e4-refetch.log"
  (cd "${ws}" && bazel clean) >/dev/null 2>&1
  (evict_bazel "${endpoint}" "${ws}" "" "${log}" "${uses[@]}" \
    --define=evict_gen_salt="${run}-up" --define=evict_use_salt="${run}-u2") ||
    eviction_fail "(E4) consuming evicted upstream outputs failed" "${log}"
  after="$(eviction_stats)"
  reads_before=$(( $(upstream_call_stat "${before}" batch_read_blobs) + $(upstream_call_stat "${before}" read_blob) ))
  reads_after=$(( $(upstream_call_stat "${after}" batch_read_blobs) + $(upstream_call_stat "${after}" read_blob) ))
  echo "eviction e2e (E4): after eviction: $(process_count "${log}" remote) executed, $(( reads_after - reads_before )) read-through calls"
  if (( reads_after <= reads_before || $(process_count "${log}" remote) < 40 )); then
    eviction_fail "(E4) expected the evicted inputs to be read through again" "${log}"
  fi

  cleanup_eviction_e2e 0
  trap - EXIT
}

run_build_checks() {
  run_bazel test //src:unit_tests
  run_bazel build //vm:initramfs_aarch64
  run_bazel build //runtimes:runtimes_squashfs
  run_bazel build //vm:linux_kernel --nobuild
  run_bazel build //tools:e2e_action_tool_linux_aarch64 //tools:e2e_action_tool_linux_x86_64
  run_bazel build //...
  run_bazel test //...
}

run_vm_e2e() {
  local architecture server_label server_name
  case "$(uname -s)" in
    Darwin)
      architecture="aarch64"
      server_label="//cmd/darwin-actiond"
      server_name="darwin-actiond"
      ;;
    Linux)
      if [[ ! -c /dev/kvm || ! -r /dev/kvm || ! -w /dev/kvm ]]; then
        echo "Linux VM e2e requires read/write access to /dev/kvm" >&2
        return 1
      fi
      if [[ ! -c /dev/vhost-vsock || ! -r /dev/vhost-vsock || ! -w /dev/vhost-vsock ]]; then
        echo "Linux VM e2e requires read/write access to /dev/vhost-vsock" >&2
        return 1
      fi
      case "$(uname -m)" in
        aarch64|arm64)
          architecture="aarch64"
          server_label="//cmd/linux-actiond:linux-actiond_linux_arm64"
          ;;
        x86_64)
          architecture="x86_64"
          server_label="//cmd/linux-actiond:linux-actiond_linux_x86_64"
          ;;
        *)
          echo "QEMU VM e2e does not support Linux architecture $(uname -m)" >&2
          return 1
          ;;
      esac
      server_name="linux-actiond"
      ;;
    *)
      echo "VM e2e requires macOS or Linux" >&2
      return 1
      ;;
  esac

  prepare_stress_workspace "${architecture}"

  local server root log
  local cas_image cas_image_size_mib
  local -a server_args
  root="$(mktemp -d "${TMPDIR:-/tmp}/actiond-vm-e2e.XXXXXX")"
  log="${root}/${server_name}-vm.log"
  cas_image="${ACTIOND_VM_CAS_IMAGE:-${root}/server/cas.ext4}"
  cas_image_size_mib="${ACTIOND_VM_CAS_IMAGE_SIZE_MIB:-8192}"
  server_args=(
    --listen="${endpoint}"
    --root="${root}/server"
    --cas-image="${cas_image}"
    --cas-image-size-mib="${cas_image_size_mib}"
    --memory-mib="${ACTIOND_VM_MEMORY_MIB:-1024}"
    --cpus="${ACTIOND_VM_CPUS:-4}"
  )

  run_bazel build "${server_label}"
  server="$(bazel_output "${server_label}")"
  if [[ -n "${ACTIOND_E2E_ACTIONDFS_STATS_PATH:-}" ]]; then
    server_args+=(
      --actiondfs-stats-path="${ACTIOND_E2E_ACTIONDFS_STATS_PATH}"
    )
  fi
  if [[ -n "${ACTIOND_VM_SCHEDULER:-}" ]]; then
    server_args+=(--scheduler="${ACTIOND_VM_SCHEDULER}")
  fi

  e2e_root="${root}"
  trap 'cleanup_e2e_server $?' EXIT
  local upstream_echo="${ACTIOND_E2E_UPSTREAM_ECHO:-1}"
  if [[ "${upstream_echo}" == "1" ]]; then
    start_upstream_echo_server "${root}/upstream-echo.port"
    server_args+=(
      --upstream="127.0.0.1:$(cat "${root}/upstream-echo.port")"
      --upstream-echo-check
    )
  fi

  "${server}" serve-vm "${server_args[@]}" >"${log}" 2>&1 &
  e2e_server_pid="$!"
  e2e_log="${log}"
  e2e_log_label="${server_name} VM log"

  wait_for_port "${e2e_host}" "${e2e_port}" 180
  if [[ "${upstream_echo}" == "1" ]]; then
    wait_for_upstream_echo_check 150
  fi
  python3 "${repo_root}/tools/e2e_sandbox_regression.py" \
    "${endpoint}" "${test_workspace}/tool/action-tool"
  # The missing-worker-executable scenario must fail in the worker spawn with
  # the typed error before falling back, not as a generic setup failure.
  if grep -q 'guest persistent workers max=[1-9]' "${log}" &&
    ! grep -q 'persistent worker fallback key=.* err=ActionExecutableUnavailable' "${log}"; then
    echo "persistent worker spawn did not report ActionExecutableUnavailable" >&2
    return 1
  fi
  run_stress_workspace
  cleanup_e2e_server 0
  trap - EXIT

  if [[ "${ACTIOND_E2E_UPSTREAM_CACHE:-1}" == "1" ]]; then
    run_upstream_cache_e2e "${server}"
  fi
  if [[ "${ACTIOND_E2E_HYBRID:-1}" == "1" ]]; then
    run_hybrid_e2e "${server}"
  fi
  if [[ "${ACTIOND_E2E_EVICTION:-1}" == "1" ]]; then
    run_eviction_e2e "${server}"
  fi
}

case "${1:-}" in
  build)
    run_build_checks
    ;;
  vm)
    run_vm_e2e
    ;;
  all)
    run_build_checks
    run_vm_e2e
    ;;
  *)
    usage
    exit 2
    ;;
esac
