# actiond

`actiond` is a local Remote Execution API worker and cache for Bazel. On macOS,
Windows, and Linux it starts a small Linux VM and runs Bazel actions inside
that VM, so the host can act like a local Linux remote-execution worker.

The macOS ARM64, Windows ARM64/x86_64, and Linux ARM64/x86_64 releases include
zstd level 22 frames containing the matching VM kernel, initramfs, and Linux
runtime image.

## Why Use It?

- Correctness! Build actions run inside an empty chroot inside the VM.
  No nonhermetic dependencies can creep into the perfect sandbox.
- Security! Rust, Python, and NodeJS package ecosystems are built around giving arbitrary
  package authors RCE in your build environment. Actiond constrains them to a VM to thwart nefarious packages.
- Performance! the LLVM smoke build has measured about 20-30%
  faster through actiond than the comparable mac-host Bazel build.
- Save disk! No duplication of artifacts between CAS and output base(s)
- Better resource management! Multiple Bazel servers can point at one `actiond`
  worker/cache instead of each running too many local actions.

For implementation details, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Install

Download the latest macOS arm64 release:

```bash
curl -L \
  https://github.com/hermeticbuild/actiond/releases/latest/download/darwin-actiond_macos_arm64 \
  -o darwin-actiond_macos_arm64
curl -L \
  https://github.com/hermeticbuild/actiond/releases/latest/download/SHA256.txt \
  -o SHA256.txt
grep ' darwin-actiond_macos_arm64$' SHA256.txt | shasum -a 256 -c -
chmod +x darwin-actiond_macos_arm64
```

You can also download the binary from the
[GitHub releases page](https://github.com/hermeticbuild/actiond/releases).

## Start The Worker

```bash
./darwin-actiond_macos_arm64 serve-vm \
  --listen-unix="$HOME/.actiond/actiond.sock" \
  --root="$HOME/Library/Caches/actiond/vm"
```

`--listen-unix` serves the Remote Execution API on a Unix domain socket and,
without `--listen`, opens no TCP port. The socket's directory must belong to you
and have mode 0700 (no group or other permission bits, not a symlink);
`serve-vm` creates it that way when it is missing and refuses to start
otherwise. The socket itself gets mode 0600. A lock on `<socket>.lock` keeps a
second daemon from taking over a live socket; a socket left behind by a daemon
that was killed is replaced on the next start, and a clean stop removes it.
Socket paths are limited to 103 bytes on macOS and 107 on Linux.

`--root` stores the VM state, including the guest-owned CAS and ActionCache.
Reusing the same root keeps the local cache warm across worker restarts.
Only one daemon can use a root at a time: `serve-vm` holds an exclusive lock on
`<root>/actiond.lock` while it runs. A second daemon on the same root fails
with `--root ... is in use by another actiond (pid N)`, whatever its port. The
kernel drops the lock when the process exits, even after `kill -9`.

To run the worker in the background for every Bazel workspace on the machine,
see [Using actiond As A Shared Daemon](#using-actiond-as-a-shared-daemon).

### VM Options

`serve-vm` accepts these flags, as `--flag=value` or `--flag value`. Boolean
flags accept `on`/`true`/`1` and `off`/`false`/`0`.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8980`, none with `--listen-unix` | TCP address for the public gRPC listener. Given together with `--listen-unix`, the daemon serves on both. |
| `--listen-unix` | unset | Absolute path of a Unix socket to serve on, in a directory only you can reach (see [Start The Worker](#start-the-worker)). Without `--listen`, no TCP listener is opened. macOS and Linux hosts only; `windows-actiond` refuses it. |
| `--root` | `/tmp/actiond-vm` (`actiond-vm` on Windows) | Directory for VM state and the default CAS image. |
| `--memory-mib` | `512` | Guest memory. Raise it for compilers and JVM tools; 512 MiB is too small for many C++ and JVM builds and gets actions OOM-killed. |
| `--cpus` | `2` | Guest vCPUs, which bounds how many actions run in parallel. |
| `--cas-image` | under `--root` | Path of the guest-owned ext4 CAS image. |
| `--cas-image-size-mib` | `32768` | Size of a newly created CAS image. |
| `--cas-max-size` | `80%` | Cap on what the CAS and ActionCache may hold, as a percentage of the CAS image (`80%`) or a size (`20G`, `512M`; `K`, `M`, `G`, `T` are powers of 1024). Past it the guest evicts least recently used entries down to 90 % of the cap. See [CAS Eviction](#cas-eviction). |
| `--cas-min-age-s` | `10800` | Entries used more recently than this are not evicted unless the disk is critically full. The default matches Bazel's `--experimental_remote_cache_ttl`. |
| `--kernel` | embedded | Override the guest kernel image. |
| `--initramfs` | embedded | Override the guest initramfs, for example one built from a local `//vm:initramfs_aarch64`. |
| `--runtime-image` | embedded | Override the runtime SquashFS, for example one built from a local `//runtimes:runtimes_squashfs_aarch64`. |
| `--start-timeout-ms` | `30000` | How long to wait for the VM to start. |
| `--connect-timeout-ms` | `60000` | How long to wait for the guest gRPC server. |
| `--actiondfs-stats-path` | unset | Periodically write actiondfs counters to this file (requires a build with `--config=executor_timing_logs`). |
| `--default-libc` | `none` | libc runtime for actions whose platform has no `libc` property, for example `glibc2.35`. See [Runtime Selection](#runtime-selection). |
| `--default-shell` | `none` | Shell runtime (`bash`) for actions whose platform has no `requires-bash` property. |
| `--upstream` | unset | `host:port` (or `[ipv6]:port`) the guest may reach through a byte tunnel, for example `remote.buildbuddy.io:443`. The host keeps a few idle vsock connections open into the guest and dials only this address when the guest asks; DNS runs on the host and the guest does TLS itself. With it set, the guest reads the ActionCache and CAS through to this REAPI server: local hits first, upstream on a miss, inputs fetched before a local Execute. The read-through uploads nothing, and the upstream ActionCache is never written. Bazel's auth headers are forwarded per request; the daemon stores none. Until the tunnel is up, or while the upstream is unreachable, the guest serves local state only. Unset means no tunnel and no read-through. Not supported on Windows yet. |
| `--upstream-tls` | on | TLS to `--upstream`, verified against Mozilla's root certificates embedded in the guest. `off` speaks plaintext h2c and uncompressed ByteStream: only for tests and a local stand-in upstream such as a second actiond (see `tools/e2e.sh`), never for a remote server. |
| `--upstream-echo-check` | off | Debug: once the tunnel is up, the guest sends a payload through it and the host logs `upstream tunnel echo check ok` if it comes back unchanged. Point `--upstream` at an echo server. Requires `--upstream`. |
| `--scheduler` | off | Run Execute calls through the guest scheduler, which merges identical in-flight actions (also across Bazel servers sharing the daemon) and serves `WaitExecution`. Off runs each Execute on its own request. With `--upstream`, the scheduler is what sends actions to the upstream's remote execution. |
| `--execution-mode` | `remote-first` | Where the scheduler runs actions no `--routing-policy` rule places (requires `--scheduler=on`). `remote-first`: on the upstream; locally only when the upstream is offline or unreachable, rejects the action, or fails for an infrastructure reason (never when the action itself fails or exits non-zero). `local-first`: locally, spilling to the upstream when the local queue waits too long (`--local-slots`, `--spill-queue-wait-ms`, `--spill-queue-depth`). Without `--upstream` everything runs locally either way. |
| `--routing-policy` | `TestRunner` remote-preferred | Scheduler rules as inline `key = value` entries separated by `;`. Keys: `remote-only-mnemonic`, `remote-only-argv0-prefix`, `remote-only-target-prefix` (never run locally), `local-only-mnemonic`, `local-only-target-prefix` (never sent to the upstream), `remote-preferred-mnemonic` (upstream first, local fallback, in either mode). Each entry adds a value; `key =` clears that list. Precedence: a platform the VM cannot run (`OSFamily`, `Arch`), then remote-only, then local-only, then remote-preferred, then `--execution-mode`. At most 1024 bytes once base64-encoded. |

For example, on a 16-core machine with 64 GB of memory:

```bash
./darwin-actiond_macos_arm64 serve-vm \
  --listen-unix="$HOME/.actiond/actiond.sock" \
  --root="$HOME/Library/Caches/actiond/vm" \
  --memory-mib=24576 \
  --cpus=12
```

The Windows ARM64 and x86_64 release binaries use Host Compute System and
Hyper-V sockets. The Windows smoke runs the embedded guest artifacts:

```powershell
e2e\run_llvm_windows_vm_smoke.ps1
```

Windows requires Hyper-V. `windows-actiond` wraps the runtime SquashFS and
guest-owned ext4 CAS in fixed VHD files. The default VHD paths are under
`--root`; `--cas-image` can select another CAS VHD path.

The Linux releases embed zstd level 22 frames containing the matching QEMU
executable from `rules_qemu` and, on x86_64, `qboot.rom`. `linux-actiond`
expands QEMU, the Linux kernel, the initramfs, the runtime SquashFS, and
`qboot.rom` into sealed memfds. The guest-owned CAS remains a persistent ext4
file under `--root`. The QEMU process uses KVM, host CPU passthrough, and
`io_uring` for the CAS file.
The host kernel must support `io_uring`. `linux-actiond` requires read/write
access to `/dev/kvm` and `/dev/vhost-vsock`:

```bash
test -r /dev/kvm -a -w /dev/kvm
sudo modprobe vhost_vsock
./linux-actiond_linux_x86_64 serve-vm \
  --listen-unix="$HOME/.actiond/actiond.sock" \
  --root="$HOME/.cache/actiond/vm"
```

## Point Bazel At actiond

Bazel talks to actiond over its Unix socket. Bazel sends your remote
credentials (`--remote_header`, for example a BuildBuddy API key that actiond
forwards upstream) to whatever answers on the remote executor address, in
plaintext. On a loopback TCP port, any local process, another user's included,
can bind the port while actiond is not running and collect them; only you can
create or connect to a socket in your 0700 directory.

An rc file cannot expand `$HOME`, so the socket path goes in your own
`~/.bazelrc`, one line with your home directory spelled out
(`darwin-actiond service status` prints it):

```bazelrc
build:actiond --remote_executor=unix:/Users/me/.actiond/actiond.sock --remote_cache=unix:/Users/me/.actiond/actiond.sock
```

The rest of the config can live in the workspace `.bazelrc`:

```bazelrc
build:actiond --spawn_strategy=remote
build:actiond --genrule_strategy=remote
build:actiond --remote_local_fallback=false
build:actiond --remote_upload_local_results=false
build:actiond --noremote_cache_compression
```

Then build with:

```bash
bazel build --config=actiond //...
```

Bazel (checked with 9.1 and 9.4) accepts `unix:` targets for both flags and
speaks plaintext gRPC over the socket; nothing is resolved or dialed over the
network. `--remote_proxy=unix:PATH` with `grpc://` placeholder targets works too.
A daemon serving TCP (`--listen`) is reached with
`--remote_executor=grpc://127.0.0.1:8980 --remote_cache=grpc://127.0.0.1:8980`;
use that only where Bazel sends no credentials.

Your Bazel workspace still needs toolchains and platforms that can run in Linux.
`actiond` executes the actions Bazel sends it; it does not turn a macOS toolchain
into a Linux toolchain automatically.

## Using actiond As A Shared Daemon

On macOS, `darwin-actiond service` runs `serve-vm` as a per-user launchd agent:
one daemon, one cache, shared by every Bazel server (every worktree) on the
machine. It starts at login and launchd restarts it if it crashes.

### Install

```bash
darwin-actiond service install \
  --memory-mib=24576 --cpus=12 --default-libc=glibc2.35
```

Every flag after `install` is a `serve-vm` flag (see [VM Options](#vm-options)).
`install`:

1. Copies the binary you ran to `~/Library/Application Support/actiond/darwin-actiond`.
   The binary is self-contained (kernel, initramfs and runtime image are
   embedded and unpacked under `--root` on start) and carries its own
   signature, so the copy runs as is.
2. Writes `~/Library/LaunchAgents/dev.actiond.plist`. It runs `serve-vm` with
   your flags, relative paths made absolute and `--root` defaulting to
   `~/Library/Caches/actiond/vm`. launchd starts it at login (`RunAtLoad`),
   restarts it only after an unclean exit (`KeepAlive` / `SuccessfulExit` false),
   gives it 120 s to flush on stop (`ExitTimeOut`; launchd's default is 20 s),
   and appends its output to `~/Library/Logs/actiond/dev.actiond.log`.
3. Serves on the socket `~/.actiond/actiond.sock` (`--listen-unix=PATH` moves
   it) and opens no TCP port unless you pass `--listen=HOST:PORT`.
4. Loads it into `gui/<uid>`, waits until it answers on the socket, and prints
   the Bazel flags to use. The first start also creates the CAS image.

Running `install` again replaces the flags and the binary and restarts the
daemon. The flags are the whole configuration; there is no config file.

The flags are stored in the plist in plain text. Never put credentials there:
actiond needs none. With `--upstream`, Bazel's own auth headers (for example
`--remote_header=x-buildbuddy-api-key=...` in your `~/.bazelrc`) are forwarded
per request and never stored by the daemon.

`--label`, `--install-dir`, `--log` and `--launch-agents-dir`, given before the
`serve-vm` flags and to every other `service` command, override the defaults
(`dev.actiond` and the paths above), for example to run a second test daemon
next to the real one.

### Point Bazel at it

Use the `actiond` config from [Point Bazel At actiond](#point-bazel-at-actiond)
and add these so builds ride through a daemon restart or upgrade instead of
failing:

```bazelrc
build:actiond --remote_retries=10
build:actiond --remote_retry_max_delay=2s
build:actiond --experimental_remote_cache_eviction_retries=5
```

`stop` flushes the guest CAS before the daemon exits, so the cache survives a
restart. A restart takes a few seconds; Bazel's retries cover it (the e2e
scenario 8 restarts the daemon mid-build with these flags).

### Check it

```bash
darwin-actiond service status
```

It prints whether the agent is loaded and running, its pid, the socket and TCP
address (if any) and whether they answer `GetCapabilities`, the exact
`--remote_executor`/`--remote_cache` flags for your `~/.bazelrc`, the upstream,
the execution mode, the root, the uptime, and the binary, plist and log paths.
It exits 0 only when the daemon is running and answering, 3 when it is not
installed.

An agent installed before `--listen-unix` existed keeps its TCP-only flags
through `service upgrade`; run `service install` again (without `--listen`) to
move it to the socket, then switch your `~/.bazelrc` line.

### What did my build do?

```bash
darwin-actiond stats --last          # the most recently finished Bazel invocation
darwin-actiond stats --list          # recent invocations: start time and totals
darwin-actiond stats --invocation=<id> --json
```

For one invocation (Bazel's `--invocation_id`), `stats` shows how many actions
ran locally or remotely, came from a cache, were merged with an identical running
action or spilled to the upstream, the fallbacks by reason, ActionCache hits
(local and upstream) and misses, and the bytes Bazel uploaded and downloaded
and the daemon fetched from or uploaded to the upstream. `--listen` (`unix:PATH`
or `host:port`) defaults to the installed daemon's socket, or its TCP address
when it has none. The daemon keeps the last 128 invocations in memory; a
restart forgets them.

An invocation counts as finished when it has no call in flight and either every
connection that carried its calls has closed (Bazel closes them when the command
ends) or the daemon has seen no call from it for 5 s. `--last` shows the most
recently finished invocation, or the most recent one while all are running.
Requests that carry no Bazel invocation id are kept together; they are not a
build, so `--last` never shows them and `--list` prints them on a separate
line after the invocations (`"unattributed"` in `--list --json`, `null` when
there are none).

### Stop, start, upgrade, uninstall

```bash
darwin-actiond service stop       # SIGTERM, waits for the flush and exit; stays stopped until start or next login
darwin-actiond service start
darwin-actiond service restart
bazel-bin/cmd/darwin-actiond/darwin-actiond service upgrade   # install this binary, keep the flags, restart
darwin-actiond service uninstall  # stop and remove the plist
```

`uninstall` leaves the binary, the root (cache) and the log in place. Delete
`~/Library/Caches/actiond/vm` yourself to drop the cache.

`service` is macOS only for now; `linux-actiond service` says so.

## CAS Eviction

The guest keeps the CAS and ActionCache under a size cap (`--cas-max-size`,
80 % of the CAS image by default), so the image never fills up. When what it
holds passes the cap, it removes the least recently used blobs and ActionCache
entries in one batch, down to 90 % of the cap, and logs one
`cas eviction: ... batch freed ...` line per batch. Last use is tracked in memory: reads,
`FindMissingBlobs` answers, uploads, outputs and cache hits all count. It is
written back to the files' access times every 15 minutes and when the VM
stops, so the order survives a restart approximately.

Nothing in use is evicted. A batch never removes:

- anything used within `--cas-min-age-s` (3 hours by default), unless the disk
  is critically full: a write failed for lack of space, or less than 2 % of the
  image (at most 1 GiB) is free;
- a blob being uploaded, fetched from `--upstream`, or stored as an action
  output;
- the Action, Command and whole input tree of an execution that is queued,
  running locally (including its actiondfs mount and persistent-worker files),
  or uploading inputs for a remote execution. Executions sharing the daemon
  across Bazel servers each hold their own.

What Bazel can rely on:

- `FindMissingBlobs` is truthful, and a blob it reports present, or that Bazel
  uploaded, stays for at least `--cas-min-age-s`. That is the assumption
  Bazel's `--experimental_remote_cache_ttl` (also 3 hours) makes about outputs
  it did not download with `--remote_download_minimal` or `toplevel`.
- A cached result (`GetActionResult`, or a cache hit in `Execute`) is returned
  only while every blob it names is present: locally, or on the upstream for a
  result that came from there. Otherwise it is a miss, the entry is dropped,
  and Bazel runs the action again.
- An `Execute` whose inputs were evicted since Bazel checked fails with
  `FAILED_PRECONDITION` and `MISSING` violations, so Bazel uploads them again
  and retries.
- When the disk is critically full the minimum age no longer applies. A blob
  Bazel was told about can then disappear mid-build; Bazel reports a lost input
  and, with `--experimental_remote_cache_eviction_retries` (5 by default since
  Bazel 8), retries the build, which re-runs the actions whose outputs were
  lost. Keep `--cas-max-size` well below the image size so this stays rare.
- A write that finds the disk full evicts and retries. If everything left is
  in use, the request fails with `RESOURCE_EXHAUSTED` and says so; raise
  `--cas-image-size-mib` (for a new image) or lower the build's footprint.

The counters (`cas_eviction_bytes_used`, `cas_eviction_bytes_cap`,
`cas_eviction_evicted_blobs`, `cas_eviction_evicted_bytes`,
`cas_eviction_pins_held`, `cas_eviction_action_results_dropped_missing`,
`cas_eviction_last_batch_ms` and others) are part of the guest stats written
to `--actiondfs-stats-path`.

## Runtime Selection

The embedded runtime image currently includes:

- `glibc2.31`
- `glibc2.35`
- `glibc2.39`
- `bash`

Actions that are not fully hermetic and need a glibc can request one be mounted into their chroot via execution property:

```python
exec_properties = {"libc": "glibc2.35"}
```

Unsupported libc names fail explicitly.

Actions that invoke a Bash script can request the embedded Bash runtime with
the `requires-bash` exec property:

```python
exec_properties = {"requires-bash": ""}
```

For a whole build, Bazel can inject the same property globally:

```bash
--remote_default_exec_properties=requires-bash=
```

Bazel ignores `--remote_default_exec_properties` for actions whose execution
platform sets its own `exec_properties`. To use such a platform unchanged, set
the runtimes on the worker instead:

```bash
darwin-actiond serve-vm --default-libc=glibc2.35 --default-shell=bash
```

The defaults apply only when the action's platform omits the property. An
explicit `libc` on the action, including `libc=none`, still decides; likewise
`requires-bash=none` keeps the Bash runtime out of an action when
`--default-shell=bash` is set.

## Build From Source

Most users should use releases. Source builds are mainly for development:

```bash
bazel build --config=remote -c opt //cmd/darwin-actiond
bazel build --config=remote -c opt //cmd/linux-actiond:linux-actiond_linux_arm64
bazel build --config=remote -c opt //cmd/linux-actiond:linux-actiond_linux_x86_64
```

The Virtualization framework only runs a VM for a binary signed with the
`com.apple.security.virtualization` entitlement. The Bazel build does that
itself: `//cmd/darwin-actiond` is ad-hoc signed with `rcodesign` and the
entitlement embedded, no Apple developer account needed. Check it with
`codesign -dv --entitlements - bazel-bin/cmd/darwin-actiond/darwin-actiond`.

To install a source build as the shared daemon, run it from `bazel-bin`; it
copies itself to a stable location (see
[Using actiond As A Shared Daemon](#using-actiond-as-a-shared-daemon)):

```bash
bazel build --config=remote -c opt //cmd/darwin-actiond
bazel-bin/cmd/darwin-actiond/darwin-actiond service install --memory-mib=8192 --cpus=6
# later, after pulling and rebuilding:
bazel-bin/cmd/darwin-actiond/darwin-actiond service upgrade
```

Normal contributor checks:

```bash
bazel build --config=remote //...
bazel test --config=remote //...
```

The macOS and Linux VM e2e harness is:

```bash
tools/e2e.sh vm
```
