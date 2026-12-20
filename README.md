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
  --listen=127.0.0.1:8980 \
  --root="$HOME/Library/Caches/actiond/vm"
```

`--root` stores the VM state, including the guest-owned CAS and ActionCache.
Reusing the same root keeps the local cache warm across worker restarts.

### VM Options

`serve-vm` accepts these flags, as `--flag=value` or `--flag value`. Boolean
flags accept `on`/`true`/`1` and `off`/`false`/`0`.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8980` | Address for the public gRPC listener. |
| `--root` | `/tmp/actiond-vm` (`actiond-vm` on Windows) | Directory for VM state and the default CAS image. |
| `--memory-mib` | `512` | Guest memory. Raise it for compilers and JVM tools; 512 MiB is too small for many C++ and JVM builds and gets actions OOM-killed. |
| `--cpus` | `2` | Guest vCPUs, which bounds how many actions run in parallel. |
| `--cas-image` | under `--root` | Path of the guest-owned ext4 CAS image. |
| `--cas-image-size-mib` | `32768` | Size of a newly created CAS image. |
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
  --listen=127.0.0.1:8980 \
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
  --listen=127.0.0.1:8980 \
  --root="$HOME/.cache/actiond/vm"
```

## Point Bazel At actiond

Add a config like this to your workspace `.bazelrc`:

```bazelrc
build:actiond --remote_executor=grpc://127.0.0.1:8980
build:actiond --remote_cache=grpc://127.0.0.1:8980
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

Your Bazel workspace still needs toolchains and platforms that can run in Linux.
`actiond` executes the actions Bazel sends it; it does not turn a macOS toolchain
into a Linux toolchain automatically.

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

Normal contributor checks:

```bash
bazel build --config=remote //...
bazel test --config=remote //...
```

The macOS and Linux VM e2e harness is:

```bash
tools/e2e.sh vm
```
