const builtin = @import("builtin");
const std = @import("std");
const control_protocol = @import("control_protocol.zig");
const control_transport_fd = @import("control_transport_fd.zig");
const grpc_vsock_bridge = @import("grpc_vsock_bridge.zig");
const guest_upstream = @import("guest_upstream.zig");
const cas_eviction = @import("cas_eviction.zig");
const root_lock = @import("root_lock.zig");
const routing_policy = @import("routing_policy.zig");
const runtime_defaults = @import("runtime_defaults.zig");
const scheduler = @import("scheduler.zig");
const unix_socket = @import("unix_socket.zig");
const upstream_tunnel = @import("upstream_tunnel.zig");
const zstd = @import("zstd.zig");
const zstd_test = if (builtin.is_test) @import("c") else struct {};

const max_compressed_initramfs_bytes = 128 * 1024 * 1024;
const max_raw_initramfs_bytes = 512 * 1024 * 1024;
const max_compressed_kernel_bytes = 128 * 1024 * 1024;
const max_raw_kernel_bytes = 512 * 1024 * 1024;
const max_raw_runtime_image_bytes = 2 * 1024 * 1024 * 1024;
var next_embedded_asset_temp_id = std.atomic.Value(u64).init(0);

pub const ResolvedAssets = struct {
    kernel: []const u8 = "",
    initramfs: []const u8 = "",
    runtime_image: []const u8 = "",
    owned_kernel: ?[]u8 = null,
    owned_initramfs: ?[]u8 = null,
    owned_runtime_image: ?[]u8 = null,

    pub fn deinit(self: *ResolvedAssets, allocator: std.mem.Allocator) void {
        if (self.owned_kernel) |path| allocator.free(path);
        if (self.owned_initramfs) |path| allocator.free(path);
        if (self.owned_runtime_image) |path| allocator.free(path);
        self.* = undefined;
    }
};

pub const PreparedVm = struct {
    root_dir: std.Io.Dir,
    /// Exclusive for as long as this daemon runs (`root_lock`).
    root_lock: ?root_lock.Lock = null,
    /// `--listen-unix`: claimed (directory checked, socket lock held) up
    /// front; bound once the guest is up.
    unix_endpoint: ?unix_socket.Endpoint = null,
    assets: ResolvedAssets = .{},
    cas_image_path: []const u8 = "",
    owned_cas_image_path: ?[]u8 = null,
    boot_kernel_path: []const u8 = "",
    owned_boot_kernel_path: ?[]u8 = null,
    boot_initramfs_path: []const u8 = "",
    owned_boot_initramfs_path: ?[]u8 = null,
    format_cas_image: bool = false,

    pub fn deinit(self: *PreparedVm, io: std.Io, allocator: std.mem.Allocator) void {
        if (self.owned_boot_initramfs_path) |path| allocator.free(path);
        if (self.owned_boot_kernel_path) |path| allocator.free(path);
        self.assets.deinit(allocator);
        if (self.owned_cas_image_path) |path| allocator.free(path);
        if (self.unix_endpoint) |*endpoint| endpoint.release(io);
        if (self.root_lock) |*lock| lock.release(io);
        self.root_dir.close(io);
        self.* = undefined;
    }
};

pub fn prepareVm(
    io: std.Io,
    allocator: std.mem.Allocator,
    options: ServeVmOptions,
    comptime embedded_assets: type,
) !PreparedVm {
    var prepared = try prepareVmStorage(io, allocator, options);
    errdefer prepared.deinit(io, allocator);

    prepared.assets = try resolveAssets(io, allocator, prepared.root_dir, options, embedded_assets);
    prepared.owned_boot_kernel_path = try prepareBootKernel(io, allocator, prepared.root_dir, prepared.assets.kernel);
    prepared.boot_kernel_path = prepared.owned_boot_kernel_path orelse prepared.assets.kernel;
    prepared.owned_boot_initramfs_path = try prepareBootInitramfs(io, allocator, prepared.root_dir, prepared.assets.initramfs);
    prepared.boot_initramfs_path = prepared.owned_boot_initramfs_path orelse prepared.assets.initramfs;
    return prepared;
}

pub fn prepareVmStorage(
    io: std.Io,
    allocator: std.mem.Allocator,
    options: ServeVmOptions,
) !PreparedVm {
    var prepared: PreparedVm = .{
        .root_dir = try std.Io.Dir.cwd().createDirPathOpen(io, options.root, .{}),
    };
    errdefer prepared.deinit(io, allocator);

    // Before anything under the root is touched: the CAS image, the
    // materialized assets and the guest state belong to one daemon.
    var holder_pid: ?u32 = null;
    prepared.root_lock = root_lock.acquire(io, prepared.root_dir, &holder_pid) catch |err| {
        // (Not under test: an error log fails the test that provokes it.)
        if (err == error.RootInUse and !builtin.is_test) {
            if (holder_pid) |pid| {
                std.log.err("--root {s} is in use by another actiond (pid {d}); stop it first or pick another --root", .{ options.root, pid });
            } else {
                std.log.err("--root {s} is in use by another actiond; stop it first or pick another --root", .{options.root});
            }
        }
        return err;
    };

    // Before the VM boots, so a bad socket directory fails fast. The socket
    // has its own lock: two daemons on different roots must not share it.
    if (options.listen_unix) |path| {
        prepared.unix_endpoint = unix_socket.Endpoint.claim(io, path, &holder_pid) catch |err| {
            if (!builtin.is_test) {
                if (err == error.UnixSocketInUse and holder_pid != null) {
                    std.log.err("--listen-unix={s}: in use by another actiond (pid {d}); stop it first or pick another path", .{ path, holder_pid.? });
                } else if (unix_socket.describeError(err)) |text| {
                    std.log.err("--listen-unix={s}: {s}", .{ path, text });
                }
            }
            return err;
        };
    }

    if (options.cas_image) |path| {
        prepared.cas_image_path = path;
    } else {
        prepared.owned_cas_image_path = try std.fs.path.join(allocator, &.{ options.root, "cas.ext4" });
        prepared.cas_image_path = prepared.owned_cas_image_path.?;
    }
    prepared.format_cas_image = try ensureCasImageFile(io, prepared.cas_image_path, options.cas_image_size_mib);
    return prepared;
}

pub fn resolveAssets(
    io: std.Io,
    allocator: std.mem.Allocator,
    root_dir: std.Io.Dir,
    options: ServeVmOptions,
    comptime embedded: type,
) !ResolvedAssets {
    var resolved: ResolvedAssets = .{};
    errdefer resolved.deinit(allocator);

    if (options.kernel) |path| {
        resolved.kernel = path;
    } else {
        resolved.owned_kernel = try materializeEmbeddedZstdAsset(io, allocator, root_dir, "linux_kernel", embedded.kernel_zstd, max_raw_kernel_bytes);
        resolved.kernel = resolved.owned_kernel.?;
    }
    if (options.initramfs) |path| {
        resolved.initramfs = path;
    } else {
        resolved.owned_initramfs = try materializeEmbeddedZstdAsset(io, allocator, root_dir, "initramfs.cpio", embedded.initramfs_zstd, max_raw_initramfs_bytes);
        resolved.initramfs = resolved.owned_initramfs.?;
    }
    if (options.runtime_image) |path| {
        resolved.runtime_image = path;
    } else {
        resolved.owned_runtime_image = try materializeEmbeddedZstdAsset(io, allocator, root_dir, "runtimes.sqfs", embedded.runtime_image_zstd, max_raw_runtime_image_bytes);
        resolved.runtime_image = resolved.owned_runtime_image.?;
    }
    return resolved;
}

fn materializeEmbeddedZstdAsset(
    io: std.Io,
    allocator: std.mem.Allocator,
    root_dir: std.Io.Dir,
    name: []const u8,
    compressed: []const u8,
    max_raw_bytes: u64,
) ![]u8 {
    const raw = try zstd.decompressAlloc(allocator, compressed, max_raw_bytes);
    defer allocator.free(raw);
    return materializeEmbeddedAsset(io, allocator, root_dir, name, raw);
}

fn materializeEmbeddedAsset(
    io: std.Io,
    allocator: std.mem.Allocator,
    root_dir: std.Io.Dir,
    name: []const u8,
    bytes: []const u8,
) ![]u8 {
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &hash, .{});
    const output_rel = try std.fmt.allocPrint(allocator, "embedded/{s}-{s}", .{ name, std.fmt.bytesToHex(hash, .lower) });
    defer allocator.free(output_rel);

    return materializeEmbeddedFileWithHash(io, allocator, root_dir, output_rel, bytes, &hash);
}

fn materializeEmbeddedFileWithHash(
    io: std.Io,
    allocator: std.mem.Allocator,
    root_dir: std.Io.Dir,
    output_rel: []const u8,
    bytes: []const u8,
    hash: *const [32]u8,
) ![]u8 {
    const parent = std.fs.path.dirname(output_rel) orelse ".";
    if (!std.mem.eql(u8, parent, ".")) try root_dir.createDirPath(io, parent);

    if (root_dir.statFile(io, output_rel, .{})) |stat| {
        if (stat.kind == .file and stat.size == bytes.len and try embeddedAssetMatches(io, root_dir, output_rel, hash)) {
            return absoluteSubPath(io, allocator, root_dir, output_rel);
        }
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    if (comptime builtin.os.tag == .windows) {
        var output = try root_dir.createFile(io, output_rel, .{ .truncate = true });
        defer output.close(io);
        try writeEmbeddedAsset(io, output, bytes);
        return absoluteSubPath(io, allocator, root_dir, output_rel);
    }

    var output: std.Io.File = undefined;
    const temp_path = while (true) {
        const id = next_embedded_asset_temp_id.fetchAdd(1, .monotonic);
        const path = try std.fmt.allocPrint(allocator, "{s}/.asset-{d}", .{ parent, id });
        output = root_dir.createFile(io, path, .{ .exclusive = true }) catch |err| switch (err) {
            error.PathAlreadyExists => {
                allocator.free(path);
                continue;
            },
            else => |e| {
                allocator.free(path);
                return e;
            },
        };
        break path;
    };
    defer allocator.free(temp_path);
    errdefer root_dir.deleteFile(io, temp_path) catch {};
    var output_open = true;
    defer if (output_open) output.close(io);
    try writeEmbeddedAsset(io, output, bytes);
    try output.sync(io);
    output.close(io);
    output_open = false;
    root_dir.renamePreserve(temp_path, root_dir, output_rel, io) catch |err| switch (err) {
        error.PathAlreadyExists => {
            if (try embeddedAssetMatches(io, root_dir, output_rel, hash)) {
                try root_dir.deleteFile(io, temp_path);
            } else {
                try root_dir.rename(temp_path, root_dir, output_rel, io);
            }
        },
        else => |e| return e,
    };
    return absoluteSubPath(io, allocator, root_dir, output_rel);
}

fn writeEmbeddedAsset(io: std.Io, file: std.Io.File, bytes: []const u8) !void {
    const chunk_size = 64 * 1024;
    var offset: usize = 0;
    while (offset < bytes.len) {
        const end = @min(offset + chunk_size, bytes.len);
        try file.writePositionalAll(io, bytes[offset..end], offset);
        offset = end;
    }
}

fn embeddedAssetMatches(
    io: std.Io,
    root_dir: std.Io.Dir,
    path: []const u8,
    expected_hash: *const [32]u8,
) !bool {
    var file = try root_dir.openFile(io, path, .{});
    defer file.close(io);

    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var hash_buffer: [64 * 1024]u8 = undefined;
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    while (true) {
        const len = try file_reader.interface.readSliceShort(&hash_buffer);
        hasher.update(hash_buffer[0..len]);
        if (len != hash_buffer.len) break;
    }
    var actual_hash: [32]u8 = undefined;
    hasher.final(&actual_hash);
    return std.mem.eql(u8, &actual_hash, expected_hash);
}

pub const default_listen = "127.0.0.1:8980";

pub const ServeVmOptions = struct {
    /// TCP `host:port`; null opens no TCP listener. Defaults to
    /// `default_listen` unless `--listen-unix` is given without `--listen`.
    listen: ?[]const u8 = default_listen,
    /// `--listen-unix=PATH`: also (or, without `--listen`, only) serve on
    /// this Unix socket, in a directory only this user can reach
    /// (`unix_socket`). macOS and Linux hosts.
    listen_unix: ?[]const u8 = null,
    root: []const u8 = if (builtin.os.tag == .windows) "actiond-vm" else "/tmp/actiond-vm",
    cas_image: ?[]const u8 = null,
    cas_image_size_mib: u64 = 32 * 1024,
    kernel: ?[]const u8 = null,
    initramfs: ?[]const u8 = null,
    runtime_image: ?[]const u8 = null,
    memory_mib: u64 = 512,
    cpus: u32 = 2,
    start_timeout_ms: u32 = 30_000,
    connect_timeout_ms: u32 = 60_000,
    actiondfs_stats_path: ?[]const u8 = null,
    /// Runtimes for actions whose platform omits `libc` / `requires-bash`.
    runtime_defaults: runtime_defaults.RuntimeDefaults = .{},
    /// `host:port` the guest may reach through the upstream tunnel. Null
    /// disables the tunnel.
    upstream: ?[]const u8 = null,
    /// Debug: once the tunnel is up, have the guest send a payload through it
    /// and expect it echoed back (point `upstream` at an echo server).
    upstream_echo_check: bool = false,
    /// TLS to the upstream (`--upstream-tls=on|off`). Off is plaintext h2c,
    /// for tests and local stand-in upstreams only.
    upstream_tls: bool = true,
    /// Execution scheduler in the guest (hybrid task 3.2): `--scheduler=on|off`.
    scheduler: bool = false,
    /// Scheduler routing policy text, inline (`key = value` entries separated
    /// by `;`; see `routing_policy.Policy.parse`). Null uses the default.
    /// Inline only: it travels base64url-encoded on the kernel command line,
    /// limited to `scheduler.CmdlineOptions.max_routing_policy_base64_len`.
    routing_policy: ?[]const u8 = null,
    /// What actions no routing-policy rule places get
    /// (`--execution-mode=remote-first|local-first`); null keeps the guest
    /// default, remote-first. Needs the scheduler.
    execution_mode: ?routing_policy.ExecutionMode = null,
    /// Local execution slots in the guest; null means one per guest CPU.
    local_slots: ?u32 = null,
    /// Queued `either` work spills to the upstream after waiting this long;
    /// null keeps the default (2000), 0 disables.
    spill_queue_wait_ms: ?u64 = null,
    /// ... or when its invocation has more than this many queued; null means
    /// twice the slot count, 0 disables.
    spill_queue_depth: ?u32 = null,
    /// How long uploaded input trees are trusted to stay upstream; null
    /// keeps the default (1800).
    remote_memo_ttl_s: ?u64 = null,
    /// Guest CAS eviction cap (`--cas-max-size=<N>%|<bytes>[KMGT]`), of
    /// the CAS image; null keeps the guest default (80%).
    cas_max_size: ?cas_eviction.Cap = null,
    /// Blobs and cache entries used more recently than this are not
    /// evicted unless the disk is critically full; null keeps the guest
    /// default (10800, three hours).
    cas_min_age_s: ?u32 = null,
};

/// Guest options passed on the kernel command line, each with a leading
/// space. Every host appends this one string after its own boot arguments;
/// add new guest options here. Caller frees.
pub fn guestKernelArgs(allocator: std.mem.Allocator, options: ServeVmOptions) ![]u8 {
    const defaults = try options.runtime_defaults.kernelArgs(allocator);
    defer allocator.free(defaults);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, defaults);
    if (options.scheduler) try out.appendSlice(allocator, " " ++ scheduler.cmdline_token);
    const Keys = scheduler.CmdlineOptions;
    if (options.routing_policy) |text| {
        const encoder = Keys.base64.Encoder;
        try out.print(allocator, " {s}=", .{Keys.routing_policy_key});
        const encoded = try out.addManyAsSlice(allocator, encoder.calcSize(text.len));
        _ = encoder.encode(encoded, text);
    }
    if (options.execution_mode) |mode| try out.print(allocator, " {s}={s}", .{ Keys.execution_mode_key, mode.name() });
    if (options.local_slots) |value| try out.print(allocator, " {s}={d}", .{ Keys.local_slots_key, value });
    if (options.spill_queue_wait_ms) |value| try out.print(allocator, " {s}={d}", .{ Keys.spill_wait_ms_key, value });
    if (options.spill_queue_depth) |value| try out.print(allocator, " {s}={d}", .{ Keys.spill_depth_key, value });
    if (options.remote_memo_ttl_s) |value| try out.print(allocator, " {s}={d}", .{ Keys.remote_memo_ttl_s_key, value });
    if (options.upstream != null) try out.appendSlice(allocator, guest_upstream.kernelArg(if (options.upstream_tls) .tls else .plaintext));
    const EvictionKeys = cas_eviction.CmdlineOptions;
    if (options.cas_max_size) |cap| try out.print(allocator, " {s}={f}", .{ EvictionKeys.cap_key, cap });
    if (options.cas_min_age_s) |value| try out.print(allocator, " {s}={d}", .{ EvictionKeys.min_age_key, value });
    return out.toOwnedSlice(allocator);
}

/// Rejects policy text the guest could not use: unparseable, or too long
/// for the kernel command line once encoded.
fn validateRoutingPolicy(text: []const u8) !void {
    if (scheduler.CmdlineOptions.base64.Encoder.calcSize(text.len) > scheduler.CmdlineOptions.max_routing_policy_base64_len) {
        return error.RoutingPolicyTooLong;
    }
    var buffer: [16 * 1024]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&buffer);
    var policy = routing_policy.Policy.parse(fixed.allocator(), text, null) catch |err| switch (err) {
        error.OutOfMemory => return error.RoutingPolicyTooLong,
        else => return error.InvalidRoutingPolicy,
    };
    policy.deinit();
}

/// Every boolean serve-vm flag accepts the same words.
const parseOnOff = parseBool;

const ServeVmOption = enum {
    listen,
    @"listen-unix",
    root,
    @"cas-image",
    @"cas-image-size-mib",
    kernel,
    initramfs,
    @"runtime-image",
    @"memory-mib",
    cpus,
    @"start-timeout-ms",
    @"connect-timeout-ms",
    @"actiondfs-stats-path",
    @"default-libc",
    @"default-shell",
    upstream,
    @"upstream-echo-check",
    @"upstream-tls",
    scheduler,
    @"routing-policy",
    @"execution-mode",
    @"local-slots",
    @"spill-queue-wait-ms",
    @"spill-queue-depth",
    @"remote-memo-ttl-s",
    @"cas-max-size",
    @"cas-min-age-s",
};

pub fn parseServeVmArgs(args: []const []const u8) !ServeVmOptions {
    var options: ServeVmOptions = .{};
    var listen_given = false;
    var i: usize = 0;
    while (i < args.len) {
        const arg = args[i];
        i += 1;

        if (!std.mem.startsWith(u8, arg, "--")) return error.UnknownServeArgument;
        const equals = std.mem.indexOfScalar(u8, arg, '=');
        const name = arg[2 .. equals orelse arg.len];
        const option = std.meta.stringToEnum(ServeVmOption, name) orelse return error.UnknownServeArgument;
        const value = if (equals) |index|
            arg[index + 1 ..]
        else if (option == .@"upstream-echo-check")
            "true"
        else value: {
            if (i >= args.len) return error.MissingServeArgumentValue;
            defer i += 1;
            break :value args[i];
        };

        switch (option) {
            .listen => {
                _ = std.Io.net.IpAddress.parseLiteral(value) catch return error.InvalidListenAddress;
                options.listen = value;
                listen_given = true;
            },
            .@"listen-unix" => {
                try unix_socket.validatePath(value);
                options.listen_unix = value;
            },
            .root => options.root = value,
            .@"cas-image" => options.cas_image = value,
            .@"cas-image-size-mib" => options.cas_image_size_mib = try std.fmt.parseInt(u64, value, 10),
            .kernel => options.kernel = value,
            .initramfs => options.initramfs = value,
            .@"runtime-image" => options.runtime_image = value,
            .@"memory-mib" => options.memory_mib = try std.fmt.parseInt(u64, value, 10),
            .cpus => options.cpus = try std.fmt.parseInt(u32, value, 10),
            .@"start-timeout-ms" => options.start_timeout_ms = try std.fmt.parseInt(u32, value, 10),
            .@"connect-timeout-ms" => options.connect_timeout_ms = try std.fmt.parseInt(u32, value, 10),
            .@"actiondfs-stats-path" => options.actiondfs_stats_path = value,
            .@"default-libc" => options.runtime_defaults.libc = try runtime_defaults.parseLibc(value),
            .@"default-shell" => options.runtime_defaults.shell = try runtime_defaults.parseShell(value),
            .upstream => options.upstream = value,
            .@"upstream-echo-check" => options.upstream_echo_check = try parseBool(value),
            .@"upstream-tls" => options.upstream_tls = try parseBool(value),
            .scheduler => options.scheduler = try parseOnOff(value),
            .@"routing-policy" => {
                try validateRoutingPolicy(value);
                options.routing_policy = value;
            },
            .@"execution-mode" => options.execution_mode = routing_policy.ExecutionMode.parse(value) orelse return error.InvalidServeArgumentValue,
            .@"local-slots" => options.local_slots = try std.fmt.parseInt(u32, value, 10),
            .@"spill-queue-wait-ms" => options.spill_queue_wait_ms = try std.fmt.parseInt(u64, value, 10),
            .@"spill-queue-depth" => options.spill_queue_depth = try std.fmt.parseInt(u32, value, 10),
            .@"remote-memo-ttl-s" => options.remote_memo_ttl_s = try std.fmt.parseInt(u64, value, 10),
            .@"cas-max-size" => options.cas_max_size = cas_eviction.Cap.parse(value) catch return error.InvalidServeArgumentValue,
            .@"cas-min-age-s" => options.cas_min_age_s = try std.fmt.parseInt(u32, value, 10),
        }
    }
    if (options.upstream) |upstream| {
        _ = try upstream_tunnel.parseAddress(upstream);
    } else if (options.upstream_echo_check) {
        return error.UpstreamEchoCheckRequiresUpstream;
    }
    if (options.execution_mode != null and !options.scheduler) return error.ExecutionModeRequiresScheduler;
    // A Unix socket alone opens no TCP port; `--listen` adds one.
    if (options.listen_unix != null and !listen_given) options.listen = null;
    return options;
}

/// `parseServeVmArgs`, logging a sentence for the socket errors first.
pub fn parseServeVmArgsOrExplain(args: []const []const u8) !ServeVmOptions {
    return parseServeVmArgs(args) catch |err| {
        if (unix_socket.describeError(err)) |text| std.log.err("--listen-unix: {s}", .{text});
        return err;
    };
}

/// How a client reaches the daemon `options` describes, in the form
/// `cli_stats` takes: `unix:PATH` when it has a socket, else its TCP address.
pub fn clientAddress(allocator: std.mem.Allocator, options: ServeVmOptions) ![]const u8 {
    if (options.listen_unix) |path| return std.fmt.allocPrint(allocator, "unix:{s}", .{path});
    return allocator.dupe(u8, options.listen orelse return error.NoListener);
}

/// `on`/`true`/`1` or `off`/`false`/`0`.
fn parseBool(value: []const u8) !bool {
    inline for (.{ "on", "true", "1" }) |word| if (std.mem.eql(u8, value, word)) return true;
    inline for (.{ "off", "false", "0" }) |word| if (std.mem.eql(u8, value, word)) return false;
    return error.InvalidServeArgumentValue;
}

pub fn prepareBootInitramfs(
    io: std.Io,
    allocator: std.mem.Allocator,
    root_dir: std.Io.Dir,
    initramfs_path: []const u8,
) !?[]u8 {
    return prepareZstdBootFile(
        io,
        allocator,
        root_dir,
        initramfs_path,
        "initramfs",
        "cpio",
        max_compressed_initramfs_bytes,
        max_raw_initramfs_bytes,
    );
}

pub fn prepareBootKernel(
    io: std.Io,
    allocator: std.mem.Allocator,
    root_dir: std.Io.Dir,
    kernel_path: []const u8,
) !?[]u8 {
    return prepareZstdBootFile(
        io,
        allocator,
        root_dir,
        kernel_path,
        "kernel",
        "Image",
        max_compressed_kernel_bytes,
        max_raw_kernel_bytes,
    );
}

fn prepareZstdBootFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    root_dir: std.Io.Dir,
    path: []const u8,
    artifact_name: []const u8,
    raw_extension: []const u8,
    max_compressed_bytes: u64,
    max_raw_bytes: u64,
) !?[]u8 {
    const read_limit = if (max_raw_bytes > max_compressed_bytes) max_raw_bytes else max_compressed_bytes;
    const compressed = try std.Io.Dir.cwd().readFileAlloc(
        io,
        path,
        allocator,
        .limited(read_limit),
    );
    defer allocator.free(compressed);

    if (!zstd.isFrame(compressed)) {
        if (std.mem.endsWith(u8, path, ".zst")) return error.InvalidCompressedBootArtifact;
        return null;
    }
    if (compressed.len > max_compressed_bytes) return error.FileTooBig;

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(compressed, &digest, .{});
    const digest_hex = std.fmt.bytesToHex(digest, .lower);
    const output_rel = try std.fmt.allocPrint(allocator, "boot/{s}-{s}.{s}", .{ artifact_name, digest_hex, raw_extension });
    defer allocator.free(output_rel);

    try root_dir.createDirPath(io, "boot");
    if (root_dir.statFile(io, output_rel, .{})) |stat| {
        if (stat.kind == .file) return try absoluteSubPath(io, allocator, root_dir, output_rel);
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    const raw = zstd.decompressAlloc(allocator, compressed, max_raw_bytes) catch |err| switch (err) {
        error.InvalidZstdFrame => return error.InvalidCompressedBootArtifact,
        error.UnknownZstdContentSize => return error.UnknownCompressedBootArtifactSize,
        else => |e| return e,
    };
    defer allocator.free(raw);

    var file = try root_dir.createFile(io, output_rel, .{ .truncate = true });
    defer file.close(io);
    var file_buffer: [128 * 1024]u8 = undefined;
    var file_writer = file.writer(io, &file_buffer);
    try file_writer.interface.writeAll(raw);
    try file_writer.interface.flush();

    return try absoluteSubPath(io, allocator, root_dir, output_rel);
}

pub fn absolutePath(io: std.Io, allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    if (std.fs.path.isAbsolute(path)) {
        return std.Io.Dir.realPathFileAbsoluteAlloc(io, path, allocator) catch allocator.dupe(u8, path);
    }
    if (std.Io.Dir.cwd().realPathFileAlloc(io, path, allocator)) |absolute_path| return absolute_path else |_| {}

    var cwd_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const cwd_len = try std.Io.Dir.cwd().realPath(io, &cwd_buffer);
    return std.fs.path.join(allocator, &.{ cwd_buffer[0..cwd_len], path });
}

pub fn absoluteSubPath(
    io: std.Io,
    allocator: std.mem.Allocator,
    root_dir: std.Io.Dir,
    sub_path: []const u8,
) ![]u8 {
    var root_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const root_len = try root_dir.realPath(io, &root_buffer);
    return std.fs.path.join(allocator, &.{ root_buffer[0..root_len], sub_path });
}

fn ensureCasImageFile(io: std.Io, path: []const u8, size_mib: u64) !bool {
    if (std.Io.Dir.cwd().statFile(io, path, .{})) |stat| {
        if (stat.kind != .file) return error.InvalidCasImage;
        return false;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    try createParentDirs(io, path);
    var file = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer file.close(io);
    const size_bytes = try std.math.mul(u64, size_mib, 1024 * 1024);
    try file.setLength(io, size_bytes);
    return true;
}

pub fn serveGrpcBridge(
    io: std.Io,
    allocator: std.mem.Allocator,
    options: ServeVmOptions,
    prepared: *PreparedVm,
    machine: anytype,
) !void {
    const endpoint: ?*unix_socket.Endpoint = if (prepared.unix_endpoint) |*e| e else null;
    var fd_client = control_transport_fd.Client{ .opener = machine.opener() };
    defer fd_client.deinit(io);
    var upstream_control: UpstreamControl = .{ .client = &fd_client, .allocator = allocator };
    var tunnel: upstream_tunnel.Tunnel = undefined;
    var background_tasks: std.Io.Group = .init;
    defer background_tasks.cancel(io);
    if (options.actiondfs_stats_path) |path| {
        const stats_path = try allocator.dupe(u8, path);
        errdefer allocator.free(stats_path);
        try background_tasks.concurrent(io, actiondfsStatsTask, .{ io, allocator, &fd_client, stats_path });
    }
    if (installStopSignalHandlers()) {
        try background_tasks.concurrent(io, stopOnSignalTask, .{ io, allocator, &fd_client, endpoint });
    }
    if (options.upstream) |upstream| {
        tunnel = .{
            .upstream = try upstream_tunnel.parseAddress(upstream),
            .control = upstream_control.control(),
        };
        try background_tasks.concurrent(io, upstream_tunnel.Tunnel.runFn(@TypeOf(machine)), .{ &tunnel, io, machine });
        if (options.upstream_echo_check) {
            try background_tasks.concurrent(io, upstreamEchoCheckTask, .{ io, allocator, &fd_client });
        }
    }
    return grpc_vsock_bridge.serve(io, .{ .tcp = options.listen, .unix = endpoint }, machine);
}

/// Set by the SIGTERM/SIGINT handler; read by `stopOnSignalTask`.
var stop_requested = std.atomic.Value(bool).init(false);

fn onStopSignal(_: std.posix.SIG) callconv(.c) void {
    stop_requested.store(true, .release);
}

/// Routes SIGTERM and SIGINT to `stop_requested`, once: the handler resets
/// itself (`SA_RESETHAND`), so a second signal while the guest flushes stops
/// the process at once. False where signals do not exist.
fn installStopSignalHandlers() bool {
    if (comptime std.posix.Sigaction == void) return false;
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = onStopSignal },
        .mask = std.posix.sigemptyset(),
        .flags = std.posix.SA.RESETHAND,
    };
    std.posix.sigaction(.TERM, &act, null);
    std.posix.sigaction(.INT, &act, null);
    return true;
}

/// Stopping the host process stops the VM without a guest shutdown, losing
/// whatever the guest had not written back to the CAS disk image yet (recent
/// ActionCache entries and blobs, or torn ones). On SIGTERM or SIGINT, ask the
/// guest to flush first, then exit.
fn stopOnSignalTask(
    io: std.Io,
    allocator: std.mem.Allocator,
    client: *control_transport_fd.Client,
    endpoint: ?*unix_socket.Endpoint,
) std.Io.Cancelable!void {
    while (!stop_requested.load(.acquire)) try io.sleep(.fromMilliseconds(100), .awake);
    // The exit below skips deferred cleanup. New clients now fail at once
    // instead of waiting on a daemon that is going away; the socket lock is
    // held until exit, so no other daemon's socket can be removed here.
    if (endpoint) |e| e.removeSocket();
    std.log.info("stopping: flushing the guest CAS", .{});
    if (syncGuest(io, allocator, client)) |_| {
        std.log.info("stopping: guest CAS flushed", .{});
    } else |err| {
        std.log.warn("stopping: guest flush failed: {s}", .{@errorName(err)});
    }
    std.process.exit(0);
}

fn syncGuest(io: std.Io, allocator: std.mem.Allocator, client: *control_transport_fd.Client) !void {
    var response = try client.call(io, allocator, .{
        .kind = .unary,
        .method = control_protocol.sync_method,
        .body = "",
    });
    defer response.deinit(allocator);
    if (response.status != .ok) return error.GuestApplicationError;
}

/// Sends `ConfigureUpstream` over the control channel for the upstream tunnel.
const UpstreamControl = struct {
    client: *control_transport_fd.Client,
    allocator: std.mem.Allocator,

    fn control(self: *UpstreamControl) upstream_tunnel.Control {
        return .{ .ctx = self, .configure = configure };
    }

    fn configure(ctx: *anyopaque, io: std.Io, upstream: control_protocol.UpstreamConfig) anyerror!void {
        const self: *UpstreamControl = @ptrCast(@alignCast(ctx));
        var body_buffer: [control_protocol.max_upstream_config_len]u8 = undefined;
        const body = try control_protocol.encodeUpstreamConfig(&body_buffer, upstream);
        var response = try self.client.call(io, self.allocator, .{
            .kind = .unary,
            .method = control_protocol.configure_upstream_method,
            .body = body,
        });
        defer response.deinit(self.allocator);
        if (response.status != .ok) {
            std.log.warn("guest rejected ConfigureUpstream: {s}", .{response.body});
            return error.GuestApplicationError;
        }
    }
};

const upstream_echo_payload = "actiond upstream tunnel echo check";
const upstream_echo_timeout_ms = 120_000;

/// Debug check for `--upstream-echo-check`: retries until the guest's
/// `EgressEcho` round trip returns the payload unchanged, then logs the result.
fn upstreamEchoCheckTask(
    io: std.Io,
    allocator: std.mem.Allocator,
    client: *control_transport_fd.Client,
) std.Io.Cancelable!void {
    const started = std.Io.Clock.awake.now(io);
    while (true) {
        if (upstreamEchoCheck(io, allocator, client)) |_| {
            std.log.info("upstream tunnel echo check ok bytes={d}", .{upstream_echo_payload.len});
            return;
        } else |err| {
            const elapsed_ms = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
            if (elapsed_ms >= upstream_echo_timeout_ms) {
                std.log.err("upstream tunnel echo check failed: {s}", .{@errorName(err)});
                return;
            }
        }
        try io.sleep(.fromMilliseconds(500), .awake);
    }
}

fn upstreamEchoCheck(io: std.Io, allocator: std.mem.Allocator, client: *control_transport_fd.Client) !void {
    var response = try client.call(io, allocator, .{
        .kind = .unary,
        .method = control_protocol.egress_echo_method,
        .body = upstream_echo_payload,
    });
    defer response.deinit(allocator);
    if (response.status != .ok) {
        std.log.debug("guest EgressEcho failed: {s}", .{response.body});
        return error.GuestApplicationError;
    }
    if (!std.mem.eql(u8, response.body, upstream_echo_payload)) return error.UpstreamEchoMismatch;
}

fn actiondfsStatsTask(
    io: std.Io,
    allocator: std.mem.Allocator,
    client: *control_transport_fd.Client,
    path: []const u8,
) !void {
    defer allocator.free(path);
    while (true) {
        writeActiondfsStatsSnapshot(io, allocator, client, path) catch |err| {
            std.log.warn("actiondfs stats snapshot failed: {s}", .{@errorName(err)});
        };
        try io.sleep(.fromMilliseconds(1_000), .awake);
    }
}

fn writeActiondfsStatsSnapshot(
    io: std.Io,
    allocator: std.mem.Allocator,
    client: *control_transport_fd.Client,
    path: []const u8,
) !void {
    var response = try client.call(io, allocator, .{
        .kind = .unary,
        .method = control_protocol.actiondfs_stats_method,
        .body = "",
    });
    defer response.deinit(allocator);
    if (response.status != .ok) return error.GuestApplicationError;

    try createParentDirs(io, path);
    try replaceFile(io, allocator, std.Io.Dir.cwd(), path, response.body);
}

/// Writes `data` to a sibling temp file and renames it over `path`, so a
/// reader polling `path` (the e2e harness) never sees it empty or half written.
fn replaceFile(io: std.Io, allocator: std.mem.Allocator, dir: std.Io.Dir, path: []const u8, data: []const u8) !void {
    const temp_path = try std.fmt.allocPrint(allocator, "{s}.tmp", .{path});
    defer allocator.free(temp_path);
    try dir.writeFile(io, .{
        .sub_path = temp_path,
        .data = data,
        .flags = .{ .read = true, .permissions = .default_file },
    });
    try dir.rename(temp_path, dir, path, io);
}

test "replaceFile replaces the whole file and leaves no temp file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try replaceFile(io, std.testing.allocator, tmp.dir, "stats.txt", "first snapshot, longer\n");
    try replaceFile(io, std.testing.allocator, tmp.dir, "stats.txt", "second\n");
    var buffer: [64]u8 = undefined;
    try std.testing.expectEqualStrings("second\n", try tmp.dir.readFile(io, "stats.txt", &buffer));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "stats.txt.tmp", .{}));
}

fn createParentDirs(io: std.Io, path: []const u8) !void {
    const slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse return;
    if (slash == 0) return;
    try std.Io.Dir.cwd().createDirPath(io, path[0..slash]);
}

test "prepareVmStorage locks the root against a second daemon until it is released" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const root = try absoluteSubPath(io, allocator, tmp.dir, "root");
    defer allocator.free(root);

    var first = try prepareVmStorage(io, allocator, .{ .root = root, .cas_image_size_mib = 1 });
    // A second daemon on the same root, whatever its port, is refused before
    // it touches the CAS image.
    try std.testing.expectError(error.RootInUse, prepareVmStorage(io, allocator, .{ .root = root, .listen = "127.0.0.1:1", .cas_image_size_mib = 1 }));
    first.deinit(io, allocator);

    var second = try prepareVmStorage(io, allocator, .{ .root = root, .cas_image_size_mib = 1 });
    second.deinit(io, allocator);
}

test "SIGTERM requests a flushing stop once, then has its default action again" {
    if (comptime std.posix.Sigaction == void) return error.SkipZigTest;
    const default_action: std.posix.Sigaction = .{
        .handler = .{ .handler = std.posix.SIG.DFL },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    defer std.posix.sigaction(.INT, &default_action, null);
    defer stop_requested.store(false, .release);

    try std.testing.expect(installStopSignalHandlers());
    try std.testing.expect(!stop_requested.load(.acquire));
    try std.posix.raise(.TERM);
    try std.testing.expect(stop_requested.load(.acquire));

    var current: std.posix.Sigaction = undefined;
    std.posix.sigaction(.TERM, null, &current);
    try std.testing.expectEqual(std.posix.SIG.DFL, current.handler.handler);
}

test "parseServeVmArgs accepts VM flags" {
    const options = try parseServeVmArgs(&.{
        "--listen=127.0.0.1:9999",
        "--root",
        "/tmp/actiond-vm-test",
        "--kernel",
        "/tmp/Image",
        "--initramfs=/tmp/initramfs.cpio.zst",
        "--runtime-image=/tmp/runtimes.sqfs",
        "--cas-image",
        "/tmp/actiond-cas.ext4",
        "--cas-image-size-mib=4096",
        "--memory-mib=768",
        "--cpus",
        "3",
        "--start-timeout-ms=1234",
        "--connect-timeout-ms",
        "5678",
        "--actiondfs-stats-path=/tmp/actiondfs_stats.txt",
    });

    try std.testing.expectEqualStrings("127.0.0.1:9999", options.listen.?);
    try std.testing.expectEqualStrings("/tmp/actiond-vm-test", options.root);
    try std.testing.expectEqualStrings("/tmp/Image", options.kernel.?);
    try std.testing.expectEqualStrings("/tmp/initramfs.cpio.zst", options.initramfs.?);
    try std.testing.expectEqualStrings("/tmp/runtimes.sqfs", options.runtime_image.?);
    try std.testing.expectEqualStrings("/tmp/actiond-cas.ext4", options.cas_image.?);
    try std.testing.expectEqual(@as(u64, 4096), options.cas_image_size_mib);
    try std.testing.expectEqual(@as(u64, 768), options.memory_mib);
    try std.testing.expectEqual(@as(u32, 3), options.cpus);
    try std.testing.expectEqual(@as(u32, 1234), options.start_timeout_ms);
    try std.testing.expectEqual(@as(u32, 5678), options.connect_timeout_ms);
    try std.testing.expectEqualStrings("/tmp/actiondfs_stats.txt", options.actiondfs_stats_path.?);
}

test "--listen-unix alone opens no TCP listener; --listen adds one; neither keeps the TCP default" {
    if (!unix_socket.supported) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const defaults = try parseServeVmArgs(&.{});
    try std.testing.expectEqualStrings(default_listen, defaults.listen.?);
    try std.testing.expectEqual(@as(?[]const u8, null), defaults.listen_unix);

    const socket_only = try parseServeVmArgs(&.{"--listen-unix=/Users/me/.actiond/actiond.sock"});
    try std.testing.expectEqual(@as(?[]const u8, null), socket_only.listen);
    try std.testing.expectEqualStrings("/Users/me/.actiond/actiond.sock", socket_only.listen_unix.?);
    const socket_address = try clientAddress(allocator, socket_only);
    defer allocator.free(socket_address);
    try std.testing.expectEqualStrings("unix:/Users/me/.actiond/actiond.sock", socket_address);

    // Both, in either order.
    for ([_][]const []const u8{
        &.{ "--listen=127.0.0.1:8831", "--listen-unix=/r/s.sock" },
        &.{ "--listen-unix", "/r/s.sock", "--listen", "127.0.0.1:8831" },
    }) |args| {
        const both = try parseServeVmArgs(args);
        try std.testing.expectEqualStrings("127.0.0.1:8831", both.listen.?);
        try std.testing.expectEqualStrings("/r/s.sock", both.listen_unix.?);
    }
    const tcp_only = try clientAddress(allocator, try parseServeVmArgs(&.{"--listen=127.0.0.1:8831"}));
    defer allocator.free(tcp_only);
    try std.testing.expectEqualStrings("127.0.0.1:8831", tcp_only);

    try std.testing.expectError(error.UnixSocketPathNotAbsolute, parseServeVmArgs(&.{"--listen-unix=actiond.sock"}));
    try std.testing.expectError(error.InvalidUnixSocketPath, parseServeVmArgs(&.{"--listen-unix=/actiond.sock"}));
    var long: [unix_socket.max_path_len + 1]u8 = undefined;
    @memset(&long, 'a');
    long[0] = '/';
    long[2] = '/';
    try std.testing.expectError(error.UnixSocketPathTooLong, parseServeVmArgs(&.{ "--listen-unix", &long }));
    try std.testing.expectError(error.InvalidListenAddress, parseServeVmArgs(&.{"--listen=localhost:8980"}));
}

test "prepareVmStorage refuses a socket directory others can reach before touching the root" {
    if (!unix_socket.supported) return error.SkipZigTest;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const root = try absoluteSubPath(io, allocator, tmp.dir, "root");
    defer allocator.free(root);
    var short: unix_socket.ShortTmpDir = .{};
    try short.init();
    defer short.deinit();
    var buffer: [96]u8 = undefined;
    const open_dir = short.join(&buffer, "open");
    try std.Io.Dir.cwd().createDir(io, open_dir, .default_dir);
    var z: [96]u8 = undefined;
    @memcpy(z[0..open_dir.len], open_dir);
    z[open_dir.len] = 0;
    try std.testing.expectEqual(@as(c_int, 0), std.c.chmod(z[0..open_dir.len :0], 0o755));
    var socket_buffer: [96]u8 = undefined;
    const socket = short.join(&socket_buffer, "open/actiond.sock");

    try std.testing.expectError(error.UnixSocketDirTooOpen, prepareVmStorage(io, allocator, .{ .root = root, .listen_unix = socket, .cas_image_size_mib = 1 }));
    // No CAS image was created and the root lock was released.
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "root/cas.ext4", .{}));
    var ok = try prepareVmStorage(io, allocator, .{ .root = root, .cas_image_size_mib = 1 });
    ok.deinit(io, allocator);
}

test "parseServeVmArgs leaves the upstream tunnel off by default" {
    const options = try parseServeVmArgs(&.{});
    try std.testing.expectEqual(@as(?[]const u8, null), options.upstream);
    try std.testing.expect(!options.upstream_echo_check);
}

test "parseServeVmArgs accepts and validates --upstream" {
    const options = try parseServeVmArgs(&.{ "--upstream", "remote.buildbuddy.io:443", "--upstream-echo-check", "--cpus=2" });
    try std.testing.expectEqualStrings("remote.buildbuddy.io:443", options.upstream.?);
    try std.testing.expect(options.upstream_echo_check);
    try std.testing.expectEqual(@as(u32, 2), options.cpus);

    const explicit = try parseServeVmArgs(&.{ "--upstream=[::1]:8982", "--upstream-echo-check=false" });
    try std.testing.expectEqualStrings("[::1]:8982", explicit.upstream.?);
    try std.testing.expect(!explicit.upstream_echo_check);

    try std.testing.expectError(error.InvalidUpstreamAddress, parseServeVmArgs(&.{"--upstream=remote.buildbuddy.io"}));
    try std.testing.expectError(error.InvalidUpstreamAddress, parseServeVmArgs(&.{"--upstream=:443"}));
    try std.testing.expectError(error.UpstreamEchoCheckRequiresUpstream, parseServeVmArgs(&.{"--upstream-echo-check"}));
    try std.testing.expectError(error.InvalidServeArgumentValue, parseServeVmArgs(&.{ "--upstream=h:1", "--upstream-echo-check=yes" }));
}

test "UpstreamControl sends ConfigureUpstream with the encoded address" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;

    var fds: [2]std.posix.fd_t = undefined;
    switch (std.posix.errno(std.posix.system.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds))) {
        .SUCCESS => {},
        else => return error.SkipZigTest,
    }
    const guest = try std.Thread.spawn(.{}, struct {
        fn run(fd: std.posix.fd_t, status: control_protocol.Status) !void {
            defer _ = std.posix.system.close(fd);
            var frame: [control_protocol.encoded_header_len + 256]u8 = undefined;
            try readExactForTest(fd, frame[0..control_protocol.encoded_header_len]);
            const header = try control_protocol.decodeHeader(frame[0..control_protocol.encoded_header_len]);
            const len = control_protocol.encoded_header_len + try header.payloadLen();
            try readExactForTest(fd, frame[control_protocol.encoded_header_len..len]);
            const request = try control_protocol.decodeRequest(frame[0..len]);
            try std.testing.expectEqualStrings(control_protocol.configure_upstream_method, request.method);
            const config = try control_protocol.decodeUpstreamConfig(request.body);
            try std.testing.expectEqualStrings("remote.buildbuddy.io", config.host);
            try std.testing.expectEqual(@as(u16, 443), config.port);
            const response = try control_protocol.encodeResponseAlloc(std.testing.allocator, .{ .status = status, .body = "" });
            defer std.testing.allocator.free(response);
            if (std.posix.errno(std.posix.system.write(fd, response.ptr, response.len)) != .SUCCESS) return error.WriteFailed;
        }
    }.run, .{ fds[0], control_protocol.Status.ok });

    const Opener = struct {
        fd: std.posix.fd_t,
        fn open(ctx: *anyopaque) !std.posix.fd_t {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.fd;
        }
    };
    var opener: Opener = .{ .fd = fds[1] };
    var client = control_transport_fd.Client{ .opener = .{ .ctx = &opener, .open = Opener.open } };
    defer client.deinit(std.testing.io);
    var control: UpstreamControl = .{ .client = &client, .allocator = std.testing.allocator };
    const handle = control.control();
    try handle.configure(handle.ctx, std.testing.io, try upstream_tunnel.parseAddress("remote.buildbuddy.io:443"));
    guest.join();
}

fn readExactForTest(fd: std.posix.fd_t, buffer: []u8) !void {
    var offset: usize = 0;
    while (offset < buffer.len) {
        const rc = std.posix.system.read(fd, buffer[offset..].ptr, buffer.len - offset);
        if (std.posix.errno(rc) != .SUCCESS or rc == 0) return error.UnexpectedEof;
        offset += @intCast(rc);
    }
}

test "parseServeVmArgs permits embedded VM artifacts" {
    const options = try parseServeVmArgs(&.{});
    try std.testing.expectEqual(@as(?[]const u8, null), options.kernel);
    try std.testing.expectEqual(@as(?[]const u8, null), options.initramfs);
    try std.testing.expectError(error.MissingServeArgumentValue, parseServeVmArgs(&.{ "--kernel", "/tmp/Image", "--initramfs" }));
    try std.testing.expectError(error.UnknownServeArgument, parseServeVmArgs(&.{ "--kernel=/tmp/Image", "--initramfs=/tmp/initramfs", "--bad" }));
}

test "parseServeVmArgs sets runtime defaults" {
    const none = try parseServeVmArgs(&.{});
    try std.testing.expectEqual(@as(?[]const u8, null), none.runtime_defaults.libc);
    try std.testing.expectEqual(@as(?[]const u8, null), none.runtime_defaults.shell);

    const options = try parseServeVmArgs(&.{ "--default-libc=glibc2.35", "--default-shell", "bash" });
    try std.testing.expectEqualStrings("glibc2.35", options.runtime_defaults.libc.?);
    try std.testing.expectEqualStrings("bash", options.runtime_defaults.shell.?);

    const explicit_none = try parseServeVmArgs(&.{ "--default-libc=glibc2.35", "--default-libc=none" });
    try std.testing.expectEqual(@as(?[]const u8, null), explicit_none.runtime_defaults.libc);
}

test "parseServeVmArgs rejects unsupported runtime defaults at startup" {
    try std.testing.expectError(error.UnsupportedLibcRuntime, parseServeVmArgs(&.{"--default-libc=glibc2.17"}));
    try std.testing.expectError(error.UnsupportedLibcRuntime, parseServeVmArgs(&.{"--default-libc=musl"}));
    try std.testing.expectError(error.UnsupportedShellRuntime, parseServeVmArgs(&.{"--default-shell=zsh"}));
}

test "the scheduler is off by default and --scheduler=on adds its guest token" {
    const default_options = try parseServeVmArgs(&.{});
    try std.testing.expect(!default_options.scheduler);
    const default_args = try guestKernelArgs(std.testing.allocator, default_options);
    defer std.testing.allocator.free(default_args);
    try std.testing.expectEqualStrings("", default_args);

    const on = try parseServeVmArgs(&.{"--scheduler=on"});
    try std.testing.expect(on.scheduler);
    const on_args = try guestKernelArgs(std.testing.allocator, on);
    defer std.testing.allocator.free(on_args);
    try std.testing.expectEqualStrings(" actiond.scheduler=1", on_args);

    const off = try parseServeVmArgs(&.{ "--scheduler", "off" });
    try std.testing.expect(!off.scheduler);
    try std.testing.expectError(error.InvalidServeArgumentValue, parseServeVmArgs(&.{"--scheduler=yes"}));
}

test "CAS eviction options travel to the guest only when set and round-trip" {
    const none = try guestKernelArgs(std.testing.allocator, try parseServeVmArgs(&.{}));
    defer std.testing.allocator.free(none);
    try std.testing.expect(std.mem.indexOf(u8, none, "actiond.cas_") == null);

    inline for (.{ .{ "64M", cas_eviction.Cap{ .bytes = 64 << 20 } }, .{ "50%", cas_eviction.Cap{ .percent = 50 } } }) |case| {
        const options = try parseServeVmArgs(&.{ "--cas-max-size=" ++ case[0], "--cas-min-age-s", "5" });
        try std.testing.expectEqual(case[1], options.cas_max_size.?);
        const args = try guestKernelArgs(std.testing.allocator, options);
        defer std.testing.allocator.free(args);
        const parsed = cas_eviction.CmdlineOptions.parse(args);
        try std.testing.expectEqual(case[1], parsed.cap);
        try std.testing.expectEqual(@as(u32, 5), parsed.min_age_s);
    }
    for ([_][]const u8{ "--cas-max-size=0", "--cas-max-size=101%", "--cas-max-size=lots" }) |arg| {
        try std.testing.expectError(error.InvalidServeArgumentValue, parseServeVmArgs(&.{arg}));
    }
    try std.testing.expectError(error.InvalidCharacter, parseServeVmArgs(&.{"--cas-min-age-s=soon"}));
}

test "guestKernelArgs carries runtime defaults and the scheduler together" {
    const options = try parseServeVmArgs(&.{ "--default-libc=glibc2.35", "--default-shell=bash", "--scheduler=on" });
    const args = try guestKernelArgs(std.testing.allocator, options);
    defer std.testing.allocator.free(args);
    try std.testing.expectEqualStrings(" actiond.default_libc=glibc2.35 actiond.default_shell=bash actiond.scheduler=1", args);

    const parsed = try runtime_defaults.RuntimeDefaults.fromCmdline(args);
    try std.testing.expectEqualStrings("glibc2.35", parsed.libc.?);
    try std.testing.expectEqualStrings("bash", parsed.shell.?);
    try std.testing.expect(scheduler.enabledByCmdline(args));
}

test "scheduler options travel to the guest only when set and round-trip" {
    const none = try guestKernelArgs(std.testing.allocator, try parseServeVmArgs(&.{"--scheduler=on"}));
    defer std.testing.allocator.free(none);
    try std.testing.expectEqualStrings(" actiond.scheduler=1", none);
    const defaults = scheduler.CmdlineOptions.parse(none);
    try std.testing.expectEqual(@as(u32, 6), defaults.slotCount(6));
    try std.testing.expectEqual(scheduler.Spill{ .max_queue_wait_ns = 2 * std.time.ns_per_s, .max_queue_depth = 12 }, defaults.spill(6));
    try std.testing.expectEqual(@as(u64, 30 * std.time.ns_per_min), defaults.memoTtlNs());

    const policy_text = "remote-only-mnemonic = CppCompile; remote-preferred-mnemonic = # tests run locally too";
    const options = try parseServeVmArgs(&.{
        "--scheduler=on",
        "--routing-policy=" ++ policy_text,
        "--local-slots=3",
        "--spill-queue-wait-ms",
        "0",
        "--spill-queue-depth=5",
        "--remote-memo-ttl-s=60",
    });
    const args = try guestKernelArgs(std.testing.allocator, options);
    defer std.testing.allocator.free(args);
    // One space-free token per option.
    try std.testing.expect(std.mem.indexOf(u8, args, " actiond.local_slots=3 actiond.spill_wait_ms=0 actiond.spill_depth=5 actiond.remote_memo_ttl_s=60") != null);
    try std.testing.expectEqual(@as(usize, 6), std.mem.count(u8, args, " "));

    const parsed = scheduler.CmdlineOptions.parse(args);
    try std.testing.expectEqual(@as(u32, 3), parsed.slotCount(6));
    try std.testing.expectEqual(scheduler.Spill{ .max_queue_wait_ns = 0, .max_queue_depth = 5 }, parsed.spill(3));
    try std.testing.expectEqual(@as(u64, 60 * std.time.ns_per_s), parsed.memoTtlNs());
    var policy = try parsed.policy(std.testing.allocator);
    defer policy.deinit();
    try std.testing.expectEqual(@as(usize, 1), policy.remote_only_mnemonics.len);
    try std.testing.expectEqualStrings("CppCompile", policy.remote_only_mnemonics[0]);
    try std.testing.expectEqual(@as(usize, 0), policy.remote_preferred_mnemonics.len);
    try std.testing.expectEqual(routing_policy.ExecutionMode.remote_first, policy.mode);
}

test "--execution-mode round-trips to the guest policy; remote-first without the flag" {
    var default_policy = try scheduler.CmdlineOptions.parse(" actiond.scheduler=1").policy(std.testing.allocator);
    defer default_policy.deinit();
    try std.testing.expectEqual(routing_policy.ExecutionMode.remote_first, default_policy.mode);

    inline for (.{ routing_policy.ExecutionMode.local_first, routing_policy.ExecutionMode.remote_first }) |mode| {
        const options = try parseServeVmArgs(&.{ "--scheduler=on", "--execution-mode=" ++ comptime mode.name(), "--routing-policy=local-only-mnemonic=Javac" });
        try std.testing.expectEqual(@as(?routing_policy.ExecutionMode, mode), options.execution_mode);
        const args = try guestKernelArgs(std.testing.allocator, options);
        defer std.testing.allocator.free(args);
        try std.testing.expect(std.mem.indexOf(u8, args, " actiond.execution_mode=" ++ comptime mode.name()) != null);
        var policy = try scheduler.CmdlineOptions.parse(args).policy(std.testing.allocator);
        defer policy.deinit();
        try std.testing.expectEqual(mode, policy.mode);
        // The policy text still applies alongside the mode.
        try std.testing.expectEqualStrings("Javac", policy.local_only_mnemonics[0]);
    }

    // A malformed guest value keeps the default.
    try std.testing.expectEqual(routing_policy.ExecutionMode.remote_first, scheduler.CmdlineOptions.parse(" actiond.execution_mode=sideways").execution_mode);
    try std.testing.expectError(error.InvalidServeArgumentValue, parseServeVmArgs(&.{ "--scheduler=on", "--execution-mode=remote_first" }));
    // Without the scheduler the mode would do nothing.
    try std.testing.expectError(error.ExecutionModeRequiresScheduler, parseServeVmArgs(&.{"--execution-mode=local-first"}));
}

test "serve-vm rejects routing policies the guest could not use" {
    try std.testing.expectError(error.InvalidRoutingPolicy, parseServeVmArgs(&.{"--routing-policy=remote-only-colour = red"}));
    try std.testing.expectError(error.InvalidRoutingPolicy, parseServeVmArgs(&.{"--routing-policy=CppCompile"}));
    const long = "remote-only-mnemonic = " ++ "M" ** 800;
    try std.testing.expectError(error.RoutingPolicyTooLong, parseServeVmArgs(&.{"--routing-policy=" ++ long}));
    try std.testing.expectError(error.InvalidCharacter, parseServeVmArgs(&.{"--local-slots=many"}));
}

test "--upstream turns on the guest upstream, with TLS unless --upstream-tls=off" {
    const without = try guestKernelArgs(std.testing.allocator, try parseServeVmArgs(&.{"--upstream-tls=off"}));
    defer std.testing.allocator.free(without);
    try std.testing.expectEqualStrings("", without);

    const tls_options = try parseServeVmArgs(&.{"--upstream=remote.buildbuddy.io:443"});
    try std.testing.expect(tls_options.upstream_tls);
    const tls_args = try guestKernelArgs(std.testing.allocator, tls_options);
    defer std.testing.allocator.free(tls_args);
    try std.testing.expectEqualStrings(" actiond.upstream=tls", tls_args);
    try std.testing.expectEqual(@as(?guest_upstream.Mode, .tls), try guest_upstream.modeFromCmdline(tls_args));

    const plain_options = try parseServeVmArgs(&.{ "--upstream=127.0.0.1:8990", "--upstream-tls", "off", "--scheduler=on" });
    const plain_args = try guestKernelArgs(std.testing.allocator, plain_options);
    defer std.testing.allocator.free(plain_args);
    try std.testing.expectEqualStrings(" actiond.scheduler=1 actiond.upstream=plaintext", plain_args);
    try std.testing.expectEqual(@as(?guest_upstream.Mode, .plaintext), try guest_upstream.modeFromCmdline(plain_args));
}

test "boolean serve-vm flags all accept on/off, true/false and 1/0" {
    for ([_][]const u8{ "on", "true", "1" }) |word| {
        var buffers: [3][32]u8 = undefined;
        const args = [_][]const u8{
            "--upstream=h:1",
            try std.fmt.bufPrint(&buffers[0], "--upstream-echo-check={s}", .{word}),
            try std.fmt.bufPrint(&buffers[1], "--upstream-tls={s}", .{word}),
            try std.fmt.bufPrint(&buffers[2], "--scheduler={s}", .{word}),
        };
        const options = try parseServeVmArgs(&args);
        try std.testing.expect(options.upstream_echo_check and options.upstream_tls and options.scheduler);
    }
    for ([_][]const u8{ "off", "false", "0" }) |word| {
        var buffers: [3][32]u8 = undefined;
        const args = [_][]const u8{
            "--upstream=h:1",
            try std.fmt.bufPrint(&buffers[0], "--upstream-echo-check={s}", .{word}),
            try std.fmt.bufPrint(&buffers[1], "--upstream-tls={s}", .{word}),
            try std.fmt.bufPrint(&buffers[2], "--scheduler={s}", .{word}),
        };
        const options = try parseServeVmArgs(&args);
        try std.testing.expect(!options.upstream_echo_check and !options.upstream_tls and !options.scheduler);
    }
    try std.testing.expectError(error.InvalidServeArgumentValue, parseServeVmArgs(&.{"--upstream-tls=yes"}));
}

test "materializeEmbeddedAsset caches bytes by digest" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const first = try materializeEmbeddedAsset(std.testing.io, std.testing.allocator, tmp.dir, "kernel", "payload");
    defer std.testing.allocator.free(first);
    const second = try materializeEmbeddedAsset(std.testing.io, std.testing.allocator, tmp.dir, "kernel", "payload");
    defer std.testing.allocator.free(second);
    try std.testing.expectEqualStrings(first, second);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, first, std.testing.allocator, .limited(16));
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings("payload", bytes);
}

test "materializeEmbeddedAsset replaces corrupt cached bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const first = try materializeEmbeddedAsset(std.testing.io, std.testing.allocator, tmp.dir, "kernel", "payload");
    defer std.testing.allocator.free(first);
    var file = try std.Io.Dir.createFileAbsolute(std.testing.io, first, .{ .truncate = true });
    try file.writePositionalAll(std.testing.io, "corrupt", 0);
    file.close(std.testing.io);

    const second = try materializeEmbeddedAsset(std.testing.io, std.testing.allocator, tmp.dir, "kernel", "payload");
    defer std.testing.allocator.free(second);
    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, second, std.testing.allocator, .limited(16));
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings("payload", bytes);
}

test "materializeEmbeddedZstdAsset writes decompressed bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const compressed = try compressZstdForTest(std.testing.allocator, "payload");
    defer std.testing.allocator.free(compressed);
    const path = try materializeEmbeddedZstdAsset(
        std.testing.io,
        std.testing.allocator,
        tmp.dir,
        "kernel",
        compressed,
        1024,
    );
    defer std.testing.allocator.free(path);

    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, std.testing.allocator, .limited(1024));
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings("payload", bytes);
}

test "resolveAssets preserves explicit paths" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const embedded = struct {
        const kernel_zstd = "embedded kernel";
        const initramfs_zstd = "embedded initramfs";
        const runtime_image_zstd = "embedded runtimes";
    };

    var resolved = try resolveAssets(std.testing.io, std.testing.allocator, tmp.dir, .{
        .kernel = "/tmp/kernel",
        .initramfs = "/tmp/initramfs",
        .runtime_image = "/tmp/runtimes",
    }, embedded);
    defer resolved.deinit(std.testing.allocator);

    try std.testing.expectEqualStrings("/tmp/kernel", resolved.kernel);
    try std.testing.expectEqualStrings("/tmp/initramfs", resolved.initramfs);
    try std.testing.expectEqualStrings("/tmp/runtimes", resolved.runtime_image);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "embedded", .{}));
}

test "prepareBootInitramfs leaves raw initramfs paths unchanged" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "initramfs.cpio",
        .data = "raw initramfs",
    });
    const raw_path = try absoluteSubPath(std.testing.io, std.testing.allocator, tmp.dir, "initramfs.cpio");
    defer std.testing.allocator.free(raw_path);

    try std.testing.expectEqual(@as(?[]u8, null), try prepareBootInitramfs(
        std.testing.io,
        std.testing.allocator,
        tmp.dir,
        raw_path,
    ));
}

test "prepareBootKernel inflates zstd payloads without relying on filename suffix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const plain = "raw arm64 Image";
    const compressed = try compressZstdForTest(std.testing.allocator, plain);
    defer std.testing.allocator.free(compressed);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "embedded-linux-kernel",
        .data = compressed,
    });
    const compressed_path = try absoluteSubPath(std.testing.io, std.testing.allocator, tmp.dir, "embedded-linux-kernel");
    defer std.testing.allocator.free(compressed_path);

    const raw_path = (try prepareBootKernel(
        std.testing.io,
        std.testing.allocator,
        tmp.dir,
        compressed_path,
    )).?;
    defer std.testing.allocator.free(raw_path);

    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, raw_path, std.testing.allocator, .limited(1024));
    defer std.testing.allocator.free(raw);
    try std.testing.expectEqualStrings(plain, raw);
}

test "isZstdFrame detects zstd magic" {
    try std.testing.expect(zstd.isFrame(&.{ 0x28, 0xb5, 0x2f, 0xfd }));
    try std.testing.expect(!zstd.isFrame("not zstd"));
}

test "decompressZstdAlloc inflates libzstd frames" {
    const plain = "initramfs payload";
    const compressed = try compressZstdForTest(std.testing.allocator, plain);
    defer std.testing.allocator.free(compressed);

    const decompressed = try zstd.decompressAlloc(std.testing.allocator, compressed, max_raw_initramfs_bytes);
    defer std.testing.allocator.free(decompressed);
    try std.testing.expectEqualStrings(plain, decompressed);
}

fn compressZstdForTest(allocator: std.mem.Allocator, plain: []const u8) ![]u8 {
    const bound = zstd_test.ZSTD_compressBound(plain.len);
    if (zstd_test.ZSTD_isError(bound) != 0) return error.ZstdCompressBoundFailed;

    const compressed = try allocator.alloc(u8, bound);
    defer allocator.free(compressed);
    const compressed_len = zstd_test.ZSTD_compress(compressed.ptr, compressed.len, plain.ptr, plain.len, 19);
    if (zstd_test.ZSTD_isError(compressed_len) != 0) return error.ZstdCompressFailed;

    return allocator.dupe(u8, compressed[0..compressed_len]);
}
