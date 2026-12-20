const builtin = @import("builtin");
const std = @import("std");
const build_options = @import("actiond_build_options");
const action_cache = @import("action_cache.zig");
const action_executor = @import("action_executor.zig");
const blob_fetch = @import("blob_fetch.zig");
const bytestream_service = @import("bytestream_service.zig");
const cas = @import("cas.zig");
const cas_eviction = @import("cas_eviction.zig");
const control_protocol = @import("control_protocol.zig");
const egress = @import("egress.zig");
const execution_service = @import("execution_service.zig");
const grpc_http2_server = @import("grpc_http2_server.zig");
const guest_upstream = @import("guest_upstream.zig");
const input_prefetch = @import("input_prefetch.zig");
const invocation_stats = @import("invocation_stats.zig");
const persistent_worker = @import("persistent_worker.zig");
const reapi_dispatch = @import("reapi_dispatch.zig");
const remote_execute = @import("remote_execute.zig");
const routing_policy = @import("routing_policy.zig");
const runtime_defaults = @import("runtime_defaults.zig");
const scheduler = @import("scheduler.zig");
const slot_pool = @import("slot_pool.zig");
const staged_cas_index = @import("staged_cas_index.zig");
const vsock = @import("vsock.zig");

pub const Error = error{
    UnsupportedHost,
};

pub const guest_cas_root_path = "/cas";
pub const guest_cas_blob_root_path = guest_cas_root_path ++ "/blobs/sha256";
pub const guest_actiondfs_stage_name = "actiondfs-stage";
pub const guest_actiondfs_stage_root_path = guest_cas_root_path ++ "/" ++ guest_actiondfs_stage_name;
pub const guest_worker_root_name = "workers";
pub const guest_worker_root_path = "/work/" ++ guest_worker_root_name;

/// The running guest's pool, for the stats control method.
var guest_worker_pool: ?*persistent_worker.Pool = null;
/// The running guest's CAS evictor, for the stats and Sync control methods.
var guest_evictor: ?*cas_eviction.Evictor = null;

const actiondfs_proc_reclaim_path = "/proc/" ++ build_options.actiondfs_fstype ++ "_reclaim";

fn probeCasSpace(ctx: ?*anyopaque, _: std.Io) ?cas_eviction.Space {
    const dir: *const std.Io.Dir = @ptrCast(@alignCast(ctx.?));
    return cas_eviction.statfsSpace(dir.*);
}
/// The running guest's upstream tunnel, for the upstream control methods.
var guest_egress: ?*egress.Tunnel = null;

/// Budget from the guest's own memory and vCPU count, overridable with
/// `actiond.persistent_workers=<N>` on the kernel command line (0 disables).
fn guestWorkerConfig(io: std.Io, cmdline: []const u8) !persistent_worker.Config {
    var meminfo_buffer: [8192]u8 = undefined;
    const meminfo = std.Io.Dir.cwd().readFile(io, "/proc/meminfo", &meminfo_buffer) catch "";
    const memory_mib = memTotalMib(meminfo) orelse 0;
    const cpu_count = std.Thread.getCpuCount() catch 1;
    const fallback = persistent_worker.Config.fromResources(memory_mib, cpu_count);
    return persistent_worker.Config.fromCmdline(cmdline, fallback);
}

fn memTotalMib(meminfo: []const u8) ?u64 {
    var lines = std.mem.splitScalar(u8, meminfo, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "MemTotal:")) continue;
        var fields = std.mem.tokenizeScalar(u8, line["MemTotal:".len..], ' ');
        const value = fields.next() orelse return null;
        const kib = std.fmt.parseInt(u64, value, 10) catch return null;
        return kib / 1024;
    }
    return null;
}

pub fn run(io: std.Io) !void {
    if (comptime builtin.os.tag != .linux) return error.UnsupportedHost;

    grpc_http2_server.ignoreSigpipe();
    const allocator = std.heap.smp_allocator;
    var cas_dir = try std.Io.Dir.openDirAbsolute(io, guest_cas_root_path, .{});
    defer cas_dir.close(io);
    var work_dir = try std.Io.Dir.openDirAbsolute(io, "/work", .{});
    defer work_dir.close(io);
    var action_work_dir = try work_dir.createDirPathOpen(io, "actions", .{});
    defer action_work_dir.close(io);

    try cas.Store.init(cas_dir).ensureLayout(io);
    try cas_dir.deleteTree(io, guest_actiondfs_stage_name);
    try cas_dir.createDirPath(io, guest_actiondfs_stage_name);
    var ac_dir = try cas_dir.createDirPathOpen(io, "ac", .{});
    defer ac_dir.close(io);
    try action_cache.Store.init(ac_dir).ensureLayout(io);

    // Every store below shares one eviction tracker; the evictor starts
    // once the presence index and the pre-fetch memo exist.
    var cas_tracker = cas_eviction.Tracker.init(allocator);
    defer cas_tracker.deinit();
    var blob_store = cas.Store.initReady(cas_dir);
    blob_store.tracker = &cas_tracker;
    var result_store = action_cache.Store.initReady(ac_dir);
    result_store.tracker = &cas_tracker;
    result_store.blobs = blob_store;
    var cas_presence_index = staged_cas_index.Index{ .tracker = &cas_tracker };
    defer cas_presence_index.deinit(io, allocator);

    var cmdline_buffer: [4096]u8 = undefined;
    const cmdline = std.Io.Dir.cwd().readFile(io, "/proc/cmdline", &cmdline_buffer) catch "";
    const defaults = try runtime_defaults.RuntimeDefaults.fromCmdline(cmdline);
    logGuestInfo(io, "linux-actiond guest runtime defaults libc={s} shell={s}\n", .{
        defaults.libc orelse "none",
        defaults.shell orelse "none",
    });

    try work_dir.createDirPath(io, guest_worker_root_name);
    var worker_pool_host = action_executor.WorkerPoolHost{ .io = io, .allocator = allocator };
    var worker_pool = persistent_worker.Pool.init(
        try guestWorkerConfig(io, cmdline),
        &worker_pool_host,
        action_executor.destroyPoolWorker,
    );
    defer worker_pool.deinit(allocator);
    guest_worker_pool = &worker_pool;
    logGuestInfo(io, "linux-actiond guest persistent workers max={d}\n", .{worker_pool.config.max_workers});

    const execution_options = try action_executor.prepareExecuteOptions(io, allocator, blob_store, .{
        .allow_kvm = true,
        .runtime_root_path = "/runtimes",
        .runtime_defaults = defaults,
        .cas_blob_root_path = guest_cas_blob_root_path,
        .actiondfs_stage_root_path = guest_actiondfs_stage_root_path,
        .staged_cas_index = &cas_presence_index,
        .worker_pool = &worker_pool,
        .worker_root_path = guest_worker_root_path,
    });

    // Idle until `server.upstream` is set.
    var blob_fetcher = blob_fetch.Fetcher.init(allocator, blob_store, &cas_presence_index, .{});
    defer blob_fetcher.deinit(io);
    var input_memo = input_prefetch.Memo.init(allocator);
    defer input_memo.deinit();
    // Per-invocation build summaries (`darwin-actiond stats`).
    var invocations = invocation_stats.Registry.init(allocator, .{});
    defer invocations.deinit();

    const eviction_options = cas_eviction.CmdlineOptions.parse(cmdline);
    var evictor = cas_eviction.Evictor.init(
        allocator,
        &cas_tracker,
        blob_store,
        cas_eviction.Policy.resolve(eviction_options.cap, eviction_options.min_age_s, cas_eviction.statfsSpace(cas_dir)),
    );
    evictor.ac_root = ac_dir;
    evictor.presence_index = &cas_presence_index;
    evictor.memo = &input_memo;
    evictor.space_probe = .{ .ctx = &cas_dir, .probe = probeCasSpace };
    evictor.actiondfs_reclaim_path = actiondfs_proc_reclaim_path;
    evictor.attach();
    guest_evictor = &evictor;
    const evictor_thread = try std.Thread.spawn(.{}, cas_eviction.Evictor.run, .{ &evictor, io });
    evictor_thread.detach();

    var server: reapi_dispatch.Server = .{
        .store = blob_store,
        .action_cache_store = result_store,
        .cas_presence_index = &cas_presence_index,
        .work_root = action_work_dir,
        .execution_options = execution_options.options,
        .blob_fetcher = &blob_fetcher,
        .input_memo = &input_memo,
        .invocations = &invocations,
    };
    // Upstream tunnel: `guest_egress.?.dialer()` reaches the host's `--upstream`
    // once the host sends ConfigureUpstream.
    var egress_tunnel: egress.Tunnel = .{};
    guest_egress = &egress_tunnel;
    const egress_thread = try std.Thread.spawn(.{}, egress.listenThread, .{ io, &egress_tunnel });
    egress_thread.detach();
    wireHybridExecution(io, allocator, &server);

    const listener = try vsock.listen(vsock.control_port);
    defer listener.close();

    var buffer: [256]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writerStreaming(io, &buffer);
    const stderr = &stderr_writer.interface;
    stderr.print("linux-actiond guest worker listening on vsock:{d}\n", .{vsock.control_port}) catch {};
    stderr.flush() catch {};

    const grpc_thread = try std.Thread.spawn(.{}, grpcListenerThread, .{ io, allocator, server });
    grpc_thread.detach();

    while (true) {
        const connection = try listener.accept();
        const thread = std.Thread.spawn(.{}, connectionThread, .{ io, allocator, connection }) catch |err| {
            connection.close();
            try stderr.print("linux-actiond guest worker spawn failed: {s}\n", .{@errorName(err)});
            try stderr.flush();
            continue;
        };
        thread.detach();
    }
}

/// Sets `server.upstream` and `server.scheduler` once the egress tunnel,
/// upstream client and scheduler exist (hybrid tasks 1.2, 1.7, 3.x, 4.x).
/// The scheduler is on with `actiond.scheduler=1` on the kernel command line
/// (`serve-vm --scheduler=on`); otherwise Execute runs on the stream's own
/// task exactly as before. Its routing policy, local slots, spill thresholds
/// and upload memo TTL come from `scheduler.CmdlineOptions`. The remote
/// backend exists only when `server.upstream` is set; without it everything
/// runs locally, throttled by the slots. Setting `server.upstream` alone
/// turns on the cache read-through (tasks 2.1-2.5); its fetcher and memo are
/// wired in `run`. `server.upstream` must be set before the scheduler's
/// backends are built so scheduled Executes pre-fetch inputs.
fn wireHybridExecution(io: std.Io, allocator: std.mem.Allocator, server: *reapi_dispatch.Server) void {
    var cmdline_buffer: [4096]u8 = undefined;
    const cmdline = std.Io.Dir.cwd().readFile(io, "/proc/cmdline", &cmdline_buffer) catch "";
    // Upstream cache read-through (`actiond.upstream=` from serve-vm --upstream).
    if (guest_egress) |tunnel| server.upstream = guest_upstream.wireGuest(io, allocator, cmdline, tunnel.dialer(), server.invocations);
    // Upstream hits are recorded locally and name blobs only the upstream
    // holds: a lookup that cannot ask it keeps such entries.
    if (server.upstream != null) {
        if (server.action_cache_store) |*store| store.may_reference_upstream = true;
    }

    if (!scheduler.enabledByCmdline(cmdline)) return;
    const work_root = server.work_root orelse return;
    const options = scheduler.CmdlineOptions.parse(cmdline);

    guest_routing_policy = options.policy(allocator) catch |err| policy: {
        logGuestInfo(io, "linux-actiond guest routing policy unusable ({s}); using the default\n", .{@errorName(err)});
        var fallback = routing_policy.Policy.default();
        fallback.mode = options.execution_mode;
        break :policy fallback;
    };
    const slots = options.slotCount(std.Thread.getCpuCount() catch 1);
    guest_slot_pool = slot_pool.Pool.init(allocator, slots);
    guest_policy_router = .{
        .policy = &guest_routing_policy,
        .blob_store = server.store,
        .upstream = server.upstream,
        .worker_pool = guest_worker_pool,
    };
    guest_local_backend = .{ .executor = .{
        .blob_store = server.store,
        .result_store = server.action_cache_store,
        .work_root = work_root,
        .options = server.execution_options,
        .upstream = server.upstream,
        .blob_fetcher = server.blob_fetcher,
        .input_memo = server.input_memo,
    } };
    const remote: ?scheduler.Backend = if (server.upstream) |up| remote: {
        guest_remote_backend = remote_execute.RemoteBackend.init(allocator, .{
            .upstream = up.*,
            .blob_store = server.store,
            .result_store = server.action_cache_store,
            .memo_ttl_ns = options.memoTtlNs(),
        });
        guest_remote_enabled = true;
        break :remote guest_remote_backend.backend();
    } else null;
    const spill = options.spill(slots);
    guest_scheduler = scheduler.Scheduler.init(allocator, .{
        .local = guest_local_backend.backend(),
        .remote = remote,
        .slots = &guest_slot_pool,
        .upstream = server.upstream,
        .spill = spill,
        .router = guest_policy_router.router(),
        .result_store = server.action_cache_store,
        .invocations = server.invocations,
        .eviction = server.store.tracker,
    });
    server.scheduler = &guest_scheduler;
    guest_scheduler_enabled = true;
    logGuestInfo(io, "linux-actiond guest execution scheduler enabled: {s}, {d} local slots, remote {s}, spill after {d} ms or {d} queued\n", .{
        guest_routing_policy.mode.name(),
        slots,
        if (remote != null) "on" else "off",
        spill.max_queue_wait_ns / std.time.ns_per_ms,
        spill.max_queue_depth,
    });
}

/// Live for the guest's lifetime once `wireHybridExecution` enables them.
var guest_local_backend: scheduler.LocalBackend = undefined;
var guest_remote_backend: remote_execute.RemoteBackend = undefined;
var guest_remote_enabled: bool = false;
var guest_routing_policy: routing_policy.Policy = undefined;
var guest_policy_router: scheduler.PolicyRouter = undefined;
var guest_slot_pool: slot_pool.Pool = undefined;
var guest_scheduler: scheduler.Scheduler = undefined;
/// Set once `guest_scheduler` is initialised; read by the stats call.
var guest_scheduler_enabled: bool = false;

fn grpcListenerThread(
    io: std.Io,
    allocator: std.mem.Allocator,
    server: reapi_dispatch.Server,
) void {
    const listener = vsock.listen(vsock.grpc_port) catch |err| {
        logGuestError(io, "linux-actiond guest gRPC listen failed", err);
        return;
    };
    var grpc_server = listener.ioServer();
    defer grpc_server.deinit(io);

    logGuestInfo(io, "linux-actiond guest gRPC listening on vsock:{d}\n", .{vsock.grpc_port});
    var owned_server = server;
    const dispatcher = grpc_http2_server.Dispatcher.fromReapiServer(&owned_server);
    var connections: std.Io.Group = .init;
    defer connections.cancel(io);
    while (true) {
        const stream = grpc_server.accept(io) catch |err| {
            logGuestError(io, "linux-actiond guest gRPC accept failed", err);
            continue;
        };
        connections.concurrent(io, grpcConnectionTask, .{ io, allocator, dispatcher, stream.socket.handle }) catch |err| {
            stream.close(io);
            logGuestError(io, "linux-actiond guest gRPC task failed", err);
            continue;
        };
    }
}

fn grpcConnectionTask(
    io: std.Io,
    allocator: std.mem.Allocator,
    dispatcher: grpc_http2_server.Dispatcher,
    fd: std.posix.fd_t,
) void {
    grpc_http2_server.handleConnectionFd(io, allocator, dispatcher, fd) catch |err| {
        if (err != error.EndOfStream) {
            logGuestError(io, "linux-actiond guest gRPC connection failed", err);
        }
    };
}

fn logGuestError(io: std.Io, message: []const u8, err: anyerror) void {
    var buffer: [256]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writerStreaming(io, &buffer);
    const stderr = &stderr_writer.interface;
    stderr.print("{s}: {s}\n", .{ message, @errorName(err) }) catch {};
    stderr.flush() catch {};
}

fn logGuestInfo(io: std.Io, comptime fmt: []const u8, args: anytype) void {
    var buffer: [256]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writerStreaming(io, &buffer);
    const stderr = &stderr_writer.interface;
    stderr.print(fmt, args) catch {};
    stderr.flush() catch {};
}

fn connectionThread(
    io: std.Io,
    allocator: std.mem.Allocator,
    connection: vsock.Connection,
) void {
    defer connection.close();
    handleConnection(io, allocator, connection) catch |err| {
        var buffer: [256]u8 = undefined;
        var stderr_writer = std.Io.File.stderr().writerStreaming(io, &buffer);
        const stderr = &stderr_writer.interface;
        stderr.print("linux-actiond guest worker connection failed: {s}\n", .{@errorName(err)}) catch {};
        stderr.flush() catch {};
    };
}

fn handleConnection(
    io: std.Io,
    allocator: std.mem.Allocator,
    connection: vsock.Connection,
) !void {
    while (true) {
        handleConnectionFrame(io, allocator, connection) catch |err| switch (err) {
            error.UnexpectedEof => return,
            else => |e| return e,
        };
    }
}

fn handleConnectionFrame(
    io: std.Io,
    allocator: std.mem.Allocator,
    connection: vsock.Connection,
) !void {
    var header_bytes: [control_protocol.encoded_header_len]u8 = undefined;
    try connection.readExact(&header_bytes);

    const header = try control_protocol.decodeHeader(&header_bytes);
    const kind = try control_protocol.decodeCallKind(header.tag);
    if (kind != .unary) return error.InvalidCallKind;

    const payload_len = try header.payloadLen();
    const frame = try allocator.alloc(u8, control_protocol.encoded_header_len + payload_len);
    defer allocator.free(frame);
    @memcpy(frame[0..control_protocol.encoded_header_len], &header_bytes);
    try connection.readExact(frame[control_protocol.encoded_header_len..]);

    const request = try control_protocol.decodeRequest(frame);
    const response_body = dispatchControlRequest(io, allocator, request) catch |err| {
        try writeResponse(connection, .{
            .status = .application_error,
            .body = @errorName(err),
        });
        return;
    };
    defer allocator.free(response_body);

    try writeResponse(connection, .{
        .status = .ok,
        .body = response_body,
    });
}

pub fn dispatchControlRequest(
    io: std.Io,
    allocator: std.mem.Allocator,
    request: control_protocol.Request,
) ![]u8 {
    if (request.kind == .unary and std.mem.eql(u8, request.method, control_protocol.actiondfs_stats_method)) {
        if (request.body.len != 0) return error.InvalidCallKind;
        return try readActiondfsStats(io, allocator);
    }
    if (request.kind == .unary and std.mem.eql(u8, request.method, control_protocol.configure_upstream_method)) {
        const config = try control_protocol.decodeUpstreamConfig(request.body);
        const tunnel = guest_egress orelse return error.EgressUnavailable;
        try tunnel.configure(io, config);
        guest_upstream.onGuestConfigured(io);
        logGuestInfo(io, "linux-actiond guest upstream tunnel configured for {s}:{d}\n", .{ config.host, config.port });
        return try allocator.alloc(u8, 0);
    }
    if (request.kind == .unary and std.mem.eql(u8, request.method, control_protocol.sync_method)) {
        if (request.body.len != 0) return error.InvalidCallKind;
        // LRU order for the next boot's scan.
        if (guest_evictor) |evictor| evictor.persistAccessTimes(io);
        if (comptime builtin.os.tag == .linux) syncAndFreezeCas();
        return try allocator.alloc(u8, 0);
    }
    if (request.kind == .unary and std.mem.eql(u8, request.method, control_protocol.egress_echo_method)) {
        const tunnel = guest_egress orelse return error.EgressUnavailable;
        return try egress.echo(io, allocator, tunnel.dialer(), request.body);
    }

    return error.UnsupportedMethod;
}

/// For the Sync control method, sent right before the host stops the VM:
/// writes everything back, then freezes the CAS filesystem (FIFREEZE) so
/// actions still finishing cannot leave entries or blobs half-written after
/// the flush. Without the freeze (e.g. /cas not a frozen-capable mount) the
/// sync alone still covers everything written so far.
fn syncAndFreezeCas() void {
    const linux = std.os.linux;
    linux.sync();
    const fd_rc = linux.open(guest_cas_root_path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) {
        std.log.warn("Sync: open {s} failed: {t}", .{ guest_cas_root_path, linux.errno(fd_rc) });
        return;
    }
    const fd: linux.fd_t = @intCast(fd_rc);
    defer _ = linux.close(fd);
    const fifreeze: u32 = 0xC0045877; // _IOWR('X', 119, int)
    const errno = linux.errno(linux.ioctl(fd, fifreeze, 0));
    if (errno != .SUCCESS) std.log.warn("Sync: freezing {s} failed: {t}", .{ guest_cas_root_path, errno });
}

const actiondfs_proc_stats_path = "/proc/actiondfs_stats";

fn readActiondfsStats(io: std.Io, allocator: std.mem.Allocator) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    // The proc file exists only in kernels built with
    // `--config=executor_timing_logs`; the scheduler, remote and upstream
    // counters below are reported either way.
    appendProcFile(io, allocator, actiondfs_proc_stats_path, &out) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
    try cas.appendPutFileStats(allocator, &out);
    try bytestream_service.appendStats(allocator, &out);
    try grpc_http2_server.appendStats(allocator, &out);
    try execution_service.appendStats(allocator, &out);
    if (guest_worker_pool) |pool| try pool.appendStats(io, allocator, &out);
    if (guest_scheduler_enabled) try guest_scheduler.appendStats(io, allocator, &out);
    if (guest_remote_enabled) try guest_remote_backend.appendStats(io, allocator, &out);
    if (guest_evictor) |evictor| try cas_eviction.appendStats(evictor.tracker, allocator, &out);
    try guest_upstream.appendGuestStats(allocator, &out);
    var status_buffer: [4096]u8 = undefined;
    var meminfo_buffer: [4096]u8 = undefined;
    const status = std.Io.Dir.cwd().readFile(io, "/proc/self/status", &status_buffer) catch "";
    const meminfo = std.Io.Dir.cwd().readFile(io, "/proc/meminfo", &meminfo_buffer) catch "";
    try appendGuestProcessStats(allocator, status, meminfo, &out);
    return try out.toOwnedSlice(allocator);
}

/// Thread count and memory of the guest worker process and the guest, from
/// `/proc/self/status` and `/proc/meminfo`; a field the text lacks is left out.
fn appendGuestProcessStats(allocator: std.mem.Allocator, status: []const u8, meminfo: []const u8, out: *std.ArrayListUnmanaged(u8)) !void {
    const fields = [_]struct { text: []const u8, key: []const u8, name: []const u8 }{
        .{ .text = status, .key = "Threads:", .name = "guest_process_threads" },
        .{ .text = status, .key = "VmRSS:", .name = "guest_process_rss_kib" },
        .{ .text = status, .key = "VmHWM:", .name = "guest_process_rss_peak_kib" },
        .{ .text = meminfo, .key = "MemTotal:", .name = "guest_mem_total_kib" },
        .{ .text = meminfo, .key = "MemAvailable:", .name = "guest_mem_available_kib" },
    };
    for (fields) |field| {
        const value = procField(field.text, field.key) orelse continue;
        try out.print(allocator, "{s} {d}\n", .{ field.name, value });
    }
}

fn procField(text: []const u8, key: []const u8) ?u64 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, key)) continue;
        var values = std.mem.tokenizeAny(u8, line[key.len..], " \t");
        return std.fmt.parseInt(u64, values.next() orelse return null, 10) catch null;
    }
    return null;
}

test "guest worker reports its threads and memory from proc" {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(std.testing.allocator);
    try appendGuestProcessStats(
        std.testing.allocator,
        "Name:\tlinux-actiond\nVmHWM:\t  204800 kB\nVmRSS:\t  102400 kB\nThreads:\t517\n",
        "MemTotal:       25165824 kB\nMemFree: 1 kB\nMemAvailable:   20000000 kB\n",
        &out,
    );
    try std.testing.expectEqualStrings(
        "guest_process_threads 517\nguest_process_rss_kib 102400\nguest_process_rss_peak_kib 204800\nguest_mem_total_kib 25165824\nguest_mem_available_kib 20000000\n",
        out.items,
    );

    out.clearRetainingCapacity();
    try appendGuestProcessStats(std.testing.allocator, "Threads:\tmany\n", "", &out);
    try std.testing.expectEqualStrings("", out.items);
}

fn appendProcFile(io: std.Io, allocator: std.mem.Allocator, path: []const u8, out: *std.ArrayListUnmanaged(u8)) !void {
    var file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);

    var buffer: [4096]u8 = undefined;
    while (true) {
        const n = try readFd(file.handle, &buffer);
        if (n == 0) break;
        try out.appendSlice(allocator, buffer[0..n]);
        if (out.items.len > 1024 * 1024) return error.MessageTooLarge;
    }
}

test "guest worker reads MemTotal from /proc/meminfo" {
    try std.testing.expectEqual(@as(?u64, 16384), memTotalMib("MemTotal:       16777216 kB\nMemFree:  1 kB\n"));
    try std.testing.expectEqual(@as(?u64, null), memTotalMib("MemFree:  1 kB\n"));
    try std.testing.expectEqual(@as(?u64, null), memTotalMib("MemTotal: lots kB\n"));
}

test "guest worker keeps worker chroots under /work" {
    try std.testing.expectEqualStrings("/work/workers", guest_worker_root_path);
}

fn readFd(fd: std.Io.File.Handle, buffer: []u8) !usize {
    while (true) {
        const rc = std.posix.system.read(fd, buffer.ptr, buffer.len);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            else => return error.ReadFailed,
        }
    }
}

fn writeResponse(connection: vsock.Connection, response: control_protocol.Response) !void {
    var header: [control_protocol.encoded_header_len]u8 = undefined;
    try control_protocol.encodeResponseHeader(&header, response);
    try connection.writeAll(&header);
    try connection.writeAll(response.body);
}

test "guest worker is Linux-only" {
    if (comptime builtin.os.tag != .linux) {
        try std.testing.expectError(error.UnsupportedHost, run(std.testing.io));
    }
}

test "guest worker uses guest-native CAS for actiondfs reads" {
    try std.testing.expectEqualStrings("/cas/blobs/sha256", guest_cas_blob_root_path);
    try std.testing.expectEqualStrings("/cas/actiondfs-stage", guest_actiondfs_stage_root_path);
}

test "guest worker rejects malformed actiondfs stats requests before touching proc" {
    try std.testing.expectError(error.InvalidCallKind, dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.actiondfs_stats_method,
        .body = "unexpected",
    }));
}

test "guest worker reports stats without the actiondfs proc file" {
    // Kernels built without actiondfs stats have no proc file (neither has
    // the test host); the call must still report the other counters.
    if (std.Io.Dir.cwd().access(std.testing.io, actiondfs_proc_stats_path, .{})) |_| return error.SkipZigTest else |_| {}
    const response = try dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.actiondfs_stats_method,
        .body = "",
    });
    defer std.testing.allocator.free(response);
    try std.testing.expect(std.mem.indexOf(u8, response, "execution_runs ") != null);
}

test "guest worker answers Sync with an empty body and rejects a body" {
    const response = try dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.sync_method,
        .body = "",
    });
    defer std.testing.allocator.free(response);
    try std.testing.expectEqualStrings("", response);
    try std.testing.expectError(error.InvalidCallKind, dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.sync_method,
        .body = "x",
    }));
}

test "guest worker validates ConfigureUpstream before touching the tunnel" {
    try std.testing.expectError(error.InvalidUpstreamConfig, dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.configure_upstream_method,
        .body = "x",
    }));
    var body_buffer: [control_protocol.max_upstream_config_len]u8 = undefined;
    const body = try control_protocol.encodeUpstreamConfig(&body_buffer, .{ .host = "remote.buildbuddy.io", .port = 443 });
    try std.testing.expectError(error.EgressUnavailable, dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.configure_upstream_method,
        .body = body,
    }));
}

test "guest worker configures the upstream tunnel and echoes through it" {
    var tunnel: egress.Tunnel = .{ .pool_wait_ms = 0 };
    defer tunnel.deinit(std.testing.io);
    guest_egress = &tunnel;
    defer guest_egress = null;

    // No upstream yet: the echo fails cleanly instead of hanging.
    try std.testing.expectError(error.UpstreamNotConfigured, dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.egress_echo_method,
        .body = "ping",
    }));

    var body_buffer: [control_protocol.max_upstream_config_len]u8 = undefined;
    const body = try control_protocol.encodeUpstreamConfig(&body_buffer, .{ .host = "remote.buildbuddy.io", .port = 443 });
    const response = try dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.configure_upstream_method,
        .body = body,
    });
    defer std.testing.allocator.free(response);
    try std.testing.expectEqualStrings("", response);
    try std.testing.expectEqualStrings("remote.buildbuddy.io", tunnel.endpoint(std.testing.io).?.host());
    // Configured but no host connections pooled: the echo reports it.
    try std.testing.expectError(error.TunnelUnavailable, dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = control_protocol.egress_echo_method,
        .body = "ping",
    }));
}

test "guest worker rejects REAPI over the stats control channel" {
    try std.testing.expectError(error.UnsupportedMethod, dispatchControlRequest(std.testing.io, std.testing.allocator, .{
        .kind = .unary,
        .method = reapi_dispatch.capabilities_get,
        .body = "",
    }));
}
