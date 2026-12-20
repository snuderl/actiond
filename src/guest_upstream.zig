//! Guest side of the upstream cache connection: joins the egress tunnel
//! (`egress.zig`), the TLS or plaintext connector and the gRPC upstream
//! client (`upstream_grpc.zig`) into the `upstream.Upstream` that
//! `reapi_dispatch.Server.upstream` reads through to.
//!
//! The host turns this on with `serve-vm --upstream=host:port`, which adds
//! `actiond.upstream=tls` (default) or `actiond.upstream=plaintext`
//! (`--upstream-tls=off`) to the kernel command line. Without that token the
//! guest has no upstream and behaves exactly as before.
//!
//! The upstream endpoint arrives later and asynchronously, through the
//! `ConfigureUpstream` control method, and may be re-sent. Until it arrives
//! every upstream call fails fast with `error.UpstreamOffline` without dialing
//! or touching the shared availability state, so the read-through paths
//! serve local state only. The first `ConfigureUpstream` fixes the TLS server
//! name and HTTP/2 `:authority` for the guest's lifetime; the host dials only
//! its own `--upstream` anyway, so a later different host name is logged and
//! ignored. Every `ConfigureUpstream` clears the offline backoff so a
//! reconfigured tunnel is tried at once. Connections are made lazily on the
//! first call after that, and re-made by the gRPC client after loss.
//!
//! Plaintext mode is for tests and local stand-in upstreams (another actiond)
//! only. Those do not serve `compressed-blobs`, so ByteStream uses identity
//! resource names in plaintext mode.
//!
//! Counters for every upstream call are kept in `Stats`, logged when they
//! change and appended to the guest stats control method.
const std = @import("std");
const body_sink = @import("body_sink.zig");
const egress = @import("egress.zig");
const grpc_client = @import("grpc_client.zig");
const http2_client = @import("http2_client.zig");
const invocation_stats = @import("invocation_stats.zig");
const reapi = @import("reapi.zig");
const tls_stream = @import("tls_stream.zig");
const upstream = @import("upstream.zig");
const upstream_grpc = @import("upstream_grpc.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Mode = enum {
    tls,
    plaintext,

    pub fn cmdlineValue(self: Mode) []const u8 {
        return switch (self) {
            .tls => "tls",
            .plaintext => "plaintext",
        };
    }
};

pub const cmdline_prefix = "actiond.upstream=";

/// The kernel argument (with a leading space) that turns the guest upstream on.
pub fn kernelArg(mode: Mode) []const u8 {
    return switch (mode) {
        .tls => " " ++ cmdline_prefix ++ "tls",
        .plaintext => " " ++ cmdline_prefix ++ "plaintext",
    };
}

/// The upstream mode from the guest kernel command line; null when the host
/// has no `--upstream`. The last token wins.
pub fn modeFromCmdline(cmdline: []const u8) error{InvalidUpstreamMode}!?Mode {
    var mode: ?Mode = null;
    var tokens = std.mem.tokenizeAny(u8, cmdline, " \n\t");
    while (tokens.next()) |token| {
        if (!std.mem.startsWith(u8, token, cmdline_prefix)) continue;
        mode = std.meta.stringToEnum(Mode, token[cmdline_prefix.len..]) orelse return error.InvalidUpstreamMode;
    }
    return mode;
}

pub const Method = enum {
    get_action_result,
    find_missing_blobs,
    batch_read_blobs,
    read_blob,
    batch_update_blobs,
    write_blob,
    execute,
    wait_execution,
};
const method_count = std.enums.values(Method).len;

/// Upstream call counters. `calls` counts calls sent towards the upstream
/// (not those refused because it was offline or unconfigured); `failures`
/// counts those that ended in an error other than NotFound.
pub const Stats = struct {
    calls: [method_count]std.atomic.Value(u64) = @splat(.init(0)),
    failures: [method_count]std.atomic.Value(u64) = @splat(.init(0)),
    /// Calls refused before sending: not configured yet, or offline backoff.
    refused: std.atomic.Value(u64) = .init(0),
    /// Blob and ActionResult bytes received (uncompressed).
    bytes_received: std.atomic.Value(u64) = .init(0),

    pub fn callCount(self: *const Stats, method: Method) u64 {
        return self.calls[@intFromEnum(method)].load(.monotonic);
    }

    pub fn failureCount(self: *const Stats, method: Method) u64 {
        return self.failures[@intFromEnum(method)].load(.monotonic);
    }

    /// One line, `upstream key=value ...`, without a newline.
    pub fn format(self: *const Stats, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("upstream");
        for (std.enums.values(Method)) |method| {
            try writer.print(" {t}={d}/{d}", .{ method, self.callCount(method), self.failureCount(method) });
        }
        try writer.print(" refused={d} bytes_received={d}", .{ self.refused.load(.monotonic), self.bytes_received.load(.monotonic) });
    }

    fn total(self: *const Stats) u64 {
        var sum: u64 = self.refused.load(.monotonic);
        for (&self.calls) |*count| sum +%= count.load(.monotonic);
        return sum;
    }
};

/// The guest's upstream. Must not move after `init`.
pub const GuestUpstream = struct {
    allocator: Allocator,
    io: Io,
    egress_dialer: egress.Dialer,
    mode: Mode,
    config: upstream_grpc.Config,
    client_options: grpc_client.Options,
    /// Shared by every caller through `interface()`; cleared on configure.
    availability: upstream.Availability,
    recent_misses: upstream.RecentMisses = .{},
    stats: Stats = .{},
    /// Bytes to and from the upstream, per invocation of the calling request.
    invocations: ?*invocation_stats.Registry = null,

    /// Guards the lazy construction below.
    mutex: Io.Mutex = .init,
    /// Set (release) once `grpc` and its connector are built.
    ready: std.atomic.Value(bool) = .init(false),
    /// The endpoint the connector was built for; its host is the TLS server
    /// name and `:authority`.
    endpoint: egress.Endpoint = .{},
    tls: tls_stream.Connector = undefined,
    plain: http2_client.PlainConnector = undefined,
    grpc: upstream_grpc.GrpcUpstream = undefined,
    tls_roots: tls_stream.RootSource = .default,

    pub const Options = struct {
        config: upstream_grpc.Config = .{},
        /// `authority` and `scheme` are filled in from the endpoint and mode.
        client_options: grpc_client.Options = default_client_options,
        roots: tls_stream.RootSource = .default,
    };

    /// Tuned for many long Execute streams (remote-first builds run with
    /// `--jobs` in the hundreds). Every frame and every tick wakes all the
    /// waiters of a connection, so fewer streams per connection and a slower
    /// tick keep those wakeups cheap: 32 connections of 32 streams carry
    /// 1024 concurrent calls, and a cancelled call notices within 100 ms.
    pub const default_client_options: grpc_client.Options = .{
        .authority = "",
        .http2 = .{ .tick_ms = 100 },
        .max_connections = 32,
        .streams_per_connection = 32,
    };

    pub fn init(self: *GuestUpstream, allocator: Allocator, io: Io, egress_dialer: egress.Dialer, mode: Mode, options: Options) void {
        var config = options.config;
        // Plaintext upstreams are local actiond stand-ins without
        // `compressed-blobs` support.
        if (mode == .plaintext) config.bytestream_zstd = false;
        self.* = .{
            .allocator = allocator,
            .io = io,
            .egress_dialer = egress_dialer,
            .mode = mode,
            .config = config,
            .client_options = options.client_options,
            .availability = .{ .backoff = config.backoff },
            .tls_roots = options.roots,
        };
    }

    /// Only when no call is in progress.
    pub fn deinit(self: *GuestUpstream) void {
        if (self.ready.load(.acquire)) {
            self.grpc.deinit();
            if (self.mode == .tls) self.tls.deinit();
        }
        self.* = undefined;
    }

    pub fn interface(self: *GuestUpstream) upstream.Upstream {
        return .{ .ptr = self, .vtable = &vtable, .availability = &self.availability, .recent_misses = &self.recent_misses, .ready = &self.ready };
    }

    pub fn isConfigured(self: *GuestUpstream) bool {
        return self.ready.load(.acquire);
    }

    /// Call after the egress tunnel accepted a `ConfigureUpstream`. Builds the
    /// client on the first call; clears the offline backoff on every call.
    pub fn onConfigured(self: *GuestUpstream, io: Io) void {
        const next = self.egress_dialer.endpoint(io) orelse return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (!self.ready.load(.acquire)) {
            self.endpoint = next;
            const host = self.endpoint.host();
            var client_options = self.client_options;
            client_options.authority = host;
            client_options.scheme = if (self.mode == .tls) "https" else "http";
            const connector: http2_client.Connector = switch (self.mode) {
                .tls => blk: {
                    self.tls = .init(self.allocator, self.http2Dialer(), .{ .server_name = host, .roots = self.tls_roots });
                    break :blk self.tls.connector();
                },
                .plaintext => blk: {
                    self.plain = .{ .dialer = self.http2Dialer() };
                    break :blk self.plain.connector();
                },
            };
            self.grpc = .init(self.allocator, self.io, connector, client_options, self.config);
            self.ready.store(true, .release);
            std.log.info("guest upstream ready for {s}:{d} ({t})", .{ host, next.port, self.mode });
        } else if (!std.mem.eql(u8, next.host(), self.endpoint.host())) {
            std.log.warn("guest upstream keeps server name {s}; ignoring reconfigured host {s}", .{ self.endpoint.host(), next.host() });
        }
        self.availability.recordSuccess();
    }

    fn http2Dialer(self: *GuestUpstream) http2_client.Dialer {
        return .{ .ctx = self, .dial_fn = dialEgress };
    }

    fn dialEgress(ctx: *anyopaque, io: Io) anyerror!Io.net.Socket.Handle {
        const self: *GuestUpstream = @ptrCast(@alignCast(ctx));
        const stream = try self.egress_dialer.dial(io);
        return stream.socket.handle;
    }

    /// The stats line: the call counters, then the connections dialed so far
    /// and open now (both 0 before `onConfigured`). Without a newline.
    pub fn formatStats(self: *GuestUpstream, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try self.stats.format(writer);
        var dialed: u64 = 0;
        var open: usize = 0;
        if (self.ready.load(.acquire)) {
            dialed = self.grpc.client.connectAttempts();
            open = self.grpc.client.connectionCount();
        }
        try writer.print(" connections_dialed={d} connections_open={d}", .{ dialed, open });
    }

    /// The configured client's interface, or null before `onConfigured`.
    fn inner(self: *GuestUpstream) ?upstream.Upstream {
        if (!self.ready.load(.acquire)) return null;
        return self.grpc.interface();
    }

    fn fromPtr(ptr: *anyopaque) *GuestUpstream {
        return @ptrCast(@alignCast(ptr));
    }

    /// The configured client, counting the call; `error.UpstreamOffline`
    /// before configuration.
    fn begin(self: *GuestUpstream, method: Method) upstream.Error!upstream.Upstream {
        const client = self.inner() orelse {
            _ = self.stats.refused.fetchAdd(1, .monotonic);
            return error.UpstreamOffline;
        };
        _ = self.stats.calls[@intFromEnum(method)].fetchAdd(1, .monotonic);
        return client;
    }

    fn end(self: *GuestUpstream, method: Method, result: anytype) @TypeOf(result) {
        if (result) |_| {} else |err| switch (err) {
            error.NotFound => {},
            else => _ = self.stats.failures[@intFromEnum(method)].fetchAdd(1, .monotonic),
        }
        return result;
    }

    fn received(self: *GuestUpstream, options: upstream.CallOptions, bytes: usize) void {
        _ = self.stats.bytes_received.fetchAdd(bytes, .monotonic);
        if (self.invocations) |registry| registry.addFor(self.io, options.ctx, .upstream_bytes_fetched, bytes);
    }

    fn sent(self: *GuestUpstream, options: upstream.CallOptions, bytes: u64) void {
        if (self.invocations) |registry| registry.addFor(self.io, options.ctx, .upstream_bytes_uploaded, bytes);
    }

    const vtable: upstream.Upstream.VTable = .{
        .getActionResult = getActionResult,
        .findMissingBlobs = findMissingBlobs,
        .batchReadBlobs = batchReadBlobs,
        .readBlob = readBlob,
        .batchUpdateBlobs = batchUpdateBlobs,
        .writeBlob = writeBlob,
        .execute = execute,
        .waitExecution = waitExecution,
    };

    fn getActionResult(ptr: *anyopaque, io: Io, allocator: Allocator, options: upstream.CallOptions, request: upstream.GetActionResultRequest) upstream.Error!?[]u8 {
        const self = fromPtr(ptr);
        const client = try self.begin(.get_action_result);
        const result = self.end(.get_action_result, client.vtable.getActionResult(client.ptr, io, allocator, options, request));
        if (result) |maybe| {
            if (maybe) |bytes| self.received(options, bytes.len);
        } else |_| {}
        return result;
    }

    fn findMissingBlobs(ptr: *anyopaque, io: Io, allocator: Allocator, options: upstream.CallOptions, digests: []const reapi.Digest, missing_out: []bool) upstream.Error!void {
        const self = fromPtr(ptr);
        const client = try self.begin(.find_missing_blobs);
        return self.end(.find_missing_blobs, client.vtable.findMissingBlobs(client.ptr, io, allocator, options, digests, missing_out));
    }

    fn batchReadBlobs(ptr: *anyopaque, io: Io, allocator: Allocator, options: upstream.CallOptions, digests: []const reapi.Digest) upstream.Error![]upstream.BlobRead {
        const self = fromPtr(ptr);
        const client = try self.begin(.batch_read_blobs);
        const result = self.end(.batch_read_blobs, client.vtable.batchReadBlobs(client.ptr, io, allocator, options, digests));
        if (result) |reads| {
            var total: usize = 0;
            for (reads) |read| total += read.data.len;
            self.received(options, total);
        } else |_| {}
        return result;
    }

    fn readBlob(ptr: *anyopaque, io: Io, allocator: Allocator, options: upstream.CallOptions, digest: reapi.Digest, sink: body_sink.Writer) upstream.Error!void {
        const self = fromPtr(ptr);
        const client = try self.begin(.read_blob);
        var counting: CountingSink = .{ .inner = sink };
        defer self.received(options, counting.bytes);
        return self.end(.read_blob, client.vtable.readBlob(client.ptr, io, allocator, options, digest, counting.writer()));
    }

    fn batchUpdateBlobs(ptr: *anyopaque, io: Io, allocator: Allocator, options: upstream.CallOptions, blobs: []const upstream.UploadBlob, status_out: []reapi.StatusCode) upstream.Error!void {
        const self = fromPtr(ptr);
        const client = try self.begin(.batch_update_blobs);
        const result = self.end(.batch_update_blobs, client.vtable.batchUpdateBlobs(client.ptr, io, allocator, options, blobs, status_out));
        if (result) |_| {
            var total: u64 = 0;
            for (blobs) |blob| total += blob.data.len;
            self.sent(options, total);
        } else |_| {}
        return result;
    }

    fn writeBlob(ptr: *anyopaque, io: Io, allocator: Allocator, options: upstream.CallOptions, digest: reapi.Digest, source: *Io.Reader) upstream.Error!void {
        const self = fromPtr(ptr);
        const client = try self.begin(.write_blob);
        const result = self.end(.write_blob, client.vtable.writeBlob(client.ptr, io, allocator, options, digest, source));
        if (result) |_| self.sent(options, @intCast(@max(digest.size_bytes, 0))) else |_| {}
        return result;
    }

    fn execute(ptr: *anyopaque, io: Io, allocator: Allocator, options: upstream.CallOptions, request: upstream.ExecuteRequest, sink: upstream.OperationSink) upstream.Error!void {
        const self = fromPtr(ptr);
        const client = try self.begin(.execute);
        return self.end(.execute, client.vtable.execute(client.ptr, io, allocator, options, request, sink));
    }

    fn waitExecution(ptr: *anyopaque, io: Io, allocator: Allocator, options: upstream.CallOptions, operation_name: []const u8, sink: upstream.OperationSink) upstream.Error!void {
        const self = fromPtr(ptr);
        const client = try self.begin(.wait_execution);
        return self.end(.wait_execution, client.vtable.waitExecution(client.ptr, io, allocator, options, operation_name, sink));
    }
};

const CountingSink = struct {
    inner: body_sink.Writer,
    bytes: usize = 0,

    fn writer(self: *CountingSink) body_sink.Writer {
        return .{ .ctx = self, .write_all = writeAll };
    }

    fn writeAll(ctx: *anyopaque, io: Io, allocator: Allocator, bytes: []const u8) anyerror!void {
        const self: *CountingSink = @ptrCast(@alignCast(ctx));
        try self.inner.writeAll(io, allocator, bytes);
        self.bytes += bytes.len;
    }
};

// The guest's single instance.

var guest_instance: GuestUpstream = undefined;
var guest_instance_upstream: upstream.Upstream = undefined;
var guest_instance_set = std.atomic.Value(bool).init(false);
/// Outside `GuestUpstream`, which tests build on the stack: 1.3 MB of slots.
var guest_blob_presence: upstream.BlobPresence = .{};

/// Builds the guest's upstream when the kernel command line asks for one and
/// returns it for `reapi_dispatch.Server.upstream`; null otherwise. Call once.
pub fn wireGuest(io: Io, allocator: Allocator, cmdline: []const u8, egress_dialer: egress.Dialer, invocations: ?*invocation_stats.Registry) ?*upstream.Upstream {
    const parsed = modeFromCmdline(cmdline) catch {
        std.log.err("guest upstream: invalid {s} value on the kernel command line; upstream off", .{cmdline_prefix});
        return null;
    };
    const mode = parsed orelse return null;
    guest_instance.init(allocator, io, egress_dialer, mode, .{});
    guest_instance.invocations = invocations;
    guest_instance_upstream = guest_instance.interface();
    guest_instance_upstream.blob_presence = &guest_blob_presence;
    guest_instance_set.store(true, .release);
    std.log.info("guest upstream enabled ({t}); waiting for ConfigureUpstream", .{mode});
    const reporter = std.Thread.spawn(.{}, reportThread, .{ io, &guest_instance.stats }) catch null;
    if (reporter) |thread| thread.detach();
    return &guest_instance_upstream;
}

/// Hook for the `ConfigureUpstream` control method.
pub fn onGuestConfigured(io: Io) void {
    if (!guest_instance_set.load(.acquire)) return;
    guest_instance.onConfigured(io);
}

/// Appends the guest upstream counters line, if there is an upstream.
pub fn appendGuestStats(allocator: Allocator, out: *std.ArrayListUnmanaged(u8)) !void {
    if (!guest_instance_set.load(.acquire)) return;
    var line: std.Io.Writer.Allocating = .init(allocator);
    defer line.deinit();
    try guest_instance.formatStats(&line.writer);
    try out.appendSlice(allocator, line.written());
    try out.append(allocator, '\n');
}

const report_interval_ms = 10_000;

/// Logs the counters every `report_interval_ms` while they change.
fn reportThread(io: Io, stats: *Stats) void {
    var last: u64 = 0;
    while (true) {
        io.sleep(.fromMilliseconds(report_interval_ms), .awake) catch return;
        const now = stats.total();
        if (now == last) continue;
        last = now;
        var buffer: [512]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&buffer);
        stats.format(&writer) catch continue;
        std.log.info("guest {s}", .{writer.buffered()});
    }
}

// --- Tests -----------------------------------------------------------------

const testing = std.testing;
const cas = @import("cas.zig");
const grpc_call = @import("grpc_call.zig");
const grpc_http2_server = @import("grpc_http2_server.zig");
const reapi_dispatch = @import("reapi_dispatch.zig");
const routing_policy = @import("routing_policy.zig");

test "modeFromCmdline reads the upstream mode token" {
    try testing.expectEqual(@as(?Mode, null), try modeFromCmdline("console=hvc0 actiond.scheduler=1"));
    try testing.expectEqual(@as(?Mode, .tls), try modeFromCmdline("console=hvc0 actiond.upstream=tls\n"));
    try testing.expectEqual(@as(?Mode, .plaintext), try modeFromCmdline(kernelArg(.plaintext)));
    try testing.expectEqual(@as(?Mode, .tls), try modeFromCmdline(kernelArg(.tls)));
    try testing.expectError(error.InvalidUpstreamMode, modeFromCmdline("actiond.upstream=yes"));
}

/// A real actiond REAPI server on loopback standing in for the upstream.
const StandIn = struct {
    tmp: testing.TmpDir,
    reapi: reapi_dispatch.Server,
    server: grpc_client.TestServer,

    fn start(self: *StandIn) !void {
        self.tmp = testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        const store = cas.Store.init(self.tmp.dir);
        try store.ensureLayout(testing.io);
        self.reapi = reapi_dispatch.Server.init(store);
        try self.server.start(testing.io, grpc_http2_server.Dispatcher.fromReapiServer(&self.reapi));
    }

    fn stop(self: *StandIn) void {
        self.server.stop();
        self.tmp.cleanup();
    }
};

test "GuestUpstream refuses calls before ConfigureUpstream without dialing or backing off" {
    const io = testing.io;
    var tunnel: egress.Tunnel = .{ .pool_wait_ms = 0 };
    defer tunnel.deinit(io);
    var guest: GuestUpstream = undefined;
    guest.init(testing.allocator, io, tunnel.dialer(), .plaintext, .{});
    defer guest.deinit();
    var up = guest.interface();

    const ctx: grpc_call.RequestContext = .{};
    var hash: [64]u8 = undefined;
    const digest = cas.Digest.fromBytes("x").toReapi(&hash);
    var missing: [1]bool = undefined;
    for (0..3) |_| {
        try testing.expectError(error.UpstreamOffline, up.findMissingBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest}, &missing));
    }
    try testing.expectError(error.UpstreamOffline, up.getActionResult(io, testing.allocator, .{ .ctx = &ctx }, .{ .action_digest = digest }));
    // Not configured is not a transport failure: no backoff to wait out
    // later. Routing still sees it as offline, so work stays local.
    try testing.expect(guest.availability.isOnlineAt(upstream.nowNs(io)));
    try testing.expect(!up.isOnline(io));
    try testing.expectEqual(routing_policy.UpstreamState.offline, routing_policy.UpstreamState.of(&up, io));
    try testing.expectEqual(@as(u64, 4), guest.stats.refused.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), guest.stats.callCount(.find_missing_blobs));

    // A ConfigureUpstream that the tunnel did not accept changes nothing.
    guest.onConfigured(io);
    try testing.expect(!guest.isConfigured());
}

test "GuestUpstream reads through a configured plaintext tunnel and clears backoff on reconfigure" {
    const io = testing.io;
    var stand_in: StandIn = undefined;
    try stand_in.start();
    defer stand_in.stop();
    const stored = try stand_in.reapi.store.putBytes(io, "blob only the upstream has");
    const absent = cas.Digest.fromBytes("nobody has this");

    // The test plays the host side: a TCP dialer stands in for the vsock tunnel.
    var tcp = try egress.TcpDialer.init(.{ .host = "127.0.0.1", .port = stand_in.server.port });
    var guest: GuestUpstream = undefined;
    guest.init(testing.allocator, io, tcp.dialer(), .plaintext, .{});
    defer guest.deinit();
    var up = guest.interface();
    try testing.expect(!up.isOnline(io));
    guest.onConfigured(io);
    try testing.expect(guest.isConfigured());
    try testing.expect(up.isOnline(io));
    try testing.expectEqualStrings("127.0.0.1", guest.endpoint.host());

    const ctx: grpc_call.RequestContext = .{};
    var hashes: [2][64]u8 = undefined;
    const digests = [_]reapi.Digest{ stored.toReapi(&hashes[0]), absent.toReapi(&hashes[1]) };
    var missing: [2]bool = undefined;
    try up.findMissingBlobs(io, testing.allocator, .{ .ctx = &ctx }, &digests, &missing);
    try testing.expectEqualSlices(bool, &.{ false, true }, &missing);

    // ByteStream uses identity names in plaintext mode, which actiond serves.
    var collected: std.ArrayListUnmanaged(u8) = .empty;
    defer collected.deinit(testing.allocator);
    var list_writer: body_sink.ArrayListWriter = .{ .out = &collected };
    try up.readBlob(io, testing.allocator, .{ .ctx = &ctx }, digests[0], list_writer.writer());
    try testing.expectEqualStrings("blob only the upstream has", collected.items);
    try testing.expectError(error.NotFound, up.readBlob(io, testing.allocator, .{ .ctx = &ctx }, digests[1], list_writer.writer()));

    try testing.expectEqual(@as(u64, 1), guest.stats.callCount(.find_missing_blobs));
    try testing.expectEqual(@as(u64, 2), guest.stats.callCount(.read_blob));
    try testing.expectEqual(@as(u64, 0), guest.stats.failureCount(.read_blob));
    try testing.expectEqual(@as(u64, "blob only the upstream has".len), guest.stats.bytes_received.load(.monotonic));

    var line: std.Io.Writer.Allocating = .init(testing.allocator);
    defer line.deinit();
    try guest.stats.format(&line.writer);
    try testing.expect(std.mem.indexOf(u8, line.written(), " find_missing_blobs=1/0 ") != null);
    try testing.expect(std.mem.indexOf(u8, line.written(), " batch_update_blobs=0/0 ") != null);

    // Three sequential calls share the one connection.
    var full: std.Io.Writer.Allocating = .init(testing.allocator);
    defer full.deinit();
    try guest.formatStats(&full.writer);
    try testing.expect(std.mem.endsWith(u8, full.written(), " connections_dialed=1 connections_open=1"));

    // A re-sent ConfigureUpstream ends an offline backoff immediately.
    guest.availability.recordFailure(upstream.nowNs(io));
    try testing.expect(!up.isOnline(io));
    guest.onConfigured(io);
    try testing.expect(up.isOnline(io));
}

test "GuestUpstream reports a lost upstream as unavailable and backs off" {
    const io = testing.io;
    // Bind then close: a port with nothing listening, like a stopped upstream.
    const address = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0");
    var listener = try address.listen(io, .{ .reuse_address = true });
    const port = listener.socket.address.getPort();
    listener.deinit(io);

    var tcp = try egress.TcpDialer.init(.{ .host = "127.0.0.1", .port = port });
    var guest: GuestUpstream = undefined;
    guest.init(testing.allocator, io, tcp.dialer(), .plaintext, .{});
    defer guest.deinit();
    var up = guest.interface();
    guest.onConfigured(io);

    const ctx: grpc_call.RequestContext = .{};
    var hash: [64]u8 = undefined;
    const digest = cas.Digest.fromBytes("x").toReapi(&hash);
    var missing: [1]bool = undefined;
    try testing.expectError(error.UpstreamUnavailable, up.findMissingBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest}, &missing));
    try testing.expect(!up.isOnline(io));
    // While backing off, calls fail fast without being sent.
    try testing.expectError(error.UpstreamOffline, up.findMissingBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest}, &missing));
    try testing.expectEqual(@as(u64, 1), guest.stats.callCount(.find_missing_blobs));
    try testing.expectEqual(@as(u64, 1), guest.stats.failureCount(.find_missing_blobs));
}
