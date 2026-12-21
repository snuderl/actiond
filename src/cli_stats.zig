//! `actiond stats`: the per-invocation build summary of a running daemon,
//! read over its public gRPC port (`invocation_stats.admin_stats_method`).
//!
//!   stats [--listen=unix:PATH | --listen=HOST:PORT] [--last | --invocation=ID | --list] [--json]
//!
//! Without a selector it prints the last finished invocation. "Finished"
//! means no call in flight and either every connection that carried the
//! invocation closed (Bazel closes them when a command ends) or no call for
//! `invocation_stats.idle_after_ms`; so a build in a long local phase may
//! look finished for a moment.
//!
//! Calls without a Bazel invocation id are kept by the daemon in one bucket
//! (id ""). It is not a build: `--last` never picks it, and `--list` shows it
//! apart from the invocations.
const std = @import("std");
const grpc_client = @import("grpc_client.zig");
const http2_client = @import("http2_client.zig");
const invocation_stats = @import("invocation_stats.zig");
const reapi_dispatch = @import("reapi_dispatch.zig");
const unix_socket = @import("unix_socket.zig");
const upstream_tunnel = @import("upstream_tunnel.zig");

pub const Selector = union(enum) {
    last,
    list,
    invocation: []const u8,
};

pub const Args = struct {
    listen: ?[]const u8 = null,
    selector: Selector = .last,
    json: bool = false,
};

/// Where a client reaches the daemon: `unix:/path/to.sock` or `host:port`.
pub const DaemonAddress = union(enum) {
    unix: []const u8,
    tcp: struct { host: []const u8, port: u16 },
};

pub const unix_prefix = "unix:";

pub fn parseDaemonAddress(text: []const u8) !DaemonAddress {
    if (std.mem.startsWith(u8, text, unix_prefix)) {
        const path = text[unix_prefix.len..];
        try unix_socket.validatePath(path);
        return .{ .unix = path };
    }
    const address = try upstream_tunnel.parseAddress(text);
    return .{ .tcp = .{ .host = address.host, .port = address.port } };
}

pub fn parseArgs(args: []const []const u8) !Args {
    var out: Args = .{};
    var selectors: u32 = 0;
    for (args) |arg| {
        if (std.mem.startsWith(u8, arg, "--listen=")) {
            out.listen = arg["--listen=".len..];
            _ = try parseDaemonAddress(out.listen.?);
        } else if (std.mem.startsWith(u8, arg, "--invocation=")) {
            const id = arg["--invocation=".len..];
            if (id.len == 0) return error.MissingInvocationId;
            out.selector = .{ .invocation = id };
            selectors += 1;
        } else if (std.mem.eql(u8, arg, "--last")) {
            out.selector = .last;
            selectors += 1;
        } else if (std.mem.eql(u8, arg, "--list")) {
            out.selector = .list;
            selectors += 1;
        } else if (std.mem.eql(u8, arg, "--json")) {
            out.json = true;
        } else {
            return error.UnknownStatsArgument;
        }
    }
    if (selectors > 1) return error.ConflictingStatsSelectors;
    return out;
}

pub const usage =
    \\  stats [--listen=unix:/path/actiond.sock | --listen=127.0.0.1:8980] [--last | --invocation=ID | --list] [--json]
    \\      Build summary of one Bazel invocation (default: the last finished one),
    \\      or --list the invocations the daemon remembers, then the requests that
    \\      carried no invocation id. --listen defaults to the installed service's
    \\      address (its socket when it has one), else 127.0.0.1:8980.
    \\
;

/// Calls `method` on the daemon at `listen` (h2c, over TCP or the Unix
/// socket). Caller frees the result.
fn callDaemon(io: std.Io, allocator: std.mem.Allocator, listen: []const u8, method: []const u8, request: []const u8, timeout_ms: u64) ![]u8 {
    var tcp: http2_client.TcpDialer = undefined;
    var unix: http2_client.UnixDialer = undefined;
    const dialer, const authority = switch (try parseDaemonAddress(listen)) {
        .tcp => |address| blk: {
            tcp = .{ .host = address.host, .port = address.port };
            break :blk .{ tcp.dialer(), listen };
        },
        .unix => |path| blk: {
            unix = .{ .path = path };
            break :blk .{ unix.dialer(), "localhost" };
        },
    };
    var plain = http2_client.PlainConnector{ .dialer = dialer };
    var client = grpc_client.Client.init(allocator, io, plain.connector(), .{
        .authority = authority,
        .scheme = "http",
        .user_agent = "actiond-cli",
        .max_connections = 1,
    });
    defer client.deinit();
    var result = try client.unary(allocator, method, request, .{ .timeout_ms = timeout_ms });
    defer result.status.deinit(allocator);
    if (!result.status.isOk()) {
        allocator.free(result.response);
        return switch (result.status.code) {
            .unimplemented => error.DaemonTooOld,
            .unavailable, .deadline_exceeded => error.DaemonUnreachable,
            else => error.DaemonCallFailed,
        };
    }
    return result.response;
}

/// Whether the daemon at `listen` answers GetCapabilities in time.
pub fn answersCapabilities(io: std.Io, allocator: std.mem.Allocator, listen: []const u8) bool {
    const response = callDaemon(io, allocator, listen, reapi_dispatch.capabilities_get, "", 3_000) catch return false;
    allocator.free(response);
    return true;
}

/// The report text of the daemon at `listen`. Caller frees.
pub fn fetchReport(io: std.Io, allocator: std.mem.Allocator, listen: []const u8) ![]u8 {
    const message = try callDaemon(io, allocator, listen, invocation_stats.admin_stats_method, "", 10_000);
    defer allocator.free(message);
    return allocator.dupe(u8, try invocation_stats.decodeResponse(message));
}

pub fn run(io: std.Io, allocator: std.mem.Allocator, args: Args, default_listen: []const u8, out: *std.Io.Writer) !void {
    const listen = args.listen orelse default_listen;
    const text = fetchReport(io, allocator, listen) catch |err| {
        switch (err) {
            error.DaemonTooOld => try out.print("the daemon at {s} does not serve build stats; upgrade it\n", .{listen}),
            else => try out.print("cannot read stats from the daemon at {s}: {s}\n", .{ listen, @errorName(err) }),
        }
        return error.StatsUnavailable;
    };
    defer allocator.free(text);
    var report = try invocation_stats.parseReport(allocator, text);
    defer report.deinit(allocator);
    const now_ms = std.Io.Clock.real.now(io).toMilliseconds();
    try render(allocator, report, args, now_ms, out);
}

/// Renders `report` for `args` (pure, for tests). `now_ms` is the Unix time
/// the report was read at.
pub fn render(allocator: std.mem.Allocator, report: invocation_stats.Report, args: Args, now_ms: i64, out: *std.Io.Writer) !void {
    // Invocations with an id, oldest first; the unattributed bucket apart.
    var sorted: std.ArrayListUnmanaged(invocation_stats.Snapshot) = .empty;
    defer sorted.deinit(allocator);
    var unattributed: ?invocation_stats.Snapshot = null;
    for (report.invocations) |snapshot| {
        if (snapshot.unattributed()) {
            unattributed = snapshot;
        } else {
            try sorted.append(allocator, snapshot);
        }
    }
    std.mem.sort(invocation_stats.Snapshot, sorted.items, {}, struct {
        fn lessThan(_: void, a: invocation_stats.Snapshot, b: invocation_stats.Snapshot) bool {
            return a.age_ms > b.age_ms;
        }
    }.lessThan);

    switch (args.selector) {
        .list => {
            if (args.json) return writeListJson(report, sorted.items, unattributed, now_ms, out);
            return writeListText(report, sorted.items, unattributed, now_ms, out);
        },
        .last, .invocation => {
            const found = select(sorted.items, args.selector) orelse {
                if (args.json) {
                    try out.writeAll("null\n");
                } else switch (args.selector) {
                    .invocation => |id| try out.print("no stats for invocation {s} (the daemon keeps the last {d})\n", .{ id, report.max }),
                    else => try out.writeAll("no invocations yet\n"),
                }
                return error.InvocationNotFound;
            };
            if (args.json) {
                try std.json.Stringify.value(jsonEntry(found, now_ms), .{ .whitespace = .indent_2 }, out);
                return out.writeAll("\n");
            }
            return writeSummaryText(found, now_ms, out);
        },
    }
}

/// `.last`: the most recently active finished invocation, or, while every
/// one is still running, the most recently active one. `sorted` holds only
/// invocations with an id.
fn select(sorted: []const invocation_stats.Snapshot, selector: Selector) ?invocation_stats.Snapshot {
    switch (selector) {
        .invocation => |id| {
            for (sorted) |snapshot| if (std.mem.eql(u8, snapshot.id, id)) return snapshot;
            return null;
        },
        else => {
            var best: ?invocation_stats.Snapshot = null;
            for (sorted) |snapshot| {
                if (!snapshot.finished()) continue;
                if (best == null or snapshot.idle_ms < best.?.idle_ms) best = snapshot;
            }
            if (best != null) return best;
            for (sorted) |snapshot| {
                if (best == null or snapshot.idle_ms < best.?.idle_ms) best = snapshot;
            }
            return best;
        },
    }
}

fn state(snapshot: invocation_stats.Snapshot) []const u8 {
    return if (snapshot.finished()) "finished" else "running";
}

fn startedMs(snapshot: invocation_stats.Snapshot, now_ms: i64) i64 {
    return now_ms - @as(i64, @intCast(snapshot.age_ms));
}

/// From the first call to the last one the daemon saw.
fn activeMs(snapshot: invocation_stats.Snapshot) u64 {
    return snapshot.age_ms -| snapshot.idle_ms;
}

fn displayId(snapshot: invocation_stats.Snapshot) []const u8 {
    return if (snapshot.id.len == 0) "(no invocation id)" else snapshot.id;
}

fn writeSummaryText(s: invocation_stats.Snapshot, now_ms: i64, out: *std.Io.Writer) !void {
    const e = s.counters.execution;
    const r = s.counters.requests;
    try out.print("invocation {s} ({s})\n", .{ displayId(s), state(s) });
    try out.print("  started    {f} ({f} ago), active {f}\n", .{ Utc{ .ms = startedMs(s, now_ms) }, Duration{ .ms = s.age_ms }, Duration{ .ms = activeMs(s) } });
    try out.print("  actions    {d} Execute requests: {d} ran locally, {d} remotely, {d} from a cache, {d} merged with an identical running action\n", .{ r.execute_requests, e.local, e.remote, e.cache_hits, e.merged });
    try out.print("             {d} spilled from the local queue to remote, {d} failed\n", .{ e.spilled, e.failures });
    try out.print("  fallbacks  {d} to local (upstream unavailable {d}, rejected {d}, infrastructure error {d}), {d} to remote\n", .{ e.fallbacks_to_local, r.fallback_unavailable, r.fallback_rejected, r.fallback_infrastructure, e.fallbacks_to_remote });
    try out.print("  cache      {d} lookups: {d} local hits, {d} upstream hits, {d} misses\n", .{ r.ac_lookups, r.ac_hits_local, r.ac_hits_upstream, r.ac_lookups -| (r.ac_hits_local + r.ac_hits_upstream) });
    try out.print("  transfer   Bazel uploaded {f}, downloaded {f}; upstream fetched {f}, uploaded {f}\n", .{ Bytes{ .n = r.bytes_uploaded }, Bytes{ .n = r.bytes_downloaded }, Bytes{ .n = r.upstream_bytes_fetched }, Bytes{ .n = r.upstream_bytes_uploaded } });
}

fn writeListText(report: invocation_stats.Report, sorted: []const invocation_stats.Snapshot, unattributed: ?invocation_stats.Snapshot, now_ms: i64, out: *std.Io.Writer) !void {
    try out.print("{d} invocations (the daemon keeps the last {d}), oldest first\n", .{ sorted.len, report.max });
    try out.print("{s:<36}  {s:<20}  {s:>8}  {s:<8}  {s:>6}  {s:>6}  {s:>6}  {s:>6}  {s:>7}  {s:>9}\n", .{ "INVOCATION", "STARTED (UTC)", "ACTIVE", "STATE", "EXEC", "LOCAL", "REMOTE", "CACHED", "AC HITS", "FALLBACKS" });
    for (sorted) |s| {
        const e = s.counters.execution;
        const r = s.counters.requests;
        var active: [32]u8 = undefined;
        try out.print("{s:<36}  {f}   {s:>8}  {s:<8}  {d:>6}  {d:>6}  {d:>6}  {d:>6}  {d:>7}  {d:>9}\n", .{
            displayId(s),
            Utc{ .ms = startedMs(s, now_ms) },
            (Duration{ .ms = activeMs(s) }).text(&active),
            state(s),
            r.execute_requests,
            e.local,
            e.remote,
            e.cache_hits,
            r.ac_hits_local + r.ac_hits_upstream,
            e.fallbacks_to_local + e.fallbacks_to_remote,
        });
    }
    const u = unattributed orelse return;
    const r = u.counters.requests;
    var last: [32]u8 = undefined;
    try out.print("\nwithout an invocation id (not a build): {d} Execute requests, {d} cache lookups, Bazel uploaded {f}, downloaded {f}; first {f}, last {s} ago\n", .{
        r.execute_requests,
        r.ac_lookups,
        Bytes{ .n = r.bytes_uploaded },
        Bytes{ .n = r.bytes_downloaded },
        Utc{ .ms = startedMs(u, now_ms) },
        (Duration{ .ms = u.idle_ms }).text(&last),
    });
}

const JsonEntry = struct {
    invocation_id: []const u8,
    state: []const u8,
    started_at: []const u8,
    started_unix_ms: i64,
    active_ms: u64,
    idle_ms: u64,
    calls_in_flight: u32,
    execute_requests: u64,
    local: u64,
    remote: u64,
    cache_hits: u64,
    merged: u64,
    spilled: u64,
    failures: u64,
    fallbacks_to_local: u64,
    fallbacks_to_local_by_reason: struct { upstream_unavailable: u64, upstream_rejected: u64, upstream_infrastructure_error: u64 },
    fallbacks_to_remote: u64,
    action_cache: struct { lookups: u64, local_hits: u64, upstream_hits: u64, misses: u64 },
    bytes: struct { uploaded_by_bazel: u64, downloaded_by_bazel: u64, fetched_from_upstream: u64, uploaded_to_upstream: u64 },
};

threadlocal var started_at_buffer: [32]u8 = undefined;

fn jsonEntry(s: invocation_stats.Snapshot, now_ms: i64) JsonEntry {
    const e = s.counters.execution;
    const r = s.counters.requests;
    const started = startedMs(s, now_ms);
    return .{
        .invocation_id = s.id,
        .state = state(s),
        .started_at = std.fmt.bufPrint(&started_at_buffer, "{f}", .{Rfc3339{ .ms = started }}) catch unreachable,
        .started_unix_ms = started,
        .active_ms = activeMs(s),
        .idle_ms = s.idle_ms,
        .calls_in_flight = s.in_flight,
        .execute_requests = r.execute_requests,
        .local = e.local,
        .remote = e.remote,
        .cache_hits = e.cache_hits,
        .merged = e.merged,
        .spilled = e.spilled,
        .failures = e.failures,
        .fallbacks_to_local = e.fallbacks_to_local,
        .fallbacks_to_local_by_reason = .{ .upstream_unavailable = r.fallback_unavailable, .upstream_rejected = r.fallback_rejected, .upstream_infrastructure_error = r.fallback_infrastructure },
        .fallbacks_to_remote = e.fallbacks_to_remote,
        .action_cache = .{ .lookups = r.ac_lookups, .local_hits = r.ac_hits_local, .upstream_hits = r.ac_hits_upstream, .misses = r.ac_lookups -| (r.ac_hits_local + r.ac_hits_upstream) },
        .bytes = .{ .uploaded_by_bazel = r.bytes_uploaded, .downloaded_by_bazel = r.bytes_downloaded, .fetched_from_upstream = r.upstream_bytes_fetched, .uploaded_to_upstream = r.upstream_bytes_uploaded },
    };
}

/// `{retained, max, invocations: [...], unattributed: entry | null}`;
/// `invocations` holds only entries with an id, oldest first.
fn writeListJson(report: invocation_stats.Report, sorted: []const invocation_stats.Snapshot, unattributed: ?invocation_stats.Snapshot, now_ms: i64, out: *std.Io.Writer) !void {
    var stringify: std.json.Stringify = .{ .writer = out, .options = .{ .whitespace = .indent_2 } };
    try stringify.beginObject();
    try stringify.objectField("retained");
    try stringify.write(report.retained);
    try stringify.objectField("max");
    try stringify.write(report.max);
    try stringify.objectField("invocations");
    try stringify.beginArray();
    for (sorted) |s| try stringify.write(jsonEntry(s, now_ms));
    try stringify.endArray();
    try stringify.objectField("unattributed");
    if (unattributed) |u| try stringify.write(jsonEntry(u, now_ms)) else try stringify.write(null);
    try stringify.endObject();
    try out.writeAll("\n");
}

/// `2026-12-20 14:02:11`, UTC.
const Utc = struct {
    ms: i64,

    pub fn format(self: Utc, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const t = civil(self.ms);
        try writer.print("{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{ t.year, t.month, t.day, t.hour, t.minute, t.second });
    }
};

/// `2026-12-20T14:02:11.250Z`.
const Rfc3339 = struct {
    ms: i64,

    pub fn format(self: Rfc3339, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const t = civil(self.ms);
        try writer.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{ t.year, t.month, t.day, t.hour, t.minute, t.second, t.millisecond });
    }
};

const Civil = struct { year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8, millisecond: u16 };

fn civil(unix_ms: i64) Civil {
    const ms: u64 = @intCast(@max(unix_ms, 0));
    const seconds = std.time.epoch.EpochSeconds{ .secs = ms / 1000 };
    const year_day = seconds.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = seconds.getDaySeconds();
    return .{
        .year = year_day.year,
        .month = month_day.month.numeric(),
        .day = @as(u8, month_day.day_index) + 1,
        .hour = day_seconds.getHoursIntoDay(),
        .minute = day_seconds.getMinutesIntoHour(),
        .second = day_seconds.getSecondsIntoMinute(),
        .millisecond = @intCast(ms % 1000),
    };
}

/// `850ms`, `42s`, `3m05s`, `2h01m`.
pub const Duration = struct {
    ms: u64,

    pub fn format(self: Duration, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        var buffer: [32]u8 = undefined;
        try writer.writeAll(self.text(&buffer));
    }

    pub fn text(self: Duration, buffer: *[32]u8) []const u8 {
        const s = self.ms / 1000;
        return if (self.ms < 1000)
            std.fmt.bufPrint(buffer, "{d}ms", .{self.ms}) catch unreachable
        else if (s < 60)
            std.fmt.bufPrint(buffer, "{d}s", .{s}) catch unreachable
        else if (s < 3600)
            std.fmt.bufPrint(buffer, "{d}m{d:0>2}s", .{ s / 60, s % 60 }) catch unreachable
        else
            std.fmt.bufPrint(buffer, "{d}h{d:0>2}m", .{ s / 3600, (s % 3600) / 60 }) catch unreachable;
    }
};

/// `512 B`, `1.5 KiB`, `12.3 MiB`, `2.0 GiB`.
pub const Bytes = struct {
    n: u64,

    pub fn format(self: Bytes, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.n < 1024) return writer.print("{d} B", .{self.n});
        const units = [_][]const u8{ "KiB", "MiB", "GiB", "TiB" };
        var value: f64 = @as(f64, @floatFromInt(self.n)) / 1024.0;
        var unit: usize = 0;
        while (value >= 1024.0 and unit + 1 < units.len) : (unit += 1) value /= 1024.0;
        try writer.print("{d:.1} {s}", .{ value, units[unit] });
    }
};

const testing = std.testing;

test "parseArgs picks one selector, validates --listen and rejects the unknown" {
    try testing.expectEqual(Selector.last, (try parseArgs(&.{})).selector);
    const parsed = try parseArgs(&.{ "--invocation=abc", "--json", "--listen=127.0.0.1:8831" });
    try testing.expectEqualStrings("abc", parsed.selector.invocation);
    try testing.expect(parsed.json);
    try testing.expectEqualStrings("127.0.0.1:8831", parsed.listen.?);
    try testing.expectEqual(Selector.list, (try parseArgs(&.{"--list"})).selector);
    try testing.expectError(error.ConflictingStatsSelectors, parseArgs(&.{ "--last", "--list" }));
    try testing.expectError(error.MissingInvocationId, parseArgs(&.{"--invocation="}));
    try testing.expectError(error.InvalidUpstreamAddress, parseArgs(&.{"--listen=localhost"}));
    try testing.expectError(error.UnknownStatsArgument, parseArgs(&.{"--verbose"}));
}

test "parseDaemonAddress takes unix:PATH and host:port" {
    if (!unix_socket.supported) return error.SkipZigTest;
    const unix = try parseDaemonAddress("unix:/Users/me/.actiond/actiond.sock");
    try testing.expectEqualStrings("/Users/me/.actiond/actiond.sock", unix.unix);
    const tcp = try parseDaemonAddress("127.0.0.1:8831");
    try testing.expectEqualStrings("127.0.0.1", tcp.tcp.host);
    try testing.expectEqual(@as(u16, 8831), tcp.tcp.port);
    try testing.expectEqualStrings("unix:/tmp/a/s.sock", (try parseArgs(&.{"--listen=unix:/tmp/a/s.sock"})).listen.?);

    try testing.expectError(error.UnixSocketPathNotAbsolute, parseDaemonAddress("unix:actiond.sock"));
    try testing.expectError(error.UnixSocketPathNotAbsolute, parseDaemonAddress("unix:"));
    try testing.expectError(error.UnixSocketPathNotAbsolute, parseDaemonAddress("unix:./x/s.sock"));
    var long: [unix_socket.max_path_len + 8]u8 = undefined;
    @memcpy(long[0..8], "unix:/a/");
    @memset(long[8..], 'b');
    try testing.expectError(error.UnixSocketPathTooLong, parseDaemonAddress(&long));
}

test "stats and GetCapabilities reach the guest through the bridge's Unix socket" {
    if (!unix_socket.supported) return error.SkipZigTest;
    const io = testing.io;
    var registry = invocation_stats.Registry.init(testing.allocator, .{});
    defer registry.deinit();
    registry.countExecution(io, "over-the-socket", .local);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cas = @import("cas.zig");
    var server = reapi_dispatch.Server.init(cas.Store.init(tmp.dir));
    server.invocations = &registry;
    // Stands in for the guest's gRPC server behind vsock.
    var guest: grpc_client.TestServer = undefined;
    try guest.start(io, @import("grpc_http2_server.zig").Dispatcher.fromReapiServer(&server));
    defer guest.stop();
    const FakeMachine = struct {
        port: u16,
        pub fn connectControlPort(self: *@This(), _: u32) !std.posix.fd_t {
            const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(self.port) };
            const stream = try address.connect(testing.io, .{ .mode = .stream });
            return stream.socket.handle;
        }
    };
    var machine: FakeMachine = .{ .port = guest.port };
    const Bridge = struct {
        fn serve(task_io: std.Io, endpoint: *unix_socket.Endpoint, m: *FakeMachine) !void {
            // Socket only: the bridge opens no TCP listener.
            return @import("grpc_vsock_bridge.zig").serve(task_io, .{ .unix = endpoint }, m);
        }
    };

    var short: unix_socket.ShortTmpDir = .{};
    try short.init();
    defer short.deinit();
    var path_buffer: [96]u8 = undefined;
    const path = short.join(&path_buffer, "run/actiond.sock");
    var holder: ?u32 = null;
    var endpoint = try unix_socket.Endpoint.claim(io, path, &holder);
    defer endpoint.release(io);
    var bridge = try io.concurrent(Bridge.serve, .{ io, &endpoint, &machine });
    defer _ = bridge.cancel(io) catch {};

    var address_buffer: [128]u8 = undefined;
    const address = try std.fmt.bufPrint(&address_buffer, "unix:{s}", .{path});
    var attempts: u32 = 0;
    while (!answersCapabilities(io, testing.allocator, address)) : (attempts += 1) {
        if (attempts == 300) return error.BridgeNeverAnswered;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    const text = try fetchReport(io, testing.allocator, address);
    defer testing.allocator.free(text);
    var report = try invocation_stats.parseReport(testing.allocator, text);
    defer report.deinit(testing.allocator);
    try testing.expectEqualStrings("over-the-socket", report.invocations[0].id);
}

/// now = 2026-12-20 14:00:00 UTC.
const test_now_ms: i64 = 1797775200000;

fn testReport() invocation_stats.Report {
    const S = struct {
        var invocations = [_]invocation_stats.Snapshot{
            // Older, finished.
            .{ .id = "older", .age_ms = 600_000, .idle_ms = 500_000, .counters = .{ .execution = .{ .local = 1 } } },
            // The last finished one.
            .{
                .id = "4e2f8a10-3b5c-4d6e-9f70-8192a3b4c5d6",
                .age_ms = 185_000,
                .idle_ms = 60_000,
                .counters = .{
                    .execution = .{ .local = 80, .remote = 30, .cache_hits = 5, .merged = 4, .spilled = 12, .failures = 2, .fallbacks_to_local = 3, .fallbacks_to_remote = 1 },
                    .requests = .{ .execute_requests = 119, .ac_lookups = 400, .ac_hits_local = 250, .ac_hits_upstream = 100, .fallback_unavailable = 2, .fallback_rejected = 1, .bytes_uploaded = 12 * 1024 * 1024 + 300 * 1024, .bytes_downloaded = 512, .upstream_bytes_fetched = 3 * 1024 * 1024 * 1024, .upstream_bytes_uploaded = 1536 },
                },
            },
            // Still running: a call in flight.
            .{ .id = "running", .age_ms = 30_000, .idle_ms = 0, .in_flight = 3 },
        };
    };
    return .{ .retained = 3, .max = 128, .invocations = &S.invocations };
}

fn renderForTest(args: Args) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    try render(testing.allocator, testReport(), args, test_now_ms, &out.writer);
    return out.toOwnedSlice();
}

test "--last summarises the most recently finished invocation in readable units" {
    const text = try renderForTest(.{});
    defer testing.allocator.free(text);
    try testing.expectEqualStrings(
        \\invocation 4e2f8a10-3b5c-4d6e-9f70-8192a3b4c5d6 (finished)
        \\  started    2026-12-20 13:56:55 (3m05s ago), active 2m05s
        \\  actions    119 Execute requests: 80 ran locally, 30 remotely, 5 from a cache, 4 merged with an identical running action
        \\             12 spilled from the local queue to remote, 2 failed
        \\  fallbacks  3 to local (upstream unavailable 2, rejected 1, infrastructure error 0), 1 to remote
        \\  cache      400 lookups: 250 local hits, 100 upstream hits, 50 misses
        \\  transfer   Bazel uploaded 12.3 MiB, downloaded 512 B; upstream fetched 3.0 GiB, uploaded 1.5 KiB
        \\
    , text);
}

test "--invocation selects by id, also a running one, and reports an unknown id" {
    const text = try renderForTest(.{ .selector = .{ .invocation = "running" } });
    defer testing.allocator.free(text);
    try testing.expect(std.mem.startsWith(u8, text, "invocation running (running)\n"));

    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.InvocationNotFound, render(testing.allocator, testReport(), .{ .selector = .{ .invocation = "gone" } }, test_now_ms, &out.writer));
    try testing.expectEqualStrings("no stats for invocation gone (the daemon keeps the last 128)\n", out.written());
}

test "--last falls back to the most recent invocation while all are running" {
    var only_running = [_]invocation_stats.Snapshot{
        .{ .id = "a", .age_ms = 9_000, .idle_ms = 100, .in_flight = 1 },
        .{ .id = "b", .age_ms = 2_000, .idle_ms = 10, .in_flight = 1 },
    };
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try render(testing.allocator, .{ .retained = 2, .max = 128, .invocations = &only_running }, .{}, test_now_ms, &out.writer);
    try testing.expect(std.mem.startsWith(u8, out.written(), "invocation b (running)\n"));
}

/// A build, an unattributed bucket newer than it (as an upload without an id
/// during the build would leave it) and an older build.
fn reportWithUnattributed(invocations: []invocation_stats.Snapshot) invocation_stats.Report {
    return .{ .retained = invocations.len, .max = 128, .invocations = invocations };
}

var with_unattributed = [_]invocation_stats.Snapshot{
    .{ .id = "older-build", .age_ms = 900_000, .idle_ms = 800_000, .counters = .{ .execution = .{ .local = 2 } } },
    .{ .id = "", .age_ms = 70_000, .idle_ms = 6_000, .counters = .{ .requests = .{ .bytes_uploaded = 315 * 1024 } } },
    .{ .id = "the-build", .age_ms = 80_000, .idle_ms = 9_000, .counters = .{ .execution = .{ .remote = 676 }, .requests = .{ .execute_requests = 676 } } },
};

test "--last never picks the bucket of calls without an invocation id, even when it is newer" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try render(testing.allocator, reportWithUnattributed(&with_unattributed), .{}, test_now_ms, &out.writer);
    try testing.expect(std.mem.startsWith(u8, out.written(), "invocation the-build (finished)\n"));

    var json: std.Io.Writer.Allocating = .init(testing.allocator);
    defer json.deinit();
    try render(testing.allocator, reportWithUnattributed(&with_unattributed), .{ .json = true }, test_now_ms, &json.writer);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json.written(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("the-build", parsed.value.object.get("invocation_id").?.string);

    // Only the bucket: there is no last invocation.
    var only_bucket = [_]invocation_stats.Snapshot{with_unattributed[1]};
    var none: std.Io.Writer.Allocating = .init(testing.allocator);
    defer none.deinit();
    try testing.expectError(error.InvocationNotFound, render(testing.allocator, reportWithUnattributed(&only_bucket), .{}, test_now_ms, &none.writer));
    try testing.expectEqualStrings("no invocations yet\n", none.written());
    var none_json: std.Io.Writer.Allocating = .init(testing.allocator);
    defer none_json.deinit();
    try testing.expectError(error.InvocationNotFound, render(testing.allocator, reportWithUnattributed(&only_bucket), .{ .json = true }, test_now_ms, &none_json.writer));
    try testing.expectEqualStrings("null\n", none_json.written());
}

test "--last picks a build whose connections closed a moment ago over an older finished one" {
    var invocations = [_]invocation_stats.Snapshot{
        .{ .id = "older", .age_ms = 600_000, .idle_ms = 500_000 },
        .{ .id = "just-done", .age_ms = 40_000, .idle_ms = 800, .connections = 0 },
        // Quiet for a moment but its connection is open: still running.
        .{ .id = "other-server", .age_ms = 30_000, .idle_ms = 500, .connections = 1 },
    };
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try render(testing.allocator, reportWithUnattributed(&invocations), .{}, test_now_ms, &out.writer);
    try testing.expect(std.mem.startsWith(u8, out.written(), "invocation just-done (finished)\n"));

    var list: std.Io.Writer.Allocating = .init(testing.allocator);
    defer list.deinit();
    try render(testing.allocator, reportWithUnattributed(&invocations), .{ .selector = .list }, test_now_ms, &list.writer);
    var lines = std.mem.splitScalar(u8, list.written(), '\n');
    _ = lines.next();
    _ = lines.next();
    _ = lines.next();
    try testing.expect(std.mem.indexOf(u8, lines.next().?, " finished ") != null);
    try testing.expect(std.mem.indexOf(u8, lines.next().?, " running ") != null);
}

test "--list shows the calls without an invocation id after the invocations, labelled, and not counted as one" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try render(testing.allocator, reportWithUnattributed(&with_unattributed), .{ .selector = .list }, test_now_ms, &out.writer);
    var lines = std.mem.splitScalar(u8, out.written(), '\n');
    try testing.expectEqualStrings("2 invocations (the daemon keeps the last 128), oldest first", lines.next().?);
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "INVOCATION"));
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "older-build "));
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "the-build "));
    try testing.expectEqualStrings("", lines.next().?);
    try testing.expectEqualStrings("without an invocation id (not a build): 0 Execute requests, 0 cache lookups, Bazel uploaded 315.0 KiB, downloaded 0 B; first 2026-12-20 13:58:50, last 6s ago", lines.next().?);
    try testing.expectEqualStrings("", lines.next().?);
    try testing.expectEqual(@as(?[]const u8, null), lines.next());

    // Without the bucket there is no such line.
    const plain = try renderForTest(.{ .selector = .list });
    defer testing.allocator.free(plain);
    try testing.expect(std.mem.indexOf(u8, plain, "without an invocation id") == null);
}

test "--list --json keeps the bucket out of invocations and reports it as unattributed" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try render(testing.allocator, reportWithUnattributed(&with_unattributed), .{ .selector = .list, .json = true }, test_now_ms, &out.writer);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const object = parsed.value.object;
    try testing.expectEqual(@as(i64, 3), object.get("retained").?.integer);
    const rows = object.get("invocations").?.array.items;
    try testing.expectEqual(@as(usize, 2), rows.len);
    try testing.expectEqualStrings("older-build", rows[0].object.get("invocation_id").?.string);
    try testing.expectEqualStrings("the-build", rows[1].object.get("invocation_id").?.string);
    const bucket = object.get("unattributed").?.object;
    try testing.expectEqualStrings("", bucket.get("invocation_id").?.string);
    try testing.expectEqual(@as(i64, 315 * 1024), bucket.get("bytes").?.object.get("uploaded_by_bazel").?.integer);

    const plain = try renderForTest(.{ .selector = .list, .json = true });
    defer testing.allocator.free(plain);
    const parsed_plain = try std.json.parseFromSlice(std.json.Value, testing.allocator, plain, .{});
    defer parsed_plain.deinit();
    try testing.expect(parsed_plain.value.object.get("unattributed").? == .null);
}

test "--list prints one row per invocation, oldest first" {
    const text = try renderForTest(.{ .selector = .list });
    defer testing.allocator.free(text);
    var lines = std.mem.splitScalar(u8, text, '\n');
    try testing.expectEqualStrings("3 invocations (the daemon keeps the last 128), oldest first", lines.next().?);
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "INVOCATION"));
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "older "));
    const row = lines.next().?;
    try testing.expect(std.mem.startsWith(u8, row, "4e2f8a10-3b5c-4d6e-9f70-8192a3b4c5d6  2026-12-20 13:56:55      2m05s  finished     119      80      30       5      350          4"));
    try testing.expect(std.mem.indexOf(u8, lines.next().?, " running ") != null);
}

test "--json is parseable and carries every counter" {
    const text = try renderForTest(.{ .json = true });
    defer testing.allocator.free(text);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, text, .{});
    defer parsed.deinit();
    const object = parsed.value.object;
    try testing.expectEqualStrings("4e2f8a10-3b5c-4d6e-9f70-8192a3b4c5d6", object.get("invocation_id").?.string);
    try testing.expectEqualStrings("2026-12-20T13:56:55.000Z", object.get("started_at").?.string);
    try testing.expectEqual(@as(i64, 125_000), object.get("active_ms").?.integer);
    try testing.expectEqual(@as(i64, 30), object.get("remote").?.integer);
    try testing.expectEqual(@as(i64, 1), object.get("fallbacks_to_local_by_reason").?.object.get("upstream_rejected").?.integer);
    try testing.expectEqual(@as(i64, 50), object.get("action_cache").?.object.get("misses").?.integer);
    try testing.expectEqual(@as(i64, 3 * 1024 * 1024 * 1024), object.get("bytes").?.object.get("fetched_from_upstream").?.integer);

    const list = try renderForTest(.{ .json = true, .selector = .list });
    defer testing.allocator.free(list);
    const parsed_list = try std.json.parseFromSlice(std.json.Value, testing.allocator, list, .{});
    defer parsed_list.deinit();
    try testing.expectEqual(@as(i64, 128), parsed_list.value.object.get("max").?.integer);
    const rows = parsed_list.value.object.get("invocations").?.array.items;
    try testing.expectEqual(@as(usize, 3), rows.len);
    try testing.expectEqualStrings("older", rows[0].object.get("invocation_id").?.string);
    try testing.expectEqual(@as(i64, 3), rows[2].object.get("calls_in_flight").?.integer);
}

test "the daemon's stats call round-trips over gRPC" {
    var registry = invocation_stats.Registry.init(testing.allocator, .{});
    defer registry.deinit();
    registry.countExecution(testing.io, "over-the-wire", .remote);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cas = @import("cas.zig");
    var server = reapi_dispatch.Server.init(cas.Store.init(tmp.dir));
    server.invocations = &registry;
    var test_server: grpc_client.TestServer = undefined;
    try test_server.start(testing.io, @import("grpc_http2_server.zig").Dispatcher.fromReapiServer(&server));
    defer test_server.stop();
    var listen_buffer: [32]u8 = undefined;
    const listen = try std.fmt.bufPrint(&listen_buffer, "127.0.0.1:{d}", .{test_server.port});

    try testing.expect(answersCapabilities(testing.io, testing.allocator, listen));
    const text = try fetchReport(testing.io, testing.allocator, listen);
    defer testing.allocator.free(text);
    var report = try invocation_stats.parseReport(testing.allocator, text);
    defer report.deinit(testing.allocator);
    try testing.expectEqualStrings("over-the-wire", report.invocations[0].id);
    try testing.expectEqual(@as(u64, 1), report.invocations[0].counters.execution.remote);
}
