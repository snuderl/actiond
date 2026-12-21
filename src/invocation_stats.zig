//! Per-invocation counters, keyed by Bazel's `tool_invocation_id`
//! (RequestMetadata), for the build summary `darwin-actiond stats` prints.
//!
//! One `Registry` lives in the guest. The scheduler counts execution
//! outcomes into it; the gRPC dispatch counts ActionCache lookups, the bytes
//! Bazel uploads and downloads, and which invocations have a call in flight;
//! the upstream client counts bytes to and from the upstream. The
//! `admin_stats_method` gRPC call returns `appendReport`'s text, which the
//! host CLI reads back with `parseReport`.
//!
//! Memory is bounded: at most `Config.max_invocations` invocations are kept
//! (the least recently active one makes room), each with fixed counters and
//! an id of at most `max_id_len` bytes. There is no idle expiry by default,
//! so the last builds stay visible until newer ones push them out.
const std = @import("std");
const grpc_call = @import("grpc_call.zig");
const protobuf = @import("protobuf_wire.zig");
const request_metadata = @import("request_metadata.zig");
const slot_pool = @import("slot_pool.zig");

/// Unary gRPC method on the daemon's public port. The request is empty; the
/// response is `{ string report = 1; }` holding `appendReport`'s text.
pub const admin_stats_method = "/actiond.v1.Admin/InvocationStats";

/// Longer ids are truncated (Bazel's are 36-byte UUIDs).
pub const max_id_len = 128;
/// An invocation with no call in flight for this long counts as finished.
pub const idle_after_ms = 5_000;

/// Execution outcomes, counted by the scheduler. An execution that ran counts
/// once under `local` or `remote` by the side its result came from, and also
/// under `failures` when that result is an error or a non-zero exit.
pub const ExecutionCounters = struct {
    /// Results produced by the local backend (not from a cache).
    local: u64 = 0,
    /// Results produced by the upstream (not from a cache).
    remote: u64 = 0,
    /// Executions that left the slot queue for the upstream.
    spilled: u64 = 0,
    /// Requests that joined an identical in-flight execution.
    merged: u64 = 0,
    /// Execute requests answered from an ActionCache (local or upstream).
    cache_hits: u64 = 0,
    /// Remote attempts that did not run and went back to local.
    fallbacks_to_local: u64 = 0,
    /// Local attempts that could not start the executable and went remote.
    fallbacks_to_remote: u64 = 0,
    /// Errors and non-zero exits (not cancellations).
    failures: u64 = 0,
};

/// Why a remote attempt fell back to local (`scheduler.fallback_reasons`).
pub const FallbackReason = enum {
    unavailable,
    rejected,
    infrastructure,
};

/// Counted outside the scheduler.
pub const RequestCounters = struct {
    /// Execute calls received (each is answered once, whatever ran it).
    execute_requests: u64 = 0,
    /// GetActionResult calls, and how many found a result locally or upstream.
    ac_lookups: u64 = 0,
    ac_hits_local: u64 = 0,
    ac_hits_upstream: u64 = 0,
    /// `fallbacks_to_local` by `FallbackReason`.
    fallback_unavailable: u64 = 0,
    fallback_rejected: u64 = 0,
    fallback_infrastructure: u64 = 0,
    /// Blob bytes Bazel sent (BatchUpdateBlobs, ByteStream.Write).
    bytes_uploaded: u64 = 0,
    /// Blob bytes Bazel read (BatchReadBlobs, ByteStream.Read).
    bytes_downloaded: u64 = 0,
    /// Blob and ActionResult bytes read from the upstream.
    upstream_bytes_fetched: u64 = 0,
    /// Blob bytes sent to the upstream (inputs of remote executions).
    upstream_bytes_uploaded: u64 = 0,
};

pub const RequestField = std.meta.FieldEnum(RequestCounters);
pub const ExecutionField = std.meta.FieldEnum(ExecutionCounters);

pub const Counters = struct {
    execution: ExecutionCounters = .{},
    requests: RequestCounters = .{},
};

pub const Config = struct {
    max_invocations: usize = 128,
    /// Drop an invocation idle this long; null keeps it until evicted.
    idle_ttl_ns: ?u64 = null,
    clock: slot_pool.Clock = .awake,
};

const Entry = struct {
    counters: Counters = .{},
    first_seen_ns: i64,
    last_active_ns: i64,
    in_flight: u32 = 0,
    /// Open client connections that carried a call of this invocation; null
    /// until one is seen. Bazel closes its connections when a command ends,
    /// so 0 means the invocation is over.
    connections: ?u32 = null,
};

pub const Registry = struct {
    allocator: std.mem.Allocator,
    config: Config,
    mutex: std.Io.Mutex = .init,
    /// Keys are owned.
    entries: std.StringHashMapUnmanaged(Entry) = .empty,

    pub fn init(allocator: std.mem.Allocator, config: Config) Registry {
        return .{ .allocator = allocator, .config = config };
    }

    pub fn deinit(self: *Registry) void {
        var keys = self.entries.keyIterator();
        while (keys.next()) |key| self.allocator.free(key.*);
        self.entries.deinit(self.allocator);
        self.* = undefined;
    }

    /// A call of `invocation` started. Calls without an id are not tracked.
    pub fn begin(self: *Registry, io: std.Io, invocation: []const u8) void {
        if (invocation.len == 0) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const entry = self.touchLocked(io, invocation) orelse return;
        entry.in_flight += 1;
    }

    /// The call `begin` counted ended.
    pub fn end(self: *Registry, io: std.Io, invocation: []const u8) void {
        if (invocation.len == 0) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const entry = self.entries.getPtr(truncateId(invocation)) orelse return;
        entry.last_active_ns = self.config.clock.now(io);
        entry.in_flight -|= 1;
    }

    /// A client connection carried its first call of `invocation`. Calls
    /// without an id are not tracked.
    pub fn connectionOpened(self: *Registry, io: std.Io, invocation: []const u8) void {
        if (invocation.len == 0) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const entry = self.touchLocked(io, invocation) orelse return;
        entry.connections = (entry.connections orelse 0) + 1;
    }

    /// A connection `connectionOpened` counted for `invocation` closed.
    pub fn connectionClosed(self: *Registry, io: std.Io, invocation: []const u8) void {
        if (invocation.len == 0) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const entry = self.entries.getPtr(truncateId(invocation)) orelse return;
        if (entry.connections) |*open| open.* -|= 1;
    }

    /// Adds `n` to a request counter. Best effort: without memory for a new
    /// invocation the event is not counted.
    pub fn add(self: *Registry, io: std.Io, invocation: []const u8, comptime field: RequestField, n: u64) void {
        if (n == 0) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const entry = self.touchLocked(io, invocation) orelse return;
        @field(entry.counters.requests, @tagName(field)) += n;
    }

    /// `add` for the invocation in `ctx`'s RequestMetadata ("" when absent).
    pub fn addFor(self: *Registry, io: std.Io, ctx: *const grpc_call.RequestContext, comptime field: RequestField, n: u64) void {
        if (n == 0) return;
        var metadata = request_metadata.fromContext(self.allocator, ctx);
        defer metadata.deinit(self.allocator);
        self.add(io, metadata.metadata.tool_invocation_id, field, n);
    }

    /// Adds one to an execution counter (the scheduler's, under its lock).
    pub fn countExecution(self: *Registry, io: std.Io, invocation: []const u8, comptime field: ExecutionField) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const entry = self.touchLocked(io, invocation) orelse return;
        @field(entry.counters.execution, @tagName(field)) += 1;
    }

    pub fn countFallbackReason(self: *Registry, io: std.Io, invocation: []const u8, reason: FallbackReason) void {
        switch (reason) {
            inline else => |tag| self.add(io, invocation, comptime std.meta.stringToEnum(RequestField, "fallback_" ++ @tagName(tag)).?, 1),
        }
    }

    /// The execution counters of one invocation, or null when it has none.
    pub fn executionCounters(self: *Registry, io: std.Io, invocation: []const u8) ?ExecutionCounters {
        const found = self.counters(io, invocation) orelse return null;
        return found.execution;
    }

    pub fn counters(self: *Registry, io: std.Io, invocation: []const u8) ?Counters {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.expireLocked(self.config.clock.now(io));
        const entry = self.entries.get(truncateId(invocation)) orelse return null;
        return entry.counters;
    }

    pub fn count(self: *Registry, io: std.Io) usize {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.expireLocked(self.config.clock.now(io));
        return self.entries.count();
    }

    /// The scheduler's stats lines: `scheduler_invocations N`, then one
    /// `scheduler_invocation <id> local=N ...` line per invocation.
    pub fn appendSchedulerLines(self: *Registry, io: std.Io, allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8)) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.expireLocked(self.config.clock.now(io));
        try out.print(allocator, "scheduler_invocations {d}\n", .{self.entries.count()});
        var it = self.entries.iterator();
        while (it.next()) |entry| {
            try out.appendSlice(allocator, "scheduler_invocation ");
            try appendId(allocator, out, entry.key_ptr.*);
            const c = entry.value_ptr.counters.execution;
            try out.print(allocator, " local={d} remote={d} spilled={d} merged={d} cache_hits={d} fallbacks_to_local={d} fallbacks_to_remote={d} failures={d}\n", .{
                c.local, c.remote, c.spilled, c.merged, c.cache_hits, c.fallbacks_to_local, c.fallbacks_to_remote, c.failures,
            });
        }
    }

    /// The admin report: `invocations retained=N max=M`, then one line per
    /// invocation, `invocation <id> age_ms=N idle_ms=N in_flight=N
    /// [connections=N] <counter>=N ...`, ages relative to now. `connections`
    /// is left out until a connection is seen (and by older daemons).
    pub fn appendReport(self: *Registry, io: std.Io, allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8)) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const now = self.config.clock.now(io);
        self.expireLocked(now);
        try out.print(allocator, "invocations retained={d} max={d}\n", .{ self.entries.count(), self.config.max_invocations });
        var it = self.entries.iterator();
        while (it.next()) |entry| {
            const value = entry.value_ptr;
            try out.appendSlice(allocator, "invocation ");
            try appendId(allocator, out, entry.key_ptr.*);
            try out.print(allocator, " age_ms={d} idle_ms={d} in_flight={d}", .{
                nsToMs(now - value.first_seen_ns),
                nsToMs(now - value.last_active_ns),
                value.in_flight,
            });
            if (value.connections) |open| try out.print(allocator, " connections={d}", .{open});
            inline for (.{ "execution", "requests" }) |group| {
                const values = @field(value.counters, group);
                inline for (@typeInfo(@TypeOf(values)).@"struct".fields) |field| {
                    try out.print(allocator, " {s}={d}", .{ field.name, @field(values, field.name) });
                }
            }
            try out.append(allocator, '\n');
        }
    }

    fn touchLocked(self: *Registry, io: std.Io, invocation: []const u8) ?*Entry {
        const id = truncateId(invocation);
        const now = self.config.clock.now(io);
        if (self.entries.getPtr(id)) |entry| {
            entry.last_active_ns = now;
            return entry;
        }
        const max = @max(self.config.max_invocations, 1);
        if (self.entries.count() >= max) self.expireLocked(now);
        while (self.entries.count() >= max) self.evictLeastRecentLocked();
        const key = self.allocator.dupe(u8, id) catch return null;
        const result = self.entries.getOrPut(self.allocator, key) catch {
            self.allocator.free(key);
            return null;
        };
        result.value_ptr.* = .{ .first_seen_ns = now, .last_active_ns = now };
        return result.value_ptr;
    }

    fn expireLocked(self: *Registry, now: i64) void {
        const ttl_ns = self.config.idle_ttl_ns orelse return;
        const ttl: i64 = @intCast(@min(ttl_ns, std.math.maxInt(i64)));
        var it = self.entries.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.in_flight != 0) continue;
            if (now - entry.value_ptr.last_active_ns < ttl) continue;
            const key = entry.key_ptr.*;
            // Removal leaves a tombstone; iteration stays valid.
            self.entries.removeByPtr(entry.key_ptr);
            self.allocator.free(key);
        }
    }

    fn evictLeastRecentLocked(self: *Registry) void {
        var oldest: ?*[]const u8 = null;
        var oldest_ns: i64 = std.math.maxInt(i64);
        var it = self.entries.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.last_active_ns < oldest_ns) {
                oldest_ns = entry.value_ptr.last_active_ns;
                oldest = entry.key_ptr;
            }
        }
        const key_ptr = oldest orelse return;
        const key = key_ptr.*;
        self.entries.removeByPtr(key_ptr);
        self.allocator.free(key);
    }
};

fn truncateId(id: []const u8) []const u8 {
    return id[0..@min(id.len, max_id_len)];
}

fn nsToMs(ns: i64) u64 {
    return @intCast(@divTrunc(@max(ns, 0), std.time.ns_per_ms));
}

/// Writes `id` as one token: "-" when empty, other bytes than printable
/// non-space ASCII as '?'.
pub fn appendId(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), id: []const u8) !void {
    if (id.len == 0) return out.append(allocator, '-');
    for (truncateId(id)) |byte| {
        try out.append(allocator, if (std.ascii.isPrint(byte) and byte != ' ') byte else '?');
    }
}

/// `admin_stats_method`'s response message for `report`.
pub fn encodeResponse(allocator: std.mem.Allocator, report: []const u8) ![]u8 {
    var writer = protobuf.Writer.init(allocator);
    defer writer.deinit();
    try writer.writeStringField(1, report);
    return allocator.dupe(u8, writer.writtenBytes());
}

/// The report text of an `admin_stats_method` response, borrowed from it.
pub fn decodeResponse(message: []const u8) ![]const u8 {
    var reader = protobuf.Reader.init(message);
    var report: []const u8 = "";
    while (try reader.next()) |tag| {
        if (tag.field_number == 1 and tag.wire_type == .length_delimited) {
            report = try reader.readString();
        } else {
            try reader.skipField(tag.wire_type);
        }
    }
    return report;
}

/// One invocation as the report states it. `id` borrows from the report.
pub const Snapshot = struct {
    id: []const u8,
    age_ms: u64 = 0,
    idle_ms: u64 = 0,
    in_flight: u32 = 0,
    /// Null when the report does not say (an older daemon, or no connection
    /// seen for the invocation).
    connections: ?u32 = null,
    counters: Counters = .{},

    /// No call in flight, and either every connection that carried the
    /// invocation has closed or it has been idle for `idle_after_ms`.
    pub fn finished(self: Snapshot) bool {
        if (self.in_flight != 0) return false;
        if (self.connections) |open| if (open == 0) return true;
        return self.idle_ms >= idle_after_ms;
    }

    /// The bucket of calls that carried no invocation id: not a build.
    pub fn unattributed(self: Snapshot) bool {
        return self.id.len == 0;
    }
};

pub const Report = struct {
    retained: usize = 0,
    max: usize = 0,
    /// Owned slice; ids borrow from the report text.
    invocations: []Snapshot = &.{},

    pub fn deinit(self: *Report, allocator: std.mem.Allocator) void {
        allocator.free(self.invocations);
        self.* = .{};
    }
};

/// Parses `appendReport`'s text. Unknown keys are ignored, so an older CLI
/// reads a newer daemon's report; missing keys stay zero.
pub fn parseReport(allocator: std.mem.Allocator, text: []const u8) !Report {
    var list: std.ArrayListUnmanaged(Snapshot) = .empty;
    errdefer list.deinit(allocator);
    var report: Report = .{};
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var tokens = std.mem.tokenizeScalar(u8, line, ' ');
        const kind = tokens.next() orelse continue;
        if (std.mem.eql(u8, kind, "invocations")) {
            while (tokens.next()) |token| {
                const pair = splitPair(token) orelse continue;
                if (std.mem.eql(u8, pair.key, "retained")) report.retained = pair.value;
                if (std.mem.eql(u8, pair.key, "max")) report.max = pair.value;
            }
        } else if (std.mem.eql(u8, kind, "invocation")) {
            const id = tokens.next() orelse return error.InvalidReport;
            var snapshot = Snapshot{ .id = if (std.mem.eql(u8, id, "-")) "" else id };
            while (tokens.next()) |token| {
                const pair = splitPair(token) orelse return error.InvalidReport;
                setField(&snapshot, pair.key, pair.value);
            }
            try list.append(allocator, snapshot);
        }
    }
    report.invocations = try list.toOwnedSlice(allocator);
    return report;
}

const Pair = struct { key: []const u8, value: u64 };

fn splitPair(token: []const u8) ?Pair {
    const equals = std.mem.indexOfScalar(u8, token, '=') orelse return null;
    const value = std.fmt.parseInt(u64, token[equals + 1 ..], 10) catch return null;
    return .{ .key = token[0..equals], .value = value };
}

fn setField(snapshot: *Snapshot, key: []const u8, value: u64) void {
    if (std.mem.eql(u8, key, "age_ms")) snapshot.age_ms = value;
    if (std.mem.eql(u8, key, "idle_ms")) snapshot.idle_ms = value;
    if (std.mem.eql(u8, key, "in_flight")) snapshot.in_flight = @intCast(@min(value, std.math.maxInt(u32)));
    if (std.mem.eql(u8, key, "connections")) snapshot.connections = @intCast(@min(value, std.math.maxInt(u32)));
    inline for (.{ "execution", "requests" }) |group| {
        const Group = @TypeOf(@field(snapshot.counters, group));
        inline for (@typeInfo(Group).@"struct".fields) |field| {
            if (std.mem.eql(u8, key, field.name)) @field(@field(snapshot.counters, group), field.name) = value;
        }
    }
}

const testing = std.testing;

test "the registry keeps the most recently active invocations, at most max" {
    var now = std.atomic.Value(i64).init(0);
    var registry = Registry.init(testing.allocator, .{ .max_invocations = 3, .clock = .{ .manual = &now } });
    defer registry.deinit();
    const io = testing.io;

    for (0..10) |i| {
        var buffer: [8]u8 = undefined;
        now.store(@intCast(i * std.time.ns_per_ms), .release);
        registry.countExecution(io, try std.fmt.bufPrint(&buffer, "inv-{d}", .{i}), .local);
    }
    // Bounded: only the three most recent of ten remain.
    try testing.expectEqual(@as(usize, 3), registry.count(io));
    try testing.expectEqual(@as(?ExecutionCounters, null), registry.executionCounters(io, "inv-6"));
    for ([_][]const u8{ "inv-7", "inv-8", "inv-9" }) |id| {
        try testing.expectEqual(ExecutionCounters{ .local = 1 }, registry.executionCounters(io, id).?);
    }

    // Activity keeps an old invocation: "inv-7" is touched, "inv-8" goes.
    registry.add(io, "inv-7", .ac_lookups, 1);
    now.store(20 * std.time.ns_per_ms, .release);
    registry.countExecution(io, "inv-new", .remote);
    try testing.expect(registry.executionCounters(io, "inv-7") != null);
    try testing.expectEqual(@as(?ExecutionCounters, null), registry.executionCounters(io, "inv-8"));
}

test "ids are truncated so an entry's memory is bounded" {
    var registry = Registry.init(testing.allocator, .{});
    defer registry.deinit();
    const io = testing.io;
    const long = "x" ** (max_id_len + 50);
    registry.countExecution(io, long, .local);
    registry.countExecution(io, long[0 .. max_id_len + 1], .local);
    try testing.expectEqual(ExecutionCounters{ .local = 2 }, registry.executionCounters(io, long[0..max_id_len]).?);
    var it = registry.entries.keyIterator();
    try testing.expectEqual(@as(usize, max_id_len), it.next().?.len);
}

test "an idle TTL, when set, drops idle invocations but not ones with a call in flight" {
    var now = std.atomic.Value(i64).init(0);
    var registry = Registry.init(testing.allocator, .{ .idle_ttl_ns = 100, .clock = .{ .manual = &now } });
    defer registry.deinit();
    const io = testing.io;
    registry.countExecution(io, "done", .local);
    registry.begin(io, "running");
    now.store(500, .release);
    try testing.expectEqual(@as(?Counters, null), registry.counters(io, "done"));
    try testing.expect(registry.counters(io, "running") != null);
    registry.end(io, "running");
    now.store(1000, .release);
    try testing.expectEqual(@as(usize, 0), registry.count(io));
}

test "the report round-trips through parseReport with ages, in-flight calls and every counter" {
    var now = std.atomic.Value(i64).init(0);
    var registry = Registry.init(testing.allocator, .{ .max_invocations = 8, .clock = .{ .manual = &now } });
    defer registry.deinit();
    const io = testing.io;

    registry.begin(io, "build-a");
    registry.countExecution(io, "build-a", .local);
    registry.countExecution(io, "build-a", .fallbacks_to_local);
    registry.countFallbackReason(io, "build-a", .rejected);
    registry.add(io, "build-a", .ac_hits_upstream, 2);
    registry.add(io, "build-a", .upstream_bytes_fetched, 4096);
    now.store(7 * std.time.ns_per_s, .release);
    registry.end(io, "build-a");
    registry.begin(io, "build b\n");
    registry.add(io, "build b\n", .bytes_uploaded, 10);
    // Ignored: calls without an invocation id are not tracked.
    registry.begin(io, "");
    now.store(9 * std.time.ns_per_s, .release);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(testing.allocator);
    try registry.appendReport(io, testing.allocator, &out);
    try testing.expect(std.mem.startsWith(u8, out.items, "invocations retained=2 max=8\n"));
    try testing.expect(std.mem.indexOf(u8, out.items, "invocation build-a age_ms=9000 idle_ms=2000 in_flight=0 local=1 ") != null);

    const message = try encodeResponse(testing.allocator, out.items);
    defer testing.allocator.free(message);
    var report = try parseReport(testing.allocator, try decodeResponse(message));
    defer report.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), report.retained);
    try testing.expectEqual(@as(usize, 8), report.max);
    try testing.expectEqual(@as(usize, 2), report.invocations.len);
    for (report.invocations) |snapshot| {
        if (std.mem.eql(u8, snapshot.id, "build-a")) {
            try testing.expectEqual(@as(u64, 9000), snapshot.age_ms);
            try testing.expectEqual(@as(u64, 2000), snapshot.idle_ms);
            try testing.expectEqual(@as(u32, 0), snapshot.in_flight);
            try testing.expect(!snapshot.finished());
            try testing.expectEqual(ExecutionCounters{ .local = 1, .fallbacks_to_local = 1 }, snapshot.counters.execution);
            try testing.expectEqual(RequestCounters{ .fallback_rejected = 1, .ac_hits_upstream = 2, .upstream_bytes_fetched = 4096 }, snapshot.counters.requests);
        } else {
            try testing.expectEqualStrings("build?b?", snapshot.id);
            try testing.expectEqual(@as(u32, 1), snapshot.in_flight);
            try testing.expectEqual(@as(u64, 10), snapshot.counters.requests.bytes_uploaded);
        }
    }
}

test "an invocation whose connections have all closed is finished at once; without that signal the idle rule applies" {
    var now = std.atomic.Value(i64).init(0);
    var registry = Registry.init(testing.allocator, .{ .clock = .{ .manual = &now } });
    defer registry.deinit();
    const io = testing.io;

    registry.connectionOpened(io, "done");
    registry.connectionOpened(io, "done");
    registry.begin(io, "done");
    registry.end(io, "done");
    registry.connectionClosed(io, "done");
    registry.connectionOpened(io, "open");
    registry.countExecution(io, "untracked", .local);
    // Ignored: no id, or an invocation the registry does not hold.
    registry.connectionOpened(io, "");
    registry.connectionClosed(io, "gone");
    now.store(1 * std.time.ns_per_s, .release);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(testing.allocator);
    try registry.appendReport(io, testing.allocator, &out);
    try testing.expect(std.mem.indexOf(u8, out.items, "invocation done age_ms=1000 idle_ms=1000 in_flight=0 connections=1 ") != null);
    var report = try parseReport(testing.allocator, out.items);
    defer report.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), report.invocations.len);

    for (report.invocations) |snapshot| {
        if (std.mem.eql(u8, snapshot.id, "done")) {
            // One of its two connections is still open: not finished yet.
            try testing.expectEqual(@as(?u32, 1), snapshot.connections);
            try testing.expect(!snapshot.finished());
        } else if (std.mem.eql(u8, snapshot.id, "untracked")) {
            try testing.expectEqual(@as(?u32, null), snapshot.connections);
            try testing.expect(!snapshot.finished());
        }
    }

    registry.connectionClosed(io, "done");
    registry.connectionClosed(io, "done");
    out.clearRetainingCapacity();
    try registry.appendReport(io, testing.allocator, &out);
    var closed = try parseReport(testing.allocator, out.items);
    defer closed.deinit(testing.allocator);
    for (closed.invocations) |snapshot| {
        if (!std.mem.eql(u8, snapshot.id, "done")) continue;
        // Closed below zero stays at zero; idle only 1 s, yet finished.
        try testing.expectEqual(@as(?u32, 0), snapshot.connections);
        try testing.expect(snapshot.idle_ms < idle_after_ms);
        try testing.expect(snapshot.finished());
    }

    // A call in flight keeps an invocation running whatever its connections.
    try testing.expect(!(Snapshot{ .id = "x", .in_flight = 1, .connections = 0, .idle_ms = 60_000 }).finished());
    // An older daemon's report has no connections key: the idle rule decides.
    try testing.expect((Snapshot{ .id = "x", .idle_ms = idle_after_ms }).finished());
    try testing.expect(!(Snapshot{ .id = "x", .idle_ms = idle_after_ms - 1 }).finished());
}

test "parseReport ignores unknown keys and lines, and rejects a malformed invocation line" {
    var report = try parseReport(testing.allocator, "something else\ninvocation abc age_ms=6000 idle_ms=5000 future_key=3 local=4\n");
    defer report.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), report.invocations.len);
    try testing.expectEqual(@as(u64, 4), report.invocations[0].counters.execution.local);
    try testing.expect(report.invocations[0].finished());
    try testing.expectError(error.InvalidReport, parseReport(testing.allocator, "invocation abc local\n"));
    try testing.expectError(error.InvalidReport, parseReport(testing.allocator, "invocation\n"));
}
