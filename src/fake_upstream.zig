//! In-memory `Upstream` for unit tests (hybrid task 1.7): preloaded blobs and
//! action results, per-method call counters, injected failures, a transport
//! "down" switch, scripted Execute/WaitExecution streams, and per-method
//! blocking so tests can hold calls in flight to exercise cancellation and
//! in-flight dedupe.
//!
//! Thread-safe. Stored data is owned by the allocator given to `init`; bytes
//! returned from calls use the call's allocator, as the interface requires.
//! Do not replace scripts while a call that uses them is in flight.
const std = @import("std");
const body_sink = @import("body_sink.zig");
const cas = @import("cas.zig");
const grpc_call = @import("grpc_call.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");
const upstream = @import("upstream.zig");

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

const method_count = @typeInfo(Method).@"enum".fields.len;

pub const Failure = union(enum) {
    /// Returned as is, e.g. `error.UpstreamUnavailable`.
    err: upstream.Error,
    /// Returned as `error.UpstreamStatus`, with `CallOptions.status` set.
    status: struct {
        code: reapi.StatusCode,
        message: []const u8 = "injected failure",
    },
};

/// The stream an Execute or WaitExecution call produces.
pub const Script = struct {
    /// Raw Operation bytes, emitted in order.
    operations: []const []const u8,
    /// After emitting this many operations, wait (polling cancellation)
    /// while `holdOperations(true)` is in effect.
    pause_after: ?usize = null,
    /// Outcome after the last operation; null means success. Use
    /// `.{ .err = error.UpstreamUnavailable }` for a stream that breaks.
    end: ?Failure = null,
};

pub const FakeUpstream = struct {
    allocator: std.mem.Allocator,
    mutex: std.Io.Mutex = .init,
    availability: upstream.Availability = .{},
    /// Chunk size for `readBlob` writes into the sink.
    read_chunk_size: usize = 64 * 1024,

    blobs: std.StringHashMapUnmanaged([]u8) = .empty,
    action_results: std.StringHashMapUnmanaged([]u8) = .empty,
    failures: [method_count]?Failure = @splat(null),
    /// Remaining uses of `failures[i]`; null means until cleared.
    failure_uses: [method_count]?u32 = @splat(null),
    execute_script: ?OwnedScript = null,
    wait_script: ?OwnedScript = null,

    calls: [method_count]std.atomic.Value(u32) = @splat(.init(0)),
    in_flight: [method_count]std.atomic.Value(u32) = @splat(.init(0)),
    blocked: [method_count]std.atomic.Value(bool) = @splat(.init(false)),
    hold_operations: std.atomic.Value(bool) = .init(false),
    transport_down: std.atomic.Value(bool) = .init(false),

    /// Copies of what the most recent call sent, under `mutex`.
    last_ctx: grpc_call.RequestContext = .{},
    last_instance_name: []u8 = &.{},
    last_execute: ?upstream.ExecuteRequest = null,
    last_execute_hash: []u8 = &.{},
    last_wait_operation: []u8 = &.{},

    const OwnedScript = struct {
        operations: [][]u8,
        pause_after: ?usize,
        end: ?Failure,

        fn deinit(self: *OwnedScript, allocator: std.mem.Allocator) void {
            for (self.operations) |operation| allocator.free(operation);
            allocator.free(self.operations);
        }
    };

    pub fn init(allocator: std.mem.Allocator) FakeUpstream {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *FakeUpstream) void {
        freeMap(self.allocator, &self.blobs);
        freeMap(self.allocator, &self.action_results);
        if (self.execute_script) |*script| script.deinit(self.allocator);
        if (self.wait_script) |*script| script.deinit(self.allocator);
        self.last_ctx.deinit(self.allocator);
        self.allocator.free(self.last_instance_name);
        self.allocator.free(self.last_execute_hash);
        self.allocator.free(self.last_wait_operation);
        self.* = undefined;
    }

    /// The interface view. `self` must outlive it.
    pub fn interface(self: *FakeUpstream) upstream.Upstream {
        return .{ .ptr = self, .vtable = &vtable, .availability = &self.availability };
    }

    // --- Setup -------------------------------------------------------------

    /// Stores `data` under its SHA-256 digest and returns that digest. The
    /// digest's hash is written to `hash_out`.
    pub fn putBlob(self: *FakeUpstream, io: std.Io, data: []const u8, hash_out: *[64]u8) !reapi.Digest {
        const digest = digestOf(data, hash_out);
        try self.putBlobAs(io, digest, data);
        return digest;
    }

    /// Stores `data` under `digest` without verifying it.
    pub fn putBlobAs(self: *FakeUpstream, io: std.Io, digest: reapi.Digest, data: []const u8) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        try putLocked(self.allocator, &self.blobs, digest, data);
    }

    pub fn putActionResult(self: *FakeUpstream, io: std.Io, action_digest: reapi.Digest, action_result_bytes: []const u8) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        try putLocked(self.allocator, &self.action_results, action_digest, action_result_bytes);
    }

    pub fn hasBlob(self: *FakeUpstream, io: std.Io, digest: reapi.Digest) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var key_buffer: [key_buffer_len]u8 = undefined;
        return self.blobs.contains(digestKey(digest, &key_buffer));
    }

    /// Makes `method` fail with `failure` for the next `times` calls, or until
    /// `clearFailure` when `times` is null.
    pub fn injectFailure(self: *FakeUpstream, io: std.Io, method: Method, failure: Failure, times: ?u32) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.failures[@intFromEnum(method)] = failure;
        self.failure_uses[@intFromEnum(method)] = times;
    }

    pub fn clearFailure(self: *FakeUpstream, io: std.Io, method: Method) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.failures[@intFromEnum(method)] = null;
        self.failure_uses[@intFromEnum(method)] = null;
    }

    /// While down, every call that reaches the fake returns
    /// `error.UpstreamUnavailable`, which puts `availability` into backoff.
    pub fn setTransportDown(self: *FakeUpstream, down: bool) void {
        self.transport_down.store(down, .release);
    }

    /// While blocked, calls to `method` wait on entry (counted in
    /// `inFlight`) until unblocked or cancelled.
    pub fn setBlocked(self: *FakeUpstream, method: Method, blocked: bool) void {
        self.blocked[@intFromEnum(method)].store(blocked, .release);
    }

    /// Holds scripted streams at their `pause_after` point.
    pub fn holdOperations(self: *FakeUpstream, hold: bool) void {
        self.hold_operations.store(hold, .release);
    }

    pub fn scriptExecute(self: *FakeUpstream, io: std.Io, script: Script) !void {
        try self.setScript(io, &self.execute_script, script);
    }

    pub fn scriptWaitExecution(self: *FakeUpstream, io: std.Io, script: Script) !void {
        try self.setScript(io, &self.wait_script, script);
    }

    // --- Inspection --------------------------------------------------------

    pub fn callCount(self: *const FakeUpstream, method: Method) u32 {
        return self.calls[@intFromEnum(method)].load(.acquire);
    }

    pub fn inFlight(self: *const FakeUpstream, method: Method) u32 {
        return self.in_flight[@intFromEnum(method)].load(.acquire);
    }

    /// Polls until at least `count` calls to `method` are in flight.
    pub fn waitForInFlight(self: *const FakeUpstream, io: std.Io, method: Method, count: u32) !void {
        while (self.inFlight(method) < count) try io.sleep(.fromMilliseconds(1), .awake);
    }

    /// The `authorization` header of the most recent call, copied into
    /// `allocator`. Caller frees.
    pub fn lastAuthorization(self: *FakeUpstream, io: std.Io, allocator: std.mem.Allocator) !?[]u8 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const value = self.last_ctx.authorization orelse return null;
        return try allocator.dupe(u8, value);
    }

    // --- Implementation ----------------------------------------------------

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

    fn getActionResult(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, request: upstream.GetActionResultRequest) upstream.Error!?[]u8 {
        const self = cast(ptr);
        try self.enter(io, allocator, options, .get_action_result);
        defer self.leave(.get_action_result);

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var key_buffer: [key_buffer_len]u8 = undefined;
        const bytes = self.action_results.get(digestKey(request.action_digest, &key_buffer)) orelse return null;
        return try allocator.dupe(u8, bytes);
    }

    fn findMissingBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digests: []const reapi.Digest, missing_out: []bool) upstream.Error!void {
        const self = cast(ptr);
        try self.enter(io, allocator, options, .find_missing_blobs);
        defer self.leave(.find_missing_blobs);

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        for (digests, missing_out) |digest, *missing| {
            var key_buffer: [key_buffer_len]u8 = undefined;
            missing.* = digest.size_bytes != 0 and !self.blobs.contains(digestKey(digest, &key_buffer));
        }
    }

    fn batchReadBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digests: []const reapi.Digest) upstream.Error![]upstream.BlobRead {
        const self = cast(ptr);
        try self.enter(io, allocator, options, .batch_read_blobs);
        defer self.leave(.batch_read_blobs);

        const reads = try allocator.alloc(upstream.BlobRead, digests.len);
        var filled: usize = 0;
        errdefer upstream.freeBlobReads(allocator, reads[0..filled]);

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        for (digests, reads) |digest, *read| {
            var key_buffer: [key_buffer_len]u8 = undefined;
            read.* = if (self.blobs.get(digestKey(digest, &key_buffer))) |bytes|
                .{ .status = .ok, .data = try allocator.dupe(u8, bytes) }
            else
                .{ .status = .not_found };
            filled += 1;
        }
        return reads;
    }

    fn readBlob(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digest: reapi.Digest, sink: body_sink.Writer) upstream.Error!void {
        const self = cast(ptr);
        try self.enter(io, allocator, options, .read_blob);
        defer self.leave(.read_blob);

        // Copy out so the sink runs without the lock.
        const bytes = blk: {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            var key_buffer: [key_buffer_len]u8 = undefined;
            const stored = self.blobs.get(digestKey(digest, &key_buffer)) orelse return error.NotFound;
            break :blk try allocator.dupe(u8, stored);
        };
        defer allocator.free(bytes);

        var offset: usize = 0;
        while (offset < bytes.len) {
            if (options.cancelled()) return error.ExecutionCancelled;
            const end = @min(bytes.len, offset + @max(self.read_chunk_size, 1));
            sink.writeAll(io, allocator, bytes[offset..end]) catch return error.WriteFailed;
            offset = end;
        }
    }

    fn batchUpdateBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, blobs: []const upstream.UploadBlob, status_out: []reapi.StatusCode) upstream.Error!void {
        const self = cast(ptr);
        try self.enter(io, allocator, options, .batch_update_blobs);
        defer self.leave(.batch_update_blobs);

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        for (blobs, status_out) |blob, *status| {
            if (!digestMatches(blob.digest, blob.data)) {
                status.* = .invalid_argument;
                continue;
            }
            try putLocked(self.allocator, &self.blobs, blob.digest, blob.data);
            status.* = .ok;
        }
    }

    fn writeBlob(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digest: reapi.Digest, source: *std.Io.Reader) upstream.Error!void {
        const self = cast(ptr);
        try self.enter(io, allocator, options, .write_blob);
        defer self.leave(.write_blob);

        const size = std.math.cast(usize, digest.size_bytes) orelse return error.ReadFailed;
        const bytes = try allocator.alloc(u8, size);
        defer allocator.free(bytes);
        source.readSliceAll(bytes) catch return error.ReadFailed;
        if (!digestMatches(digest, bytes)) {
            return self.failWith(allocator, options, .{ .status = .{ .code = .invalid_argument, .message = "digest mismatch" } });
        }

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        try putLocked(self.allocator, &self.blobs, digest, bytes);
    }

    fn execute(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, request: upstream.ExecuteRequest, sink: upstream.OperationSink) upstream.Error!void {
        const self = cast(ptr);
        try self.enter(io, allocator, options, .execute);
        defer self.leave(.execute);
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            const hash = try self.allocator.dupe(u8, request.action_digest.hash);
            self.allocator.free(self.last_execute_hash);
            self.last_execute_hash = hash;
            self.last_execute = request;
            self.last_execute.?.action_digest.hash = hash;
        }
        return self.playScript(io, allocator, options, &self.execute_script, sink);
    }

    fn waitExecution(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, operation_name: []const u8, sink: upstream.OperationSink) upstream.Error!void {
        const self = cast(ptr);
        try self.enter(io, allocator, options, .wait_execution);
        defer self.leave(.wait_execution);
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            const name = try self.allocator.dupe(u8, operation_name);
            self.allocator.free(self.last_wait_operation);
            self.last_wait_operation = name;
        }
        return self.playScript(io, allocator, options, &self.wait_script, sink);
    }

    fn playScript(self: *FakeUpstream, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, slot: *?OwnedScript, sink: upstream.OperationSink) upstream.Error!void {
        const script = slot.* orelse return self.failWith(allocator, options, .{ .status = .{ .code = .unimplemented, .message = "no scripted operations" } });
        for (script.operations, 0..) |operation, index| {
            if (script.pause_after) |pause_after| {
                if (index == pause_after) try self.waitWhile(io, options, &self.hold_operations);
            }
            if (options.cancelled()) return error.ExecutionCancelled;
            sink.emit(io, operation) catch return error.WriteFailed;
        }
        if (script.pause_after) |pause_after| {
            if (pause_after >= script.operations.len) try self.waitWhile(io, options, &self.hold_operations);
        }
        if (script.end) |failure| return self.failWith(allocator, options, failure);
    }

    /// Counts the call, records its context, waits while blocked, then
    /// applies the transport switch and any injected failure. On error the
    /// call is already out of flight.
    fn enter(self: *FakeUpstream, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, method: Method) upstream.Error!void {
        const index = @intFromEnum(method);
        _ = self.calls[index].fetchAdd(1, .acq_rel);
        _ = self.in_flight[index].fetchAdd(1, .acq_rel);
        errdefer self.leave(method);

        try self.recordCall(io, options);
        try self.waitWhile(io, options, &self.blocked[index]);
        if (self.transport_down.load(.acquire)) return error.UpstreamUnavailable;

        const failure = blk: {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            const failure = self.failures[index] orelse break :blk null;
            if (self.failure_uses[index]) |*uses| {
                uses.* -= 1;
                if (uses.* == 0) {
                    self.failures[index] = null;
                    self.failure_uses[index] = null;
                }
            }
            break :blk failure;
        };
        if (failure) |value| return self.failWith(allocator, options, value);
    }

    fn leave(self: *FakeUpstream, method: Method) void {
        _ = self.in_flight[@intFromEnum(method)].fetchSub(1, .acq_rel);
    }

    fn recordCall(self: *FakeUpstream, io: std.Io, options: upstream.CallOptions) !void {
        var ctx = try upstream.cloneContext(self.allocator, options.ctx);
        errdefer ctx.deinit(self.allocator);
        const instance_name = try self.allocator.dupe(u8, options.instance_name);

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.last_ctx.deinit(self.allocator);
        self.last_ctx = ctx;
        self.allocator.free(self.last_instance_name);
        self.last_instance_name = instance_name;
    }

    fn waitWhile(self: *FakeUpstream, io: std.Io, options: upstream.CallOptions, flag: *const std.atomic.Value(bool)) upstream.Error!void {
        _ = self;
        while (flag.load(.acquire)) {
            if (options.cancelled()) return error.ExecutionCancelled;
            io.sleep(.fromMilliseconds(1), .awake) catch return error.ExecutionCancelled;
        }
    }

    fn failWith(self: *FakeUpstream, allocator: std.mem.Allocator, options: upstream.CallOptions, failure: Failure) upstream.Error {
        _ = self;
        switch (failure) {
            .err => |err| return err,
            .status => |status| {
                if (options.status) |out| {
                    out.set(allocator, .{ .code = status.code, .message = status.message }) catch return error.OutOfMemory;
                }
                return error.UpstreamStatus;
            },
        }
    }

    fn setScript(self: *FakeUpstream, io: std.Io, slot: *?OwnedScript, script: Script) !void {
        const operations = try self.allocator.alloc([]u8, script.operations.len);
        var copied: usize = 0;
        errdefer {
            for (operations[0..copied]) |operation| self.allocator.free(operation);
            self.allocator.free(operations);
        }
        for (script.operations, operations) |source, *target| {
            target.* = try self.allocator.dupe(u8, source);
            copied += 1;
        }

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (slot.*) |*old| old.deinit(self.allocator);
        slot.* = .{ .operations = operations, .pause_after = script.pause_after, .end = script.end };
    }

    fn cast(ptr: *anyopaque) *FakeUpstream {
        return @ptrCast(@alignCast(ptr));
    }
};

const key_buffer_len = 256;

/// "<hash>/<size>". Hashes longer than the buffer allows are truncated,
/// which is fine for a test fake.
fn digestKey(digest: reapi.Digest, buffer: *[key_buffer_len]u8) []const u8 {
    const hash = digest.hash[0..@min(digest.hash.len, key_buffer_len - 24)];
    return std.fmt.bufPrint(buffer, "{s}/{d}", .{ hash, digest.size_bytes }) catch unreachable;
}

fn putLocked(allocator: std.mem.Allocator, map: *std.StringHashMapUnmanaged([]u8), digest: reapi.Digest, data: []const u8) !void {
    var key_buffer: [key_buffer_len]u8 = undefined;
    const key = digestKey(digest, &key_buffer);
    const value = try allocator.dupe(u8, data);
    errdefer allocator.free(value);
    const entry = try map.getOrPut(allocator, key);
    if (entry.found_existing) {
        allocator.free(entry.value_ptr.*);
    } else {
        entry.key_ptr.* = allocator.dupe(u8, key) catch |err| {
            map.removeByPtr(entry.key_ptr);
            return err;
        };
    }
    entry.value_ptr.* = value;
}

fn freeMap(allocator: std.mem.Allocator, map: *std.StringHashMapUnmanaged([]u8)) void {
    var it = map.iterator();
    while (it.next()) |entry| {
        allocator.free(entry.key_ptr.*);
        allocator.free(entry.value_ptr.*);
    }
    map.deinit(allocator);
}

/// The SHA-256 REAPI digest of `data`; the hash text lives in `hash_out`.
pub fn digestOf(data: []const u8, hash_out: *[64]u8) reapi.Digest {
    return cas.Digest.fromBytes(data).toReapi(hash_out);
}

fn digestMatches(digest: reapi.Digest, data: []const u8) bool {
    var hash: [64]u8 = undefined;
    return digestOf(data, &hash).eql(digest);
}

/// Encodes a finished Operation carrying `execute_response` (encoded
/// ExecuteResponse bytes). Caller frees.
pub fn doneOperation(allocator: std.mem.Allocator, name: []const u8, execute_response: []const u8) ![]u8 {
    return protobuf.encodeAlloc(allocator, reapi.Operation{
        .name = name,
        .done = true,
        .response = .{ .type_url = reapi.execute_response_type_url, .value = execute_response },
    });
}

/// Encodes an unfinished Operation (e.g. queued or executing). Caller frees.
pub fn pendingOperation(allocator: std.mem.Allocator, name: []const u8) ![]u8 {
    return protobuf.encodeAlloc(allocator, reapi.Operation{ .name = name });
}

// --- Tests -----------------------------------------------------------------

const testing = std.testing;

const OperationCollector = struct {
    operations: std.ArrayListUnmanaged([]u8) = .empty,
    received: std.atomic.Value(usize) = .init(0),
    fail: bool = false,

    fn sink(self: *OperationCollector) upstream.OperationSink {
        return .{ .ctx = self, .on_operation = onOperation };
    }

    fn onOperation(ctx: *anyopaque, io: std.Io, operation: []const u8) anyerror!void {
        _ = io;
        const self: *OperationCollector = @ptrCast(@alignCast(ctx));
        if (self.fail) return error.ClientGone;
        const copy = try testing.allocator.dupe(u8, operation);
        errdefer testing.allocator.free(copy);
        try self.operations.append(testing.allocator, copy);
        _ = self.received.fetchAdd(1, .release);
    }

    fn deinit(self: *OperationCollector) void {
        for (self.operations.items) |operation| testing.allocator.free(operation);
        self.operations.deinit(testing.allocator);
    }
};

test "FakeUpstream serves preloaded action results and blobs as raw bytes" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    const up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    const options = upstream.CallOptions{ .ctx = &ctx };

    var action_hash: [64]u8 = undefined;
    const action = digestOf("action", &action_hash);
    // Unknown field 99 must survive: the upstream bytes are relayed untouched.
    const raw_result = [_]u8{ 0x98, 0x06, 0x01, 0x20, 0x07 };
    try fake.putActionResult(io, action, &raw_result);

    const got = (try up.getActionResult(io, testing.allocator, options, .{ .action_digest = action })).?;
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &raw_result, got);

    var other_hash: [64]u8 = undefined;
    try testing.expectEqual(@as(?[]u8, null), try up.getActionResult(io, testing.allocator, options, .{ .action_digest = digestOf("other", &other_hash) }));
    try testing.expectEqual(@as(u32, 2), fake.callCount(.get_action_result));

    var present_hash: [64]u8 = undefined;
    const present = try fake.putBlob(io, "present", &present_hash);
    var absent_hash: [64]u8 = undefined;
    const absent = digestOf("absent", &absent_hash);
    const empty = reapi.Digest{ .hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", .size_bytes = 0 };

    var missing: [3]bool = undefined;
    try up.findMissingBlobs(io, testing.allocator, options, &.{ present, absent, empty }, &missing);
    try testing.expectEqualSlices(bool, &.{ false, true, false }, &missing);

    const reads = try up.batchReadBlobs(io, testing.allocator, options, &.{ absent, present });
    defer upstream.freeBlobReads(testing.allocator, reads);
    try testing.expectEqual(reapi.StatusCode.not_found, reads[0].status);
    try testing.expectEqual(reapi.StatusCode.ok, reads[1].status);
    try testing.expectEqualStrings("present", reads[1].data);
}

test "FakeUpstream readBlob streams into a CAS BlobWriter in chunks" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = cas.Store.init(tmp.dir);

    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    fake.read_chunk_size = 3;
    const up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    const options = upstream.CallOptions{ .ctx = &ctx };

    const data = "a blob larger than one chunk";
    var hash: [64]u8 = undefined;
    const digest = try fake.putBlob(io, data, &hash);

    var writer = try store.beginBlobWriter(io);
    defer writer.deinit(io);
    try up.readBlob(io, testing.allocator, options, digest, upstream.blobWriterSink(&writer));
    const stored = try writer.finish(io, try cas.Digest.fromReapi(digest));
    const bytes = try store.readAlloc(io, testing.allocator, stored);
    defer testing.allocator.free(bytes);
    try testing.expectEqualStrings(data, bytes);

    var absent_hash: [64]u8 = undefined;
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(testing.allocator);
    var list_writer = body_sink.ArrayListWriter{ .out = &out };
    try testing.expectError(error.NotFound, up.readBlob(io, testing.allocator, options, digestOf("absent", &absent_hash), list_writer.writer()));
    // NOT_FOUND is an answer: the upstream stays online.
    try testing.expect(up.isOnline(io));
}

test "FakeUpstream uploads verify digests and become readable" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    const up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    const options = upstream.CallOptions{ .ctx = &ctx };

    var good_hash: [64]u8 = undefined;
    const good = digestOf("good", &good_hash);
    var bad_hash: [64]u8 = undefined;
    const bad = digestOf("bad", &bad_hash);
    var statuses: [2]reapi.StatusCode = undefined;
    try up.batchUpdateBlobs(io, testing.allocator, options, &.{
        .{ .digest = good, .data = "good" },
        .{ .digest = bad, .data = "not bad" },
    }, &statuses);
    try testing.expectEqualSlices(reapi.StatusCode, &.{ .ok, .invalid_argument }, &statuses);
    try testing.expect(fake.hasBlob(io, good));
    try testing.expect(!fake.hasBlob(io, bad));

    var streamed_hash: [64]u8 = undefined;
    const streamed = digestOf("streamed bytes", &streamed_hash);
    var source = std.Io.Reader.fixed("streamed bytes");
    try up.writeBlob(io, testing.allocator, options, streamed, &source);
    try testing.expect(fake.hasBlob(io, streamed));

    var short = std.Io.Reader.fixed("short");
    try testing.expectError(error.ReadFailed, up.writeBlob(io, testing.allocator, options, streamed, &short));

    var status = grpc_call.ResponseStatus{};
    defer status.deinit(testing.allocator);
    var wrong = std.Io.Reader.fixed("streamed BYTES");
    try testing.expectError(error.UpstreamStatus, up.writeBlob(io, testing.allocator, .{ .ctx = &ctx, .status = &status }, streamed, &wrong));
    try testing.expectEqual(reapi.StatusCode.invalid_argument, status.code.?);
}

test "FakeUpstream forwards per-call credentials and instance name" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    const up = fake.interface();

    var first = grpc_call.RequestContext{};
    defer first.deinit(testing.allocator);
    try first.capture(testing.allocator, grpc_call.authorization_header, "Bearer first");
    var second = grpc_call.RequestContext{};
    defer second.deinit(testing.allocator);
    try second.capture(testing.allocator, grpc_call.authorization_header, "Bearer second");
    try second.capture(testing.allocator, grpc_call.buildbuddy_api_key_header, "key-2");

    var hash: [64]u8 = undefined;
    const digest = digestOf("x", &hash);
    _ = try up.getActionResult(io, testing.allocator, .{ .ctx = &first }, .{ .action_digest = digest });
    const auth_first = (try fake.lastAuthorization(io, testing.allocator)).?;
    defer testing.allocator.free(auth_first);
    try testing.expectEqualStrings("Bearer first", auth_first);

    var missing: [1]bool = undefined;
    try up.findMissingBlobs(io, testing.allocator, .{ .ctx = &second, .instance_name = "main" }, &.{digest}, &missing);
    const auth_second = (try fake.lastAuthorization(io, testing.allocator)).?;
    defer testing.allocator.free(auth_second);
    try testing.expectEqualStrings("Bearer second", auth_second);
    try testing.expectEqualStrings("key-2", fake.last_ctx.buildbuddy_api_key.?);
    try testing.expectEqualStrings("main", fake.last_instance_name);
}

test "FakeUpstream injected failures, transport down and offline backoff" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    fake.availability.backoff = .{ .initial_ns = std.time.ns_per_s * 3600, .max_ns = std.time.ns_per_s * 3600 };
    const up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    var hash: [64]u8 = undefined;
    const digest = digestOf("x", &hash);

    // A status failure, once: relayed through CallOptions.status, upstream stays online.
    var status = grpc_call.ResponseStatus{};
    defer status.deinit(testing.allocator);
    fake.injectFailure(io, .get_action_result, .{ .status = .{ .code = .permission_denied, .message = "no" } }, 1);
    try testing.expectError(error.UpstreamStatus, up.getActionResult(io, testing.allocator, .{ .ctx = &ctx, .status = &status }, .{ .action_digest = digest }));
    try testing.expectEqual(reapi.StatusCode.permission_denied, status.code.?);
    try testing.expectEqualStrings("no", status.message);
    try testing.expect(up.isOnline(io));
    try testing.expectEqual(@as(?[]u8, null), try up.getActionResult(io, testing.allocator, .{ .ctx = &ctx }, .{ .action_digest = digest }));

    // A transport failure puts the upstream offline; later calls fail fast
    // without reaching the implementation.
    fake.setTransportDown(true);
    var missing: [1]bool = undefined;
    try testing.expectError(error.UpstreamUnavailable, up.findMissingBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest}, &missing));
    try testing.expect(!up.isOnline(io));
    try testing.expect(up.state(io) == .offline);
    const calls_before = fake.callCount(.find_missing_blobs);
    try testing.expectError(error.UpstreamOffline, up.findMissingBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest}, &missing));
    try testing.expectEqual(calls_before, fake.callCount(.find_missing_blobs));

    // Once the backoff window passes (forced here) and the transport is back, a success clears it.
    fake.setTransportDown(false);
    fake.availability.offline_until_ns.store(0, .release);
    try up.findMissingBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest}, &missing);
    try testing.expectEqual(@as(u32, 0), fake.availability.consecutive_failures.load(.acquire));

    // A persistent injected error stays until cleared.
    fake.injectFailure(io, .batch_read_blobs, .{ .err = error.UpstreamUnavailable }, null);
    try testing.expectError(error.UpstreamUnavailable, up.batchReadBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest}));
    fake.availability.recordSuccess();
    try testing.expectError(error.UpstreamUnavailable, up.batchReadBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest}));
    fake.availability.recordSuccess();
    fake.clearFailure(io, .batch_read_blobs);
    const reads = try up.batchReadBlobs(io, testing.allocator, .{ .ctx = &ctx }, &.{digest});
    upstream.freeBlobReads(testing.allocator, reads);
}

test "FakeUpstream calls fail fast when already cancelled" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    const up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    var cancelled = std.atomic.Value(bool).init(true);
    var hash: [64]u8 = undefined;
    try testing.expectError(error.ExecutionCancelled, up.getActionResult(io, testing.allocator, .{ .ctx = &ctx, .cancellation = &cancelled }, .{ .action_digest = digestOf("x", &hash) }));
    try testing.expectEqual(@as(u32, 0), fake.callCount(.get_action_result));
}

fn readBlobThread(up: upstream.Upstream, digest: reapi.Digest, cancellation: *const std.atomic.Value(bool), result: *?upstream.Error) void {
    const ctx = grpc_call.RequestContext{};
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(testing.allocator);
    var list_writer = body_sink.ArrayListWriter{ .out = &out };
    up.readBlob(testing.io, testing.allocator, .{ .ctx = &ctx, .cancellation = cancellation }, digest, list_writer.writer()) catch |err| {
        result.* = err;
        return;
    };
    result.* = null;
}

test "FakeUpstream blocked calls stay in flight until unblocked or cancelled" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    const up = fake.interface();
    var hash: [64]u8 = undefined;
    const digest = try fake.putBlob(io, "payload", &hash);

    fake.setBlocked(.read_blob, true);
    var cancel_a = std.atomic.Value(bool).init(false);
    var cancel_b = std.atomic.Value(bool).init(false);
    var result_a: ?upstream.Error = error.OutOfMemory;
    var result_b: ?upstream.Error = error.OutOfMemory;
    const thread_a = try std.Thread.spawn(.{}, readBlobThread, .{ up, digest, &cancel_a, &result_a });
    const thread_b = try std.Thread.spawn(.{}, readBlobThread, .{ up, digest, &cancel_b, &result_b });
    try fake.waitForInFlight(io, .read_blob, 2);

    cancel_a.store(true, .release);
    thread_a.join();
    try testing.expectEqual(@as(?upstream.Error, error.ExecutionCancelled), result_a);
    try testing.expectEqual(@as(u32, 1), fake.inFlight(.read_blob));

    fake.setBlocked(.read_blob, false);
    thread_b.join();
    try testing.expectEqual(@as(?upstream.Error, null), result_b);
    try testing.expectEqual(@as(u32, 0), fake.inFlight(.read_blob));
    try testing.expectEqual(@as(u32, 2), fake.callCount(.read_blob));
    // Cancellation is not an upstream failure.
    try testing.expect(up.isOnline(io));
}

test "FakeUpstream scripted Execute relays raw operations and resumes with WaitExecution" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    const up = fake.interface();
    var ctx = grpc_call.RequestContext{};
    defer ctx.deinit(testing.allocator);
    try ctx.capture(testing.allocator, grpc_call.authorization_header, "Bearer exec");

    const queued = try pendingOperation(testing.allocator, "operations/1");
    defer testing.allocator.free(queued);
    const response = try protobuf.encodeAlloc(testing.allocator, reapi.ExecuteResponse{ .message = "remote" });
    defer testing.allocator.free(response);
    const done = try doneOperation(testing.allocator, "operations/1", response);
    defer testing.allocator.free(done);

    // The first stream breaks after the queued operation.
    try fake.scriptExecute(io, .{ .operations = &.{queued}, .end = .{ .err = error.UpstreamUnavailable } });
    try fake.scriptWaitExecution(io, .{ .operations = &.{done} });

    var hash: [64]u8 = undefined;
    const action = digestOf("action", &hash);
    var collector = OperationCollector{};
    defer collector.deinit();
    try testing.expectError(error.UpstreamUnavailable, up.execute(io, testing.allocator, .{ .ctx = &ctx }, .{ .action_digest = action, .skip_cache_lookup = true }, collector.sink()));
    try testing.expectEqual(@as(usize, 1), collector.operations.items.len);
    const last = try upstream.decodeOperationHeader(collector.operations.items[0]);
    try testing.expect(!last.done);
    try testing.expect(fake.last_execute.?.skip_cache_lookup);
    try testing.expectEqualStrings(action.hash, fake.last_execute.?.action_digest.hash);

    // Resume (forcing the backoff window closed, as a caller would after waiting).
    fake.availability.recordSuccess();
    try up.waitExecution(io, testing.allocator, .{ .ctx = &ctx }, last.name, collector.sink());
    try testing.expectEqualStrings("operations/1", fake.last_wait_operation);
    try testing.expectEqual(@as(usize, 2), collector.operations.items.len);
    try testing.expectEqualSlices(u8, done, collector.operations.items[1]);
    try testing.expect((try upstream.decodeOperationHeader(collector.operations.items[1])).done);
    try testing.expectEqualStrings("Bearer exec", fake.last_ctx.authorization.?);

    // A failing sink abandons the stream.
    collector.fail = true;
    try testing.expectError(error.WriteFailed, up.waitExecution(io, testing.allocator, .{ .ctx = &ctx }, "operations/1", collector.sink()));
}

fn executeThread(up: upstream.Upstream, cancellation: *const std.atomic.Value(bool), collector: *OperationCollector, result: *?upstream.Error) void {
    const ctx = grpc_call.RequestContext{};
    var hash: [64]u8 = undefined;
    up.execute(testing.io, testing.allocator, .{ .ctx = &ctx, .cancellation = cancellation }, .{ .action_digest = digestOf("a", &hash) }, collector.sink()) catch |err| {
        result.* = err;
        return;
    };
    result.* = null;
}

test "FakeUpstream Execute can be cancelled while the remote action is queued" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    const up = fake.interface();

    const queued = try pendingOperation(testing.allocator, "operations/q");
    defer testing.allocator.free(queued);
    const done = try doneOperation(testing.allocator, "operations/q", "");
    defer testing.allocator.free(done);
    try fake.scriptExecute(io, .{ .operations = &.{ queued, done }, .pause_after = 1 });
    fake.holdOperations(true);

    var cancel = std.atomic.Value(bool).init(false);
    var collector = OperationCollector{};
    defer collector.deinit();
    var result: ?upstream.Error = error.OutOfMemory;
    const thread = try std.Thread.spawn(.{}, executeThread, .{ up, &cancel, &collector, &result });
    try fake.waitForInFlight(io, .execute, 1);
    while (collector.received.load(.acquire) < 1) try io.sleep(.fromMilliseconds(1), .awake);
    cancel.store(true, .release);
    thread.join();
    try testing.expectEqual(@as(?upstream.Error, error.ExecutionCancelled), result);
    try testing.expectEqual(@as(usize, 1), collector.operations.items.len);
}

test "FakeUpstream Execute without a script returns UNIMPLEMENTED" {
    const io = testing.io;
    var fake = FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    const up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    var collector = OperationCollector{};
    defer collector.deinit();
    var status = grpc_call.ResponseStatus{};
    defer status.deinit(testing.allocator);
    var hash: [64]u8 = undefined;
    try testing.expectError(error.UpstreamStatus, up.execute(io, testing.allocator, .{ .ctx = &ctx, .status = &status }, .{ .action_digest = digestOf("a", &hash) }, collector.sink()));
    try testing.expectEqual(reapi.StatusCode.unimplemented, status.code.?);
}
