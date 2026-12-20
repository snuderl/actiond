//! Upstream REAPI interface: how the guest talks to the BuildBuddy cache and
//! RBE (hybrid task 1.7). `Upstream` is a vtable over an implementation (the
//! real gRPC client, or `fake_upstream.FakeUpstream` in tests) plus a shared
//! `Availability` that tracks whether the upstream is reachable.
//!
//! Rules every implementation and caller follows:
//!
//! - Credentials are per call. Every method takes `CallOptions.ctx`, the
//!   request context of the Bazel call being served; the implementation
//!   forwards its `authorization`, `x-buildbuddy-api-key` and
//!   `requestmetadata-bin` values unchanged and keeps no credentials of its
//!   own. Work that outlives the Bazel stream (merged or queued executions)
//!   must hold its own copy, made with `cloneContext`.
//! - Cancellation is polled. Every method takes `CallOptions.cancellation` and
//!   returns `error.ExecutionCancelled` soon after it is set.
//! - There is no UpdateActionResult: the upstream ActionCache is never written.
//! - Bytes returned to the caller are allocated with the `allocator` passed to
//!   that call and owned by the caller. Slices passed in are borrowed for the
//!   duration of the call only.
//! - Raw protobuf bytes (ActionResult, Operation) are relayed as received and
//!   never re-encoded, so fields this codebase does not model survive.
const std = @import("std");
const body_sink = @import("body_sink.zig");
const cas = @import("cas.zig");
const grpc_call = @import("grpc_call.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");

pub const Error = error{
    /// `CallOptions.cancellation` was set.
    ExecutionCancelled,
    /// The upstream is in offline backoff; no request was sent.
    UpstreamOffline,
    /// Connect, TLS, HTTP/2 or framing failure, a malformed response, or an
    /// upstream UNAVAILABLE status. Puts the upstream into offline backoff.
    UpstreamUnavailable,
    /// The upstream answered with a non-OK gRPC status. When
    /// `CallOptions.status` is set it holds the code, message and details.
    UpstreamStatus,
    /// `readBlob` only: the upstream does not have the blob.
    NotFound,
    /// The caller's sink (`readBlob`) or operation callback failed. The
    /// upstream stream was abandoned.
    WriteFailed,
    /// The caller's source (`writeBlob`) failed or ended early.
    ReadFailed,
    OutOfMemory,
};

/// Per-call parameters shared by every method.
pub const CallOptions = struct {
    /// Credentials and request metadata to forward. Borrowed for the call.
    ctx: *const grpc_call.RequestContext,
    /// REAPI `instance_name` to send upstream.
    instance_name: []const u8 = "",
    cancellation: ?*const std.atomic.Value(bool) = null,
    /// Set (with the call's allocator) when the call returns
    /// `error.UpstreamStatus`, so a handler can relay the upstream status with
    /// `grpc_call.Call.fail`-style plumbing. The caller frees it.
    status: ?*grpc_call.ResponseStatus = null,

    pub fn cancelled(self: CallOptions) bool {
        const token = self.cancellation orelse return false;
        return token.load(.acquire);
    }
};

pub const GetActionResultRequest = struct {
    action_digest: reapi.Digest,
    inline_stdout: bool = false,
    inline_stderr: bool = false,
};

/// One `batchReadBlobs` result, in request order.
pub const BlobRead = struct {
    /// `.ok` when `data` holds the blob; `.not_found` when the upstream lacks
    /// it; another code for a per-blob failure.
    status: reapi.StatusCode,
    /// Owned by the call's allocator; empty unless `status == .ok`.
    data: []u8 = &.{},
};

pub fn freeBlobReads(allocator: std.mem.Allocator, reads: []BlobRead) void {
    for (reads) |read| allocator.free(read.data);
    allocator.free(reads);
}

pub const UploadBlob = struct {
    digest: reapi.Digest,
    data: []const u8,
};

pub const ExecuteRequest = struct {
    action_digest: reapi.Digest,
    skip_cache_lookup: bool = false,
    /// `ExecutionPolicy.priority`; 0 leaves it unset.
    priority: i32 = 0,
};

/// Receives each `google.longrunning.Operation` of an Execute or
/// WaitExecution stream as raw bytes. The bytes are borrowed for the duration
/// of the callback. Returning an error abandons the upstream stream; the call
/// then returns `error.WriteFailed`.
pub const OperationSink = struct {
    ctx: *anyopaque,
    on_operation: *const fn (ctx: *anyopaque, io: std.Io, operation: []const u8) anyerror!void,

    pub fn emit(self: OperationSink, io: std.Io, operation: []const u8) anyerror!void {
        return self.on_operation(self.ctx, io, operation);
    }
};

pub const Upstream = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    /// Owned by the implementation; shared by every caller.
    availability: *Availability,
    /// Owned by the implementation; null disables the Execute-path skip
    /// (see `RecentMisses`).
    recent_misses: ?*RecentMisses = null,
    /// Null disables remembering FindMissingBlobs answers (see
    /// `BlobPresence`).
    blob_presence: ?*BlobPresence = null,
    /// Owned by the implementation; when set, the upstream counts as offline
    /// for `isOnline` (routing, fallbacks) until it is true. Calls are still
    /// sent to the implementation, which refuses them itself.
    ready: ?*const std.atomic.Value(bool) = null,

    /// Implementations do not check cancellation on entry or the
    /// availability state; the `Upstream` wrappers do both and record the
    /// outcome. They must poll `options.cancellation` while waiting.
    pub const VTable = struct {
        /// Raw ActionResult bytes, or null on NOT_FOUND.
        getActionResult: *const fn (ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, request: GetActionResultRequest) Error!?[]u8,
        /// Sets `missing_out[i]` to whether `digests[i]` is absent upstream.
        findMissingBlobs: *const fn (ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, digests: []const reapi.Digest, missing_out: []bool) Error!void,
        /// One result per digest, in order. The implementation splits the
        /// request to respect upstream message size limits.
        batchReadBlobs: *const fn (ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, digests: []const reapi.Digest) Error![]BlobRead,
        /// Streams the uncompressed blob into `sink`. Never retries once a byte
        /// was written; the caller verifies the digest (e.g. `BlobWriter.finish`).
        readBlob: *const fn (ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, digest: reapi.Digest, sink: body_sink.Writer) Error!void,
        /// Sets `status_out[i]` to the per-blob status of `blobs[i]`.
        batchUpdateBlobs: *const fn (ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, blobs: []const UploadBlob, status_out: []reapi.StatusCode) Error!void,
        /// Uploads exactly `digest.size_bytes` bytes read from `source`.
        writeBlob: *const fn (ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, digest: reapi.Digest, source: *std.Io.Reader) Error!void,
        /// Returns after the Operation with `done = true` was delivered. A
        /// stream that ends before that returns `error.UpstreamUnavailable`;
        /// the caller may resume with `waitExecution` using the last name seen.
        execute: *const fn (ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, request: ExecuteRequest, sink: OperationSink) Error!void,
        /// Same contract as `execute`, for an existing operation.
        waitExecution: *const fn (ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, operation_name: []const u8, sink: OperationSink) Error!void,
    };

    pub fn state(self: Upstream, io: std.Io) Availability.State {
        return self.availability.stateAt(nowNs(io));
    }

    /// Ready (see `ready`) and not in offline backoff: work may be sent.
    pub fn isOnline(self: Upstream, io: std.Io) bool {
        if (self.ready) |flag| {
            if (!flag.load(.acquire)) return false;
        }
        return self.availability.isOnlineAt(nowNs(io));
    }

    pub fn getActionResult(self: Upstream, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, request: GetActionResultRequest) Error!?[]u8 {
        try self.admit(io, options);
        const result = self.vtable.getActionResult(self.ptr, io, allocator, options, request);
        self.observe(io, result);
        return result;
    }

    pub fn findMissingBlobs(self: Upstream, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, digests: []const reapi.Digest, missing_out: []bool) Error!void {
        std.debug.assert(missing_out.len == digests.len);
        try self.admit(io, options);
        const result = self.vtable.findMissingBlobs(self.ptr, io, allocator, options, digests, missing_out);
        self.observe(io, result);
        return result;
    }

    pub fn batchReadBlobs(self: Upstream, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, digests: []const reapi.Digest) Error![]BlobRead {
        try self.admit(io, options);
        const result = self.vtable.batchReadBlobs(self.ptr, io, allocator, options, digests);
        self.observe(io, result);
        return result;
    }

    pub fn readBlob(self: Upstream, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, digest: reapi.Digest, sink: body_sink.Writer) Error!void {
        try self.admit(io, options);
        const result = self.vtable.readBlob(self.ptr, io, allocator, options, digest, sink);
        self.observe(io, result);
        return result;
    }

    pub fn batchUpdateBlobs(self: Upstream, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, blobs: []const UploadBlob, status_out: []reapi.StatusCode) Error!void {
        std.debug.assert(status_out.len == blobs.len);
        try self.admit(io, options);
        const result = self.vtable.batchUpdateBlobs(self.ptr, io, allocator, options, blobs, status_out);
        self.observe(io, result);
        return result;
    }

    pub fn writeBlob(self: Upstream, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, digest: reapi.Digest, source: *std.Io.Reader) Error!void {
        try self.admit(io, options);
        const result = self.vtable.writeBlob(self.ptr, io, allocator, options, digest, source);
        self.observe(io, result);
        return result;
    }

    pub fn execute(self: Upstream, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, request: ExecuteRequest, sink: OperationSink) Error!void {
        try self.admit(io, options);
        const result = self.vtable.execute(self.ptr, io, allocator, options, request, sink);
        self.observe(io, result);
        return result;
    }

    pub fn waitExecution(self: Upstream, io: std.Io, allocator: std.mem.Allocator, options: CallOptions, operation_name: []const u8, sink: OperationSink) Error!void {
        try self.admit(io, options);
        const result = self.vtable.waitExecution(self.ptr, io, allocator, options, operation_name, sink);
        self.observe(io, result);
        return result;
    }

    fn admit(self: Upstream, io: std.Io, options: CallOptions) Error!void {
        if (options.cancelled()) return error.ExecutionCancelled;
        if (!self.availability.isOnlineAt(nowNs(io))) return error.UpstreamOffline;
    }

    /// A transport failure starts or extends the offline backoff; any answer
    /// from the upstream, even a non-OK status, proves it is reachable.
    fn observe(self: Upstream, io: std.Io, result: anytype) void {
        if (result) |_| {
            self.availability.recordSuccess();
        } else |err| switch (err) {
            error.UpstreamUnavailable => self.availability.recordFailure(nowNs(io)),
            error.UpstreamStatus, error.NotFound => self.availability.recordSuccess(),
            else => {},
        }
    }
};

pub const Backoff = struct {
    initial_ns: u64 = 1 * std.time.ns_per_s,
    max_ns: u64 = 60 * std.time.ns_per_s,
};

/// ActionCache misses the upstream reported moments ago. Bazel sends Execute
/// right after its own GetActionResult missed, and Execute's cache check would
/// ask the upstream the same question again; a recorded miss answers that one
/// lookup instead. Each miss is used at most once and only within `ttl_ns`, so
/// a retried Execute asks the upstream again. A result the upstream gains in
/// that window costs a local run, as a lookup a moment earlier would have.
pub const RecentMisses = struct {
    pub const ttl_ns: i96 = 5 * std.time.ns_per_s;
    const slot_count = 256;
    const Slot = struct {
        digest: cas.Digest = .{ .hash = @splat(0), .size_bytes = 0 },
        /// `std.Io.Clock.awake` nanoseconds; null when empty or used.
        at_ns: ?i96 = null,
    };

    mutex: std.Io.Mutex = .init,
    slots: [slot_count]Slot = @splat(.{}),

    pub fn record(self: *RecentMisses, io: std.Io, digest: cas.Digest) void {
        self.recordAt(io, digest, std.Io.Clock.awake.now(io).nanoseconds);
    }

    /// Whether `digest` missed within `ttl_ns`; consumes the record.
    pub fn take(self: *RecentMisses, io: std.Io, digest: cas.Digest) bool {
        return self.takeAt(io, digest, std.Io.Clock.awake.now(io).nanoseconds);
    }

    fn recordAt(self: *RecentMisses, io: std.Io, digest: cas.Digest, now_ns: i96) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.slots[slotIndex(digest)] = .{ .digest = digest, .at_ns = now_ns };
    }

    fn takeAt(self: *RecentMisses, io: std.Io, digest: cas.Digest, now_ns: i96) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const slot = &self.slots[slotIndex(digest)];
        const at_ns = slot.at_ns orelse return false;
        if (!slot.digest.eql(digest)) return false;
        slot.at_ns = null;
        return now_ns - at_ns <= ttl_ns;
    }

    fn slotIndex(digest: cas.Digest) usize {
        return std.mem.readInt(u64, digest.hash[0..8], .little) % slot_count;
    }
};

/// What the upstream recently answered about individual blobs. The union
/// FindMissingBlobs asks the upstream about every blob Bazel's own check
/// does not find locally; an Execute that forwards the action a moment later
/// would otherwise ask the upstream about the same input blobs again, one
/// round trip per action. A remembered answer replaces that question: a blob
/// remembered as missing is uploaded without asking, one remembered as
/// present is not checked. A stale "present" (evicted since) makes the
/// upstream fail Execute with MISSING, and the retry checks every input
/// again; a stale "missing" costs a redundant upload. Answers are keyed by
/// instance name and digest, direct-mapped: a newer answer replaces an older
/// one in the same slot, which only means asking again.
pub const BlobPresence = struct {
    pub const ttl_ns: i96 = 10 * std.time.ns_per_min;
    pub const Answer = enum { unknown, present, missing };
    const slot_count = 1 << 14;
    const Slot = struct {
        digest: cas.Digest = .{ .hash = @splat(0), .size_bytes = 0 },
        instance: u64 = 0,
        /// `std.Io.Clock.awake` nanoseconds; null when empty.
        at_ns: ?i96 = null,
        missing: bool = false,
    };

    mutex: std.Io.Mutex = .init,
    slots: [slot_count]Slot = @splat(.{}),

    pub fn record(self: *BlobPresence, io: std.Io, instance_name: []const u8, digest: cas.Digest, missing: bool) void {
        self.recordAt(io, instance_name, digest, missing, std.Io.Clock.awake.now(io).nanoseconds);
    }

    pub fn lookup(self: *BlobPresence, io: std.Io, instance_name: []const u8, digest: cas.Digest) Answer {
        return self.lookupAt(io, instance_name, digest, std.Io.Clock.awake.now(io).nanoseconds);
    }

    fn recordAt(self: *BlobPresence, io: std.Io, instance_name: []const u8, digest: cas.Digest, missing: bool, now_ns: i96) void {
        const instance = std.hash.Wyhash.hash(0, instance_name);
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.slots[slotIndex(digest, instance)] = .{ .digest = digest, .instance = instance, .at_ns = now_ns, .missing = missing };
    }

    fn lookupAt(self: *BlobPresence, io: std.Io, instance_name: []const u8, digest: cas.Digest, now_ns: i96) Answer {
        const instance = std.hash.Wyhash.hash(0, instance_name);
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const slot = &self.slots[slotIndex(digest, instance)];
        const at_ns = slot.at_ns orelse return .unknown;
        if (slot.instance != instance or !slot.digest.eql(digest)) return .unknown;
        if (now_ns - at_ns > ttl_ns) return .unknown;
        return if (slot.missing) .missing else .present;
    }

    fn slotIndex(digest: cas.Digest, instance: u64) usize {
        return @intCast((std.mem.readInt(u64, digest.hash[0..8], .little) ^ instance) % slot_count);
    }
};

test "BlobPresence answers from the latest record within the TTL" {
    const io = std.testing.io;
    const presence = try std.testing.allocator.create(BlobPresence);
    defer std.testing.allocator.destroy(presence);
    presence.* = .{};
    const a = cas.Digest.fromBytes("a");
    const b = cas.Digest.fromBytes("b");

    try std.testing.expectEqual(BlobPresence.Answer.unknown, presence.lookupAt(io, "", a, 0));
    presence.recordAt(io, "", a, true, 100);
    try std.testing.expectEqual(BlobPresence.Answer.missing, presence.lookupAt(io, "", a, 100 + BlobPresence.ttl_ns));
    try std.testing.expectEqual(BlobPresence.Answer.unknown, presence.lookupAt(io, "", a, 101 + BlobPresence.ttl_ns));
    try std.testing.expectEqual(BlobPresence.Answer.unknown, presence.lookupAt(io, "", b, 100));
    // Another instance name is another namespace.
    try std.testing.expectEqual(BlobPresence.Answer.unknown, presence.lookupAt(io, "other", a, 100));
    // An upload (or a later answer) replaces the earlier one.
    presence.recordAt(io, "", a, false, 200);
    try std.testing.expectEqual(BlobPresence.Answer.present, presence.lookupAt(io, "", a, 200));
}

/// Reachability of the upstream. Lock-free and cheap to read. After a
/// transport failure the upstream is offline for an exponentially growing
/// window; once the window passes, calls go through again (several concurrent
/// callers may probe at once) and the next success clears the state.
/// Timestamps are `std.Io.Clock.awake` nanoseconds.
pub const Availability = struct {
    backoff: Backoff = .{},
    /// Calls fail fast with `error.UpstreamOffline` before this time.
    offline_until_ns: std.atomic.Value(i64) = .init(0),
    consecutive_failures: std.atomic.Value(u32) = .init(0),

    pub const State = union(enum) {
        online,
        offline: struct {
            retry_in_ns: u64,
            consecutive_failures: u32,
        },
    };

    pub fn stateAt(self: *const Availability, now_ns: i64) State {
        const until = self.offline_until_ns.load(.acquire);
        if (now_ns >= until) return .online;
        return .{ .offline = .{
            .retry_in_ns = @intCast(until - now_ns),
            .consecutive_failures = self.consecutive_failures.load(.acquire),
        } };
    }

    pub fn isOnlineAt(self: *const Availability, now_ns: i64) bool {
        return self.stateAt(now_ns) == .online;
    }

    pub fn recordSuccess(self: *Availability) void {
        self.consecutive_failures.store(0, .release);
        self.offline_until_ns.store(0, .release);
    }

    /// Failures reported while already offline (calls that were in flight
    /// when the connection dropped) do not extend the backoff.
    pub fn recordFailure(self: *Availability, now_ns: i64) void {
        if (now_ns < self.offline_until_ns.load(.acquire)) return;
        const failures = self.consecutive_failures.fetchAdd(1, .acq_rel) + 1;
        const shift: u6 = @intCast(@min(failures - 1, 32));
        const scaled = std.math.shlExact(u64, self.backoff.initial_ns, shift) catch self.backoff.max_ns;
        const delay = @min(scaled, self.backoff.max_ns);
        self.offline_until_ns.store(now_ns +| @as(i64, @intCast(@min(delay, std.math.maxInt(i64)))), .release);
    }

    /// Forces the offline state for `duration_ns`, e.g. when the tunnel
    /// reports the upstream is not configured.
    pub fn markOffline(self: *Availability, now_ns: i64, duration_ns: u64) void {
        _ = self.consecutive_failures.fetchAdd(1, .acq_rel);
        self.offline_until_ns.store(now_ns +| @as(i64, @intCast(@min(duration_ns, std.math.maxInt(i64)))), .release);
    }
};

pub fn nowNs(io: std.Io) i64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}

/// An owned copy of the forwarded headers of `ctx`, for work that outlives
/// the Bazel stream. Free with `RequestContext.deinit(allocator)`.
pub fn cloneContext(allocator: std.mem.Allocator, ctx: *const grpc_call.RequestContext) !grpc_call.RequestContext {
    var out: grpc_call.RequestContext = .{};
    errdefer out.deinit(allocator);
    inline for (.{ "authorization", "buildbuddy_api_key", "request_metadata_bin", "grpc_timeout" }) |field| {
        if (@field(ctx, field)) |value| @field(out, field) = try allocator.dupe(u8, value);
    }
    return out;
}

/// A `readBlob` sink that writes into a CAS `BlobWriter`. The caller still
/// calls `finish(expected)`, which verifies the digest.
pub fn blobWriterSink(writer: *cas.BlobWriter) body_sink.Writer {
    return .{ .ctx = writer, .write_all = writeToBlobWriter };
}

fn writeToBlobWriter(ctx: *anyopaque, io: std.Io, allocator: std.mem.Allocator, bytes: []const u8) anyerror!void {
    _ = io;
    _ = allocator;
    const writer: *cas.BlobWriter = @ptrCast(@alignCast(ctx));
    try writer.writeAll(bytes);
}

/// The fields of an Operation a relay needs, borrowed from `bytes`.
pub const OperationHeader = struct {
    name: []const u8,
    done: bool,
};

pub fn decodeOperationHeader(bytes: []const u8) !OperationHeader {
    var reader = protobuf.Reader.init(bytes);
    const operation = try reapi.Operation.decode(&reader);
    return .{ .name = operation.name, .done = operation.done };
}

test "RecentMisses answers one lookup per recorded miss within the TTL" {
    const io = std.testing.io;
    var misses: RecentMisses = .{};
    const a = cas.Digest.fromBytes("a");
    const b = cas.Digest.fromBytes("b");

    try std.testing.expect(!misses.takeAt(io, a, 0));
    misses.recordAt(io, a, 100);
    try std.testing.expect(!misses.takeAt(io, b, 100));
    try std.testing.expect(misses.takeAt(io, a, 100 + RecentMisses.ttl_ns));
    // Used up: the next lookup goes to the upstream again.
    try std.testing.expect(!misses.takeAt(io, a, 200));

    misses.recordAt(io, a, 100);
    try std.testing.expect(!misses.takeAt(io, a, 101 + RecentMisses.ttl_ns));
    try std.testing.expect(!misses.takeAt(io, a, 102));
}

test "Availability backs off exponentially and recovers on success" {
    var availability = Availability{ .backoff = .{ .initial_ns = 100, .max_ns = 350 } };
    try std.testing.expect(availability.isOnlineAt(0));

    availability.recordFailure(1000);
    try std.testing.expectEqual(Availability.State{ .offline = .{ .retry_in_ns = 100, .consecutive_failures = 1 } }, availability.stateAt(1000));
    try std.testing.expect(!availability.isOnlineAt(1099));
    try std.testing.expect(availability.isOnlineAt(1100));

    // In-flight calls failing while already offline do not extend the window.
    availability.recordFailure(1050);
    try std.testing.expect(availability.isOnlineAt(1100));

    availability.recordFailure(1100);
    try std.testing.expect(!availability.isOnlineAt(1299));
    try std.testing.expect(availability.isOnlineAt(1300));
    availability.recordFailure(1300);
    try std.testing.expect(availability.isOnlineAt(1700));
    availability.recordFailure(1700);
    // Capped at max_ns.
    try std.testing.expect(availability.isOnlineAt(2050));
    try std.testing.expectEqual(@as(u32, 4), availability.consecutive_failures.load(.acquire));

    availability.recordFailure(2050);
    availability.recordSuccess();
    try std.testing.expect(availability.isOnlineAt(2050));
    availability.recordFailure(2050);
    try std.testing.expect(availability.isOnlineAt(2150));
}

test "Availability.markOffline forces a window" {
    var availability = Availability{};
    availability.markOffline(10, 5);
    try std.testing.expect(!availability.isOnlineAt(14));
    try std.testing.expect(availability.isOnlineAt(15));
}

test "cloneContext copies every forwarded header" {
    var source = grpc_call.RequestContext{};
    defer source.deinit(std.testing.allocator);
    try source.capture(std.testing.allocator, grpc_call.authorization_header, "Bearer t");
    try source.capture(std.testing.allocator, grpc_call.request_metadata_header, "CgQ");

    var copy = try cloneContext(std.testing.allocator, &source);
    defer copy.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("Bearer t", copy.authorization.?);
    try std.testing.expectEqualStrings("CgQ", copy.request_metadata_bin.?);
    try std.testing.expect(copy.buildbuddy_api_key == null);
    try std.testing.expect(copy.authorization.?.ptr != source.authorization.?.ptr);
}

test "decodeOperationHeader reads name and done" {
    const bytes = try protobuf.encodeAlloc(std.testing.allocator, reapi.Operation{ .name = "operations/x", .done = true });
    defer std.testing.allocator.free(bytes);
    const header = try decodeOperationHeader(bytes);
    try std.testing.expectEqualStrings("operations/x", header.name);
    try std.testing.expect(header.done);
}
