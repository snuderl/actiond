const std = @import("std");
const action_cache = @import("action_cache.zig");
const action_cache_service = @import("action_cache_service.zig");
const action_executor = @import("action_executor.zig");
const action_runner = @import("action_runner.zig");
const blob_fetch = @import("blob_fetch.zig");
const cas = @import("cas.zig");
const cas_eviction = @import("cas_eviction.zig");
const grpc_call = @import("grpc_call.zig");
const input_prefetch = @import("input_prefetch.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");
const scheduler = @import("scheduler.zig");
const upstream = @import("upstream.zig");

pub const Error = error{
    MissingActionDigest,
};

var next_work_id = std.atomic.Value(u64).init(0);

/// Process-wide Execute counters for the guest stats control method: how
/// many Executes were answered from the ActionCache (local, or the upstream
/// read-through), and how many actions started running (whatever the
/// result).
var stat_cache_hits = std.atomic.Value(u64).init(0);
var stat_runs = std.atomic.Value(u64).init(0);

pub fn appendStats(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8)) !void {
    try out.print(allocator, "execution_cache_hits {d}\nexecution_runs {d}\n", .{
        stat_cache_hits.load(.monotonic),
        stat_runs.load(.monotonic),
    });
}

pub const CompletedOperation = struct {
    operation: reapi.Operation,
    operation_name: []u8,
    response_value: []const u8,

    pub fn deinit(self: *CompletedOperation, allocator: std.mem.Allocator) void {
        allocator.free(self.operation_name);
        allocator.free(self.response_value);
        self.* = undefined;
    }
};

/// What an Execute needs from the server. `upstream` and `scheduler` are
/// null until hybrid execution lands; Execute ignores them today.
pub const Executor = struct {
    blob_store: cas.Store,
    result_store: ?action_cache.Store,
    work_root: std.Io.Dir,
    options: action_executor.ExecuteOptions = .{},
    upstream: ?*upstream.Upstream = null,
    scheduler: ?*scheduler.Scheduler = null,
    /// With `upstream`: pre-fetch inputs before a local Execute (task 2.5).
    blob_fetcher: ?*blob_fetch.Fetcher = null,
    input_memo: ?*input_prefetch.Memo = null,
};

/// The Execute RPC entry point. `ctx` carries the request's forwarding
/// headers; `cancellation` is the stream's cancellation token.
pub fn executeOperation(
    io: std.Io,
    allocator: std.mem.Allocator,
    executor: Executor,
    ctx: *const grpc_call.RequestContext,
    request: reapi.ExecuteRequest,
    cancellation: ?*const std.atomic.Value(bool),
) !CompletedOperation {
    var options = executor.options;
    if (cancellation) |token| options.cancellation = token;
    // Keeps the Action, its Command and input tree from being evicted until
    // the run is over: before any presence check, so a check that passes
    // stays true (cas_eviction's pin-then-check protocol).
    var pin = try pinAction(io, executor.blob_store.tracker, request);
    defer pin.release(io);
    if (executor.upstream) |up| {
        const origin: blob_fetch.Origin = .{
            .upstream = up,
            .ctx = ctx,
            .instance_name = request.instance_name,
            .cancellation = cancellation,
        };
        return executeWithUpstream(io, allocator, executor, origin, request, options);
    }
    if (executor.blob_fetcher) |fetcher| {
        // Inputs Bazel saw as present may have been evicted since: report
        // them MISSING so it uploads them again, instead of failing the run.
        if (try cachedOperation(io, allocator, executor.result_store, request)) |operation| return operation;
        if (try prefetchInputs(io, allocator, fetcher, executor.input_memo, null, request)) |operation| return operation;
        var local_request = request;
        local_request.skip_cache_lookup = true;
        return execute(io, allocator, executor.blob_store, executor.result_store, executor.work_root, local_request, options);
    }
    return execute(io, allocator, executor.blob_store, executor.result_store, executor.work_root, request, options);
}

/// An eviction pin on `request`'s action, or `Pin.none` without a tracker
/// or a well-formed action digest (Execute reports the latter).
pub fn pinAction(io: std.Io, tracker: ?*cas_eviction.Tracker, request: reapi.ExecuteRequest) !cas_eviction.Pin {
    const value = request.action_digest orelse return .none;
    const action_digest = cas.Digest.fromReapi(value) catch return .none;
    return cas_eviction.acquire(tracker, io, .action, action_digest);
}

/// The cached operation for `request` from the local ActionCache, or null
/// when the action has to run.
fn cachedOperation(
    io: std.Io,
    allocator: std.mem.Allocator,
    result_store: ?action_cache.Store,
    request: reapi.ExecuteRequest,
) !?CompletedOperation {
    if (request.skip_cache_lookup) return null;
    const action_digest = try cas.Digest.fromReapi(request.action_digest orelse return error.MissingActionDigest);
    var entry = (try lookupActionResult(io, allocator, result_store, action_digest)) orelse return null;
    defer entry.deinit(allocator);
    if (entry.result.exit_code != 0) return null;
    _ = stat_cache_hits.fetchAdd(1, .monotonic);
    return try completedOperation(allocator, action_digest, entry.result, true);
}

/// Execute with the upstream cache in front of the local executor (hybrid
/// task 2.1): the ActionCache check covers the upstream too, and a hit is
/// relayed with its raw ActionResult bytes.
fn executeWithUpstream(
    io: std.Io,
    allocator: std.mem.Allocator,
    executor: Executor,
    origin: blob_fetch.Origin,
    request: reapi.ExecuteRequest,
    options: action_executor.ExecuteOptions,
) !CompletedOperation {
    if (try cachedOperationWithUpstream(io, allocator, executor, origin, request)) |operation| return operation;
    // Before the action is loaded, and so before the executor or the
    // persistent-worker paths read anything from the store.
    if (executor.blob_fetcher) |fetcher| {
        if (try prefetchInputs(io, allocator, fetcher, executor.input_memo, origin, request)) |operation| return operation;
    }

    // The cache was checked above.
    var local_request = request;
    local_request.skip_cache_lookup = true;
    return execute(io, allocator, executor.blob_store, executor.result_store, executor.work_root, local_request, options);
}

/// Pulls the action's inputs from the upstream into the local CAS (hybrid
/// task 2.5); without an `origin` only checks they are local. Returns the
/// operation to send instead of running the action when inputs are missing
/// on both sides (FAILED_PRECONDITION with MISSING violations, so Bazel
/// uploads them and retries) or the request was cancelled; null when
/// everything is local.
fn prefetchInputs(
    io: std.Io,
    allocator: std.mem.Allocator,
    fetcher: *blob_fetch.Fetcher,
    memo: ?*input_prefetch.Memo,
    origin: ?blob_fetch.Origin,
    request: reapi.ExecuteRequest,
) !?CompletedOperation {
    const action_digest = try cas.Digest.fromReapi(request.action_digest orelse return error.MissingActionDigest);
    var outcome = input_prefetch.ensureLocal(io, allocator, fetcher, memo, origin, action_digest) catch |err| switch (err) {
        error.ExecutionCancelled => return try completedFailedOperation(allocator, action_digest, executionFailureStatus(err).?),
        else => return err,
    };
    defer outcome.deinit(allocator);
    const missing = switch (outcome) {
        .complete => return null,
        .missing => |digests| digests,
    };
    return try missingInputsOperation(allocator, action_digest, missing);
}

/// The done operation for inputs missing on both sides: FAILED_PRECONDITION
/// with PreconditionFailure MISSING violations.
pub fn missingInputsOperation(
    allocator: std.mem.Allocator,
    action_digest: cas.Digest,
    missing: []const cas.Digest,
) !CompletedOperation {
    const detail = try input_prefetch.missingBlobsDetail(allocator, missing);
    defer allocator.free(detail.value);
    return try completedFailedOperation(allocator, action_digest, .{
        .code = .failed_precondition,
        .message = "action inputs are missing from the CAS",
        .details = &.{detail},
    });
}

/// The done operation for an action whose program could not be started
/// (`error.ActionExecutableUnavailable`): an uncached ExecuteResponse whose
/// status is `failure.toStatus` (FAILED_PRECONDITION with the
/// ACTION_EXECUTABLE_UNAVAILABLE ErrorInfo).
pub fn executableUnavailableOperation(
    allocator: std.mem.Allocator,
    action_digest: cas.Digest,
    failure: *const action_runner.ExecFailure,
) !CompletedOperation {
    var owned_status = try failure.toStatus(allocator);
    defer owned_status.deinit(allocator);
    return try completedFailedOperation(allocator, action_digest, owned_status.status());
}

/// The cached operation for `request` from the local or upstream
/// ActionCache, or null when the action has to run.
fn cachedOperationWithUpstream(
    io: std.Io,
    allocator: std.mem.Allocator,
    executor: Executor,
    origin: blob_fetch.Origin,
    request: reapi.ExecuteRequest,
) !?CompletedOperation {
    if (request.skip_cache_lookup) return null;
    const action_digest = try cas.Digest.fromReapi(request.action_digest orelse return error.MissingActionDigest);
    var entry = (try action_cache_service.lookupUnion(io, allocator, executor.result_store, origin, action_digest, .execute)) orelse return null;
    defer entry.deinit(allocator);
    // As on the local-only path, only successful results are reused.
    if (entry.result.exit_code != 0) return null;
    _ = stat_cache_hits.fetchAdd(1, .monotonic);
    return try completedCachedOperationRaw(allocator, action_digest, entry.bytes);
}

/// The ActionCache entry for `action_digest`, or null when there is no store
/// or no servable entry (`action_cache.Store.lookup`: one whose blobs were
/// evicted is a miss). Does not filter by exit code. The caller frees the
/// entry.
pub fn lookupActionResult(
    io: std.Io,
    allocator: std.mem.Allocator,
    result_store: ?action_cache.Store,
    action_digest: cas.Digest,
) !?action_cache.Entry {
    const store = result_store orelse return null;
    return store.lookup(io, allocator, action_digest, null);
}

pub fn execute(
    io: std.Io,
    allocator: std.mem.Allocator,
    blob_store: cas.Store,
    result_store: ?action_cache.Store,
    work_root: std.Io.Dir,
    request: reapi.ExecuteRequest,
    options: action_executor.ExecuteOptions,
) !CompletedOperation {
    const action_digest = try cas.Digest.fromReapi(request.action_digest orelse return error.MissingActionDigest);
    var action_hash: [64]u8 = undefined;
    const action_hex = action_digest.formatHex(&action_hash);

    if (!request.skip_cache_lookup) {
        if (try lookupActionResult(io, allocator, result_store, action_digest)) |cached| {
            var entry = cached;
            defer entry.deinit(allocator);
            if (entry.result.exit_code == 0) {
                _ = stat_cache_hits.fetchAdd(1, .monotonic);
                return try completedOperation(allocator, action_digest, entry.result, true);
            }
        }
    }

    var loaded_action = action_executor.loadAction(io, allocator, blob_store, action_digest) catch |err| {
        std.log.err("execute {s}/{d}: failed reading action: {s}", .{
            action_hex,
            action_digest.size_bytes,
            @errorName(err),
        });
        return err;
    };
    defer loaded_action.deinit(allocator);
    const do_not_cache = loaded_action.action.do_not_cache;
    const work_path = try executionWorkKey(allocator, action_digest);
    defer allocator.free(work_path);
    var work_dir = try work_root.createDirPathOpen(io, work_path, .{});
    defer work_root.deleteTree(io, work_path) catch |err| {
        std.log.warn("failed to remove action work directory {s}: {s}", .{ work_path, @errorName(err) });
    };
    defer work_dir.close(io);

    _ = stat_runs.fetchAdd(1, .monotonic);
    var exec_failure: action_runner.ExecFailure = .{};
    var run_options = options;
    run_options.exec_failure = &exec_failure;
    var outcome = action_executor.executeDecodedActionWithOptions(io, allocator, blob_store, work_dir, action_digest, loaded_action.action, run_options) catch |err| {
        std.log.err("execute {s}/{d}: action execution setup failed: {s}", .{
            action_hex,
            action_digest.size_bytes,
            @errorName(err),
        });
        if (err == error.ActionExecutableUnavailable) {
            // Nothing ran, so this is never cached; a scheduler may retry it elsewhere.
            const message = try exec_failure.message(allocator);
            defer allocator.free(message);
            std.log.err("execute {s}/{d}: {s}", .{ action_hex, action_digest.size_bytes, message });
            return try executableUnavailableOperation(allocator, action_digest, &exec_failure);
        }
        if (executionFailureStatus(err)) |status| {
            return try completedFailedOperation(allocator, action_digest, status);
        }
        return err;
    };
    defer outcome.deinit(allocator);
    if (!statusOk(outcome.status)) {
        std.log.err("execute {s}/{d}: non-zero result status={any} stderr={s}", .{
            action_hex,
            action_digest.size_bytes,
            outcome.status,
            truncateForLog(outcome.stderr),
        });
    }

    var result = try action_executor.actionResultFromOutcomeOwned(allocator, outcome);
    defer result.deinit(allocator);
    return try publishOperation(
        io,
        allocator,
        result_store,
        action_digest,
        result.result,
        do_not_cache,
        options,
    );
}

fn publishOperation(
    io: std.Io,
    allocator: std.mem.Allocator,
    result_store: ?action_cache.Store,
    action_digest: cas.Digest,
    result: reapi.ActionResult,
    do_not_cache: bool,
    options: action_executor.ExecuteOptions,
) !CompletedOperation {
    if (!do_not_cache and result.exit_code == 0) {
        if (result_store) |store| {
            if (executionCancelled(options)) {
                return try completedFailedOperation(
                    allocator,
                    action_digest,
                    executionFailureStatus(error.ExecutionCancelled).?,
                );
            }
            try store.put(io, allocator, action_digest, result);
            // ActionCache.put publishes the ActionResult and cannot be revoked.
            return try completedOperation(allocator, action_digest, result, false);
        }
    }

    if (executionCancelled(options)) {
        return try completedFailedOperation(
            allocator,
            action_digest,
            executionFailureStatus(error.ExecutionCancelled).?,
        );
    }
    return try completedOperation(allocator, action_digest, result, false);
}

fn executionCancelled(options: action_executor.ExecuteOptions) bool {
    const cancellation = options.cancellation orelse return false;
    return cancellation.load(.acquire);
}

fn truncateForLog(bytes: []const u8) []const u8 {
    return bytes[0..@min(bytes.len, 512)];
}

fn statusOk(status: @import("action_runner.zig").Status) bool {
    return switch (status) {
        .exited => |code| code == 0,
        .signaled, .stopped, .unknown => false,
    };
}

fn completedOperation(
    allocator: std.mem.Allocator,
    action_digest: cas.Digest,
    result: reapi.ActionResult,
    cached_result: bool,
) !CompletedOperation {
    return completedOperationWithStatus(allocator, action_digest, result, cached_result, .{});
}

/// A cached completed operation whose ExecuteResponse embeds `result_bytes`
/// (an encoded ActionResult) unchanged.
fn completedCachedOperationRaw(
    allocator: std.mem.Allocator,
    action_digest: cas.Digest,
    result_bytes: []const u8,
) !CompletedOperation {
    const operation_name = try operationKey(allocator, "operations", action_digest);
    errdefer allocator.free(operation_name);

    var writer = protobuf.Writer.init(allocator);
    errdefer writer.deinit();
    try writer.writeBytesField(1, result_bytes);
    try (reapi.ExecuteResponse{ .cached_result = true, .status = .{} }).encode(&writer);
    const response_value = try writer.bytes.toOwnedSlice(allocator);

    return .{
        .operation = .{
            .name = operation_name,
            .done = true,
            .response = .{ .type_url = reapi.execute_response_type_url, .value = response_value },
        },
        .operation_name = operation_name,
        .response_value = response_value,
    };
}

fn completedFailedOperation(
    allocator: std.mem.Allocator,
    action_digest: cas.Digest,
    status: reapi.Status,
) !CompletedOperation {
    return completedOperationWithStatus(allocator, action_digest, null, false, status);
}

fn completedOperationWithStatus(
    allocator: std.mem.Allocator,
    action_digest: cas.Digest,
    result: ?reapi.ActionResult,
    cached_result: bool,
    status: reapi.Status,
) !CompletedOperation {
    const operation_name = try operationKey(allocator, "operations", action_digest);
    errdefer allocator.free(operation_name);

    const execute_response = reapi.ExecuteResponse{
        .result = result,
        .cached_result = cached_result,
        .status = status,
    };
    const packed_response = try execute_response.toAny(allocator);
    errdefer allocator.free(packed_response.value);

    return .{
        .operation = .{
            .name = operation_name,
            .done = true,
            .response = packed_response,
        },
        .operation_name = operation_name,
        .response_value = packed_response.value,
    };
}

fn executionFailureStatus(err: anyerror) ?reapi.Status {
    return switch (err) {
        error.ExecutionDeadlineExceeded => .{
            .code = .deadline_exceeded,
            .message = "action execution exceeded its timeout",
        },
        error.ExecutionCancelled => .{
            .code = .cancelled,
            .message = "action execution was cancelled",
        },
        error.SandboxSetupFailed => .{
            .code = .internal,
            .message = "action sandbox setup failed",
        },
        error.UnsupportedOsFamily => .{
            .code = .failed_precondition,
            .message = "actiond only executes Linux actions; the action platform requested a different OSFamily",
        },
        else => null,
    };
}

fn operationKey(
    allocator: std.mem.Allocator,
    prefix: []const u8,
    digest: cas.Digest,
) ![]u8 {
    var hash: [64]u8 = undefined;
    return try std.fmt.allocPrint(
        allocator,
        "{s}/{s}-{d}",
        .{ prefix, digest.formatHex(&hash), digest.size_bytes },
    );
}

fn executionWorkKey(
    allocator: std.mem.Allocator,
    digest: cas.Digest,
) ![]u8 {
    const id = next_work_id.fetchAdd(1, .monotonic);
    var hash: [64]u8 = undefined;
    return try std.fmt.allocPrint(
        allocator,
        "exec/{s}-{d}-{d}",
        .{ digest.formatHex(&hash), digest.size_bytes, id },
    );
}

test "execution work keys are unique for repeated action digests" {
    const digest = cas.Digest.fromBytes("same action");
    const first = try executionWorkKey(std.testing.allocator, digest);
    defer std.testing.allocator.free(first);
    const second = try executionWorkKey(std.testing.allocator, digest);
    defer std.testing.allocator.free(second);

    try std.testing.expect(!std.mem.eql(u8, first, second));
    try std.testing.expect(std.mem.startsWith(u8, first, "exec/"));
    try std.testing.expect(std.mem.startsWith(u8, second, "exec/"));
}

test "execute returns cached completed operation without running an action" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var cas_dir = try tmp.dir.createDirPathOpen(std.testing.io, "cas", .{});
    defer cas_dir.close(std.testing.io);
    var ac_dir = try tmp.dir.createDirPathOpen(std.testing.io, "ac", .{});
    defer ac_dir.close(std.testing.io);
    var work_dir = try tmp.dir.createDirPathOpen(std.testing.io, "work", .{});
    defer work_dir.close(std.testing.io);

    const blob_store = cas.Store.init(cas_dir);
    const result_store = action_cache.Store.init(ac_dir);
    const action_digest = cas.Digest.fromBytes("cached action");
    try result_store.put(std.testing.io, std.testing.allocator, action_digest, .{
        .exit_code = 0,
    });

    var action_hash: [64]u8 = undefined;
    const hits_before = stat_cache_hits.load(.monotonic);
    const runs_before = stat_runs.load(.monotonic);
    var operation = try execute(std.testing.io, std.testing.allocator, blob_store, result_store, work_dir, .{
        .action_digest = action_digest.toReapi(&action_hash),
    }, .{});
    defer operation.deinit(std.testing.allocator);
    try std.testing.expectEqual(hits_before + 1, stat_cache_hits.load(.monotonic));
    try std.testing.expectEqual(runs_before, stat_runs.load(.monotonic));

    try std.testing.expect(operation.operation.done);
    try std.testing.expect(operation.operation.response != null);
    try std.testing.expectEqualStrings(reapi.execute_response_type_url, operation.operation.response.?.type_url);

    var response_reader = protobuf.Reader.init(operation.operation.response.?.value);
    const response = try reapi.ExecuteResponse.decode(&response_reader);
    try std.testing.expect(response.cached_result);
    try std.testing.expectEqual(@as(i32, 0), response.result.?.exit_code);
}

test "lookupActionResult returns stored entries of any exit code and null on a miss" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = action_cache.Store.init(tmp.dir);
    const failed_digest = cas.Digest.fromBytes("failed cached action");
    try store.put(std.testing.io, std.testing.allocator, failed_digest, .{ .exit_code = 3 });

    var entry = (try lookupActionResult(std.testing.io, std.testing.allocator, store, failed_digest)).?;
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(i32, 3), entry.result.exit_code);

    const missing_digest = cas.Digest.fromBytes("missing cached action");
    try std.testing.expect((try lookupActionResult(std.testing.io, std.testing.allocator, store, missing_digest)) == null);
    try std.testing.expect((try lookupActionResult(std.testing.io, std.testing.allocator, null, failed_digest)) == null);
}

test "execution infrastructure failures become uncached completed operations" {
    const digest = cas.Digest.fromBytes("failed action");
    const cases = [_]struct { err: anyerror, code: reapi.StatusCode }{
        .{ .err = error.ExecutionDeadlineExceeded, .code = .deadline_exceeded },
        .{ .err = error.ExecutionCancelled, .code = .cancelled },
        .{ .err = error.SandboxSetupFailed, .code = .internal },
        .{ .err = error.UnsupportedOsFamily, .code = .failed_precondition },
    };

    for (cases) |case| {
        const status = executionFailureStatus(case.err).?;
        try std.testing.expectEqual(case.code, status.code);

        var operation = try completedFailedOperation(std.testing.allocator, digest, status);
        defer operation.deinit(std.testing.allocator);
        try std.testing.expect(operation.operation.done);

        var reader = protobuf.Reader.init(operation.operation.response.?.value);
        const response = try reapi.ExecuteResponse.decode(&reader);
        try std.testing.expectEqual(case.code, response.status.?.code);
        try std.testing.expect(response.result == null);
        try std.testing.expect(!response.cached_result);
    }

    try std.testing.expect(executionFailureStatus(error.OutOfMemory) == null);
}

test "cancelled action results are not written to the ActionCache" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = action_cache.Store.init(tmp.dir);
    const digest = cas.Digest.fromBytes("cancelled action result");
    var cancellation = std.atomic.Value(bool).init(true);
    var operation = try publishOperation(
        std.testing.io,
        std.testing.allocator,
        store,
        digest,
        .{ .exit_code = 0 },
        false,
        .{ .cancellation = &cancellation },
    );
    defer operation.deinit(std.testing.allocator);

    var reader = protobuf.Reader.init(operation.operation.response.?.value);
    const response = try reapi.ExecuteResponse.decode(&reader);
    try std.testing.expectEqual(reapi.StatusCode.cancelled, response.status.?.code);
    try std.testing.expect(response.result == null);
    try std.testing.expect(!response.cached_result);
    try std.testing.expectError(
        error.FileNotFound,
        store.get(std.testing.io, std.testing.allocator, digest),
    );
}

test "failed action results are returned without entering the ActionCache" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = action_cache.Store.init(tmp.dir);
    for ([_]i32{ 1, 127, 137 }) |exit_code| {
        const digest = cas.Digest.fromBytes("failed action result");
        var operation = try publishOperation(
            std.testing.io,
            std.testing.allocator,
            store,
            digest,
            .{ .exit_code = exit_code },
            false,
            .{},
        );
        defer operation.deinit(std.testing.allocator);
        var reader = protobuf.Reader.init(operation.operation.response.?.value);
        const response = try reapi.ExecuteResponse.decode(&reader);
        try std.testing.expectEqual(exit_code, response.result.?.exit_code);
        try std.testing.expect(!response.cached_result);
        try std.testing.expectError(error.FileNotFound, store.get(std.testing.io, std.testing.allocator, digest));
    }
}

const fake_upstream = @import("fake_upstream.zig");

const UpstreamExecuteEnv = struct {
    tmp: std.testing.TmpDir,
    cas_dir: std.Io.Dir,
    ac_dir: std.Io.Dir,
    work_dir: std.Io.Dir,
    fake: fake_upstream.FakeUpstream,
    up: upstream.Upstream,

    fn init(self: *UpstreamExecuteEnv) !void {
        const io = std.testing.io;
        self.tmp = std.testing.tmpDir(.{});
        self.cas_dir = try self.tmp.dir.createDirPathOpen(io, "cas", .{});
        self.ac_dir = try self.tmp.dir.createDirPathOpen(io, "ac", .{});
        self.work_dir = try self.tmp.dir.createDirPathOpen(io, "work", .{});
        self.fake = fake_upstream.FakeUpstream.init(std.testing.allocator);
        self.fake.availability.backoff = .{ .initial_ns = std.time.ns_per_s * 3600, .max_ns = std.time.ns_per_s * 3600 };
        self.up = self.fake.interface();
    }

    fn deinit(self: *UpstreamExecuteEnv) void {
        const io = std.testing.io;
        self.fake.deinit();
        self.work_dir.close(io);
        self.ac_dir.close(io);
        self.cas_dir.close(io);
        self.tmp.cleanup();
    }

    fn executor(self: *UpstreamExecuteEnv) Executor {
        return .{
            .blob_store = cas.Store.init(self.cas_dir),
            .result_store = action_cache.Store.init(self.ac_dir),
            .work_root = self.work_dir,
            .upstream = &self.up,
        };
    }

    fn putUpstreamResult(self: *UpstreamExecuteEnv, action_digest: cas.Digest, exit_code: i32) ![]u8 {
        var hash: [64]u8 = undefined;
        const encoded = try reapi.encodeAlloc(std.testing.allocator, reapi.ActionResult{ .exit_code = exit_code });
        defer std.testing.allocator.free(encoded);
        // Unknown field 99 must survive the relay.
        const raw = try std.mem.concat(std.testing.allocator, u8, &.{ encoded, &.{ 0x98, 0x06, 0x01 } });
        errdefer std.testing.allocator.free(raw);
        try self.fake.putActionResult(std.testing.io, action_digest.toReapi(&hash), raw);
        return raw;
    }
};

/// The raw `result` field of an encoded ExecuteResponse.
fn executeResponseResultBytes(response: []const u8) !?[]const u8 {
    var reader = protobuf.Reader.init(response);
    while (try reader.next()) |tag| {
        if (tag.field_number == 1) return try reader.readBytes();
        try reader.skipField(tag.wire_type);
    }
    return null;
}

test "Execute with an upstream relays an upstream cache hit with its raw bytes" {
    var env: UpstreamExecuteEnv = undefined;
    try env.init();
    defer env.deinit();
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const ctx = grpc_call.RequestContext{};

    const action_digest = cas.Digest.fromBytes("upstream cached action");
    const raw = try env.putUpstreamResult(action_digest, 0);
    defer allocator.free(raw);

    var action_hash: [64]u8 = undefined;
    var operation = try executeOperation(io, allocator, env.executor(), &ctx, .{
        .action_digest = action_digest.toReapi(&action_hash),
    }, null);
    defer operation.deinit(allocator);

    try std.testing.expect(operation.operation.done);
    try std.testing.expectEqualSlices(u8, raw, (try executeResponseResultBytes(operation.response_value)).?);
    var reader = protobuf.Reader.init(operation.response_value);
    const response = try reapi.ExecuteResponse.decode(&reader);
    try std.testing.expect(response.cached_result);
    try std.testing.expectEqual(reapi.StatusCode.ok, response.status.?.code);

    // Recorded locally: the next Execute does not ask upstream and still
    // relays the same bytes.
    var again = try executeOperation(io, allocator, env.executor(), &ctx, .{
        .action_digest = action_digest.toReapi(&action_hash),
    }, null);
    defer again.deinit(allocator);
    try std.testing.expectEqualSlices(u8, raw, (try executeResponseResultBytes(again.response_value)).?);
    try std.testing.expectEqual(@as(u32, 1), env.fake.callCount(.get_action_result));
}

test "Execute with an upstream does not reuse failed results and treats upstream failures as misses" {
    var env: UpstreamExecuteEnv = undefined;
    try env.init();
    defer env.deinit();
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const ctx = grpc_call.RequestContext{};
    const origin = blob_fetch.Origin{ .upstream = &env.up, .ctx = &ctx };
    var action_hash: [64]u8 = undefined;

    // A failed upstream result is not reused: the action has to run.
    const failed_digest = cas.Digest.fromBytes("failed upstream action");
    const raw = try env.putUpstreamResult(failed_digest, 1);
    defer allocator.free(raw);
    try std.testing.expect((try cachedOperationWithUpstream(io, allocator, env.executor(), origin, .{
        .action_digest = failed_digest.toReapi(&action_hash),
    })) == null);
    try std.testing.expectEqual(@as(u32, 1), env.fake.callCount(.get_action_result));

    // skip_cache_lookup skips the upstream too.
    try std.testing.expect((try cachedOperationWithUpstream(io, allocator, env.executor(), origin, .{
        .action_digest = failed_digest.toReapi(&action_hash),
        .skip_cache_lookup = true,
    })) == null);
    try std.testing.expectEqual(@as(u32, 1), env.fake.callCount(.get_action_result));

    // Upstream errors and an offline upstream are misses, not failed requests.
    const other_digest = cas.Digest.fromBytes("other action");
    env.fake.injectFailure(io, .get_action_result, .{ .status = .{ .code = .unavailable } }, 1);
    try std.testing.expect((try cachedOperationWithUpstream(io, allocator, env.executor(), origin, .{
        .action_digest = other_digest.toReapi(&action_hash),
    })) == null);
    env.fake.setTransportDown(true);
    try std.testing.expect((try cachedOperationWithUpstream(io, allocator, env.executor(), origin, .{
        .action_digest = other_digest.toReapi(&action_hash),
    })) == null);
    try std.testing.expect(!env.up.isOnline(io));
    try std.testing.expect((try cachedOperationWithUpstream(io, allocator, env.executor(), origin, .{
        .action_digest = other_digest.toReapi(&action_hash),
    })) == null);
}

test "Execute with an upstream serves local hits without asking upstream" {
    var env: UpstreamExecuteEnv = undefined;
    try env.init();
    defer env.deinit();
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const ctx = grpc_call.RequestContext{};

    const action_digest = cas.Digest.fromBytes("local cached action");
    try env.executor().result_store.?.put(io, allocator, action_digest, .{ .exit_code = 0 });
    var action_hash: [64]u8 = undefined;
    var operation = try executeOperation(io, allocator, env.executor(), &ctx, .{
        .action_digest = action_digest.toReapi(&action_hash),
    }, null);
    defer operation.deinit(allocator);
    var reader = protobuf.Reader.init(operation.response_value);
    try std.testing.expect((try reapi.ExecuteResponse.decode(&reader)).cached_result);
    try std.testing.expectEqual(@as(u32, 0), env.fake.callCount(.get_action_result));
}

test "Execute with an upstream fails with FAILED_PRECONDITION and MISSING details for inputs missing on both sides" {
    var env: UpstreamExecuteEnv = undefined;
    try env.init();
    defer env.deinit();
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const ctx = grpc_call.RequestContext{};
    var fetcher = blob_fetch.Fetcher.init(allocator, cas.Store.init(env.cas_dir), null, .{});
    defer fetcher.deinit(io);
    var executor = env.executor();
    executor.blob_fetcher = &fetcher;

    // The Action and Command exist upstream; the input root nowhere.
    var hashes: [3][64]u8 = undefined;
    const command_bytes = try reapi.encodeAlloc(allocator, reapi.Command{ .arguments = &.{"/bin/true"} });
    defer allocator.free(command_bytes);
    const command = try env.fake.putBlob(io, command_bytes, &hashes[0]);
    const missing_root = cas.Digest.fromBytes("missing input root");
    const action_bytes = try reapi.encodeAlloc(allocator, reapi.Action{
        .command_digest = command,
        .input_root_digest = missing_root.toReapi(&hashes[1]),
    });
    defer allocator.free(action_bytes);
    const action = try env.fake.putBlob(io, action_bytes, &hashes[2]);

    var operation = try executeOperation(io, allocator, executor, &ctx, .{ .action_digest = action }, null);
    defer operation.deinit(allocator);
    var reader = protobuf.Reader.init(operation.response_value);
    const response = try reapi.ExecuteResponse.decode(&reader);
    try std.testing.expectEqual(reapi.StatusCode.failed_precondition, response.status.?.code);
    try std.testing.expect(response.result == null);
    try std.testing.expect(!response.cached_result);
    // The status carries a PreconditionFailure naming the missing blob.
    var root_hash: [64]u8 = undefined;
    const subject = try std.fmt.allocPrint(allocator, "blobs/{s}/{d}", .{ missing_root.formatHex(&root_hash), missing_root.size_bytes });
    defer allocator.free(subject);
    try std.testing.expect(std.mem.indexOf(u8, operation.response_value, subject) != null);
    try std.testing.expect(std.mem.indexOf(u8, operation.response_value, reapi.precondition_failure_type_url) != null);
    try std.testing.expect(std.mem.indexOf(u8, operation.response_value, reapi.PreconditionFailure.missing) != null);
    // The Action and Command were fetched into the local CAS.
    try std.testing.expect(try cas.Store.init(env.cas_dir).has(io, try cas.Digest.fromReapi(action)));
    try std.testing.expect(try cas.Store.init(env.cas_dir).has(io, try cas.Digest.fromReapi(command)));

    // A cancelled request stops the pre-fetch and reports CANCELLED.
    var cancelled = std.atomic.Value(bool).init(true);
    const other_action = cas.Digest.fromBytes("other action");
    var other_hash: [64]u8 = undefined;
    var cancelled_operation = try executeOperation(io, allocator, executor, &ctx, .{
        .action_digest = other_action.toReapi(&other_hash),
    }, &cancelled);
    defer cancelled_operation.deinit(allocator);
    var cancelled_reader = protobuf.Reader.init(cancelled_operation.response_value);
    try std.testing.expectEqual(reapi.StatusCode.cancelled, (try reapi.ExecuteResponse.decode(&cancelled_reader)).status.?.code);
}

test "Execute without an upstream reports evicted inputs as MISSING and releases its pin" {
    var env: UpstreamExecuteEnv = undefined;
    try env.init();
    defer env.deinit();
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const ctx = grpc_call.RequestContext{};
    var tracker = cas_eviction.Tracker.init(allocator);
    defer tracker.deinit();
    var executor = env.executor();
    executor.upstream = null;
    executor.blob_store.tracker = &tracker;
    var fetcher = blob_fetch.Fetcher.init(allocator, executor.blob_store, null, .{});
    defer fetcher.deinit(io);
    executor.blob_fetcher = &fetcher;

    // The Action and Command are local, the input root was evicted.
    var hashes: [2][64]u8 = undefined;
    const command_bytes = try reapi.encodeAlloc(allocator, reapi.Command{ .arguments = &.{"/bin/true"} });
    defer allocator.free(command_bytes);
    const command = try executor.blob_store.putBytes(io, command_bytes);
    const missing_root = cas.Digest.fromBytes("evicted input root");
    const action_bytes = try reapi.encodeAlloc(allocator, reapi.Action{
        .command_digest = command.toReapi(&hashes[0]),
        .input_root_digest = missing_root.toReapi(&hashes[1]),
    });
    defer allocator.free(action_bytes);
    const action = try executor.blob_store.putBytes(io, action_bytes);
    var action_hash: [64]u8 = undefined;

    const runs_before = stat_runs.load(.monotonic);
    var operation = try executeOperation(io, allocator, executor, &ctx, .{ .action_digest = action.toReapi(&action_hash) }, null);
    defer operation.deinit(allocator);
    var reader = protobuf.Reader.init(operation.response_value);
    const response = try reapi.ExecuteResponse.decode(&reader);
    try std.testing.expectEqual(reapi.StatusCode.failed_precondition, response.status.?.code);
    var root_hash: [64]u8 = undefined;
    const subject = try std.fmt.allocPrint(allocator, "blobs/{s}/{d}", .{ missing_root.formatHex(&root_hash), missing_root.size_bytes });
    defer allocator.free(subject);
    try std.testing.expect(std.mem.indexOf(u8, operation.response_value, subject) != null);
    try std.testing.expect(std.mem.indexOf(u8, operation.response_value, reapi.PreconditionFailure.missing) != null);
    try std.testing.expectEqual(runs_before, stat_runs.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), tracker.pins.heldCount());

    // A local cache hit is still served before the input check.
    try executor.result_store.?.put(io, allocator, action, .{ .exit_code = 0 });
    var hit = try executeOperation(io, allocator, executor, &ctx, .{ .action_digest = action.toReapi(&action_hash) }, null);
    defer hit.deinit(allocator);
    var hit_reader = protobuf.Reader.init(hit.response_value);
    try std.testing.expect((try reapi.ExecuteResponse.decode(&hit_reader)).cached_result);
}
