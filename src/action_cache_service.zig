const std = @import("std");
const action_cache = @import("action_cache.zig");
const blob_fetch = @import("blob_fetch.zig");
const cas = @import("cas.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");

pub const Error = error{
    MissingActionDigest,
    MissingActionResult,
};

pub fn updateActionResult(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: action_cache.Store,
    request: reapi.UpdateActionResultRequest,
) !reapi.ActionResult {
    const action_digest = try cas.Digest.fromReapi(request.action_digest orelse return error.MissingActionDigest);
    const result = request.action_result orelse return error.MissingActionResult;
    try store.put(io, allocator, action_digest, result);
    return result;
}

pub fn getActionResult(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: action_cache.Store,
    request: reapi.GetActionResultRequest,
) !action_cache.Entry {
    const action_digest = try cas.Digest.fromReapi(request.action_digest orelse return error.MissingActionDigest);
    return (try store.lookup(io, allocator, action_digest, null)) orelse error.FileNotFound;
}

/// An `action_cache.Store.RemoteCheck` that asks `origin`'s upstream.
fn remoteCheck(origin: *const blob_fetch.Origin) action_cache.Store.RemoteCheck {
    return .{ .ctx = origin, .find_missing = findMissingUpstream };
}

fn findMissingUpstream(
    ctx: *const anyopaque,
    io: std.Io,
    allocator: std.mem.Allocator,
    digests: []const cas.Digest,
    missing_out: []bool,
) anyerror!void {
    const origin: *const blob_fetch.Origin = @ptrCast(@alignCast(ctx));
    const hashes = try allocator.alloc([64]u8, digests.len);
    defer allocator.free(hashes);
    const values = try allocator.alloc(reapi.Digest, digests.len);
    defer allocator.free(values);
    for (digests, hashes, values) |digest, *hash, *value| value.* = digest.toReapi(hash);
    try origin.upstream.findMissingBlobs(io, allocator, origin.callOptions(), values, missing_out);
}

/// `getActionResult` over the union of the local store and `origin`'s
/// upstream. With a null `origin` it is exactly `getActionResult`. A miss on
/// both sides is `error.FileNotFound` (NOT_FOUND).
pub fn getActionResultUnion(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: action_cache.Store,
    origin: ?blob_fetch.Origin,
    request: reapi.GetActionResultRequest,
) !action_cache.Entry {
    if (origin == null) return getActionResult(io, allocator, store, request);
    const action_digest = try cas.Digest.fromReapi(request.action_digest orelse return error.MissingActionDigest);
    return (try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)) orelse error.FileNotFound;
}

/// Who asks `lookupUnion`. A GetActionResult miss upstream is remembered in
/// the upstream's `RecentMisses`; the cache check of the Execute that follows
/// it uses that answer instead of asking the upstream again.
pub const LookupCaller = enum { get_action_result, execute };

/// ActionCache lookup, local first, then upstream (hybrid task 2.1). An
/// upstream hit is stored locally with its raw bytes and returned with them
/// in `Entry.bytes`; callers relay those bytes instead of re-encoding
/// `Entry.result`, which drops fields this codebase does not model. The
/// upstream ActionCache is never written. An offline or failing upstream,
/// or bytes that do not decode, count as a miss. Returns null on a miss;
/// the caller frees the entry.
///
/// A local entry is served only while the blobs it names are present
/// (`action_cache.Store.lookup`); the ones not in the local CAS are checked
/// against the upstream, since upstream hits recorded locally name blobs
/// only the upstream holds.
pub fn lookupUnion(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: ?action_cache.Store,
    origin: ?blob_fetch.Origin,
    action_digest: cas.Digest,
    caller: LookupCaller,
) !?action_cache.Entry {
    if (store) |local| {
        const remote = if (origin) |*source| remoteCheck(source) else null;
        if (try local.lookup(io, allocator, action_digest, remote)) |entry| return entry;
    }

    const source = origin orelse return null;
    const recent_misses = source.upstream.recent_misses;
    if (caller == .execute) {
        if (recent_misses) |misses| {
            if (misses.take(io, action_digest)) return null;
        }
    }
    var hash: [64]u8 = undefined;
    const raw = source.upstream.getActionResult(io, allocator, source.callOptions(), .{
        .action_digest = action_digest.toReapi(&hash),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            if (err != error.ExecutionCancelled) {
                std.log.debug("upstream GetActionResult {s}/{d} failed: {s}", .{ &hash, action_digest.size_bytes, @errorName(err) });
            }
            return null;
        },
    } orelse {
        if (caller == .get_action_result) {
            if (recent_misses) |misses| misses.record(io, action_digest);
        }
        return null;
    };
    errdefer allocator.free(raw);

    var reader = protobuf.Reader.init(raw);
    const result = reapi.ActionResult.decodeOwned(allocator, &reader) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            std.log.warn("upstream ActionResult {s}/{d} does not decode: {s}", .{ &hash, action_digest.size_bytes, @errorName(err) });
            allocator.free(raw);
            return null;
        },
    };
    if (store) |local| {
        local.putEncoded(io, allocator, action_digest, raw) catch |err| {
            std.log.warn("upstream ActionResult {s}/{d} not stored locally: {s}", .{ &hash, action_digest.size_bytes, @errorName(err) });
        };
    }
    return .{ .bytes = raw, .result = result, .source = .upstream };
}

test "updateActionResult writes a result that getActionResult reads" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = action_cache.Store.init(tmp.dir);
    const action_digest = cas.Digest.fromBytes("action");
    const stdout_digest = cas.Digest.fromBytes("stdout");

    var action_hash: [64]u8 = undefined;
    var stdout_hash: [64]u8 = undefined;
    _ = try updateActionResult(std.testing.io, std.testing.allocator, store, .{
        .action_digest = action_digest.toReapi(&action_hash),
        .action_result = .{
            .exit_code = 9,
            .stdout_digest = stdout_digest.toReapi(&stdout_hash),
        },
    });

    var entry = try getActionResult(std.testing.io, std.testing.allocator, store, .{
        .action_digest = action_digest.toReapi(&action_hash),
    });
    defer entry.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(i32, 9), entry.result.exit_code);
    try std.testing.expect(entry.result.stdout_digest.?.eql(stdout_digest.toReapi(&stdout_hash)));
}

const fake_upstream = @import("fake_upstream.zig");
const grpc_call = @import("grpc_call.zig");
const upstream = @import("upstream.zig");

/// An encoded ActionResult with exit code `exit_code`, one output file and an
/// unknown field 99 that a decode/re-encode round trip would drop. Caller
/// frees.
fn rawActionResultForTest(allocator: std.mem.Allocator, exit_code: i32, output: cas.Digest) ![]u8 {
    var hash: [64]u8 = undefined;
    const encoded = try reapi.encodeAlloc(allocator, reapi.ActionResult{
        .exit_code = exit_code,
        .output_files = &.{.{ .path = "out/file", .digest = output.toReapi(&hash) }},
    });
    defer allocator.free(encoded);
    return std.mem.concat(allocator, u8, &.{ encoded, &.{ 0x98, 0x06, 0x01 } });
}

test "lookupUnion serves upstream hits with their raw bytes and records them locally" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = action_cache.Store.init(tmp.dir);
    var fake = fake_upstream.FakeUpstream.init(allocator);
    defer fake.deinit();
    var up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    const origin = blob_fetch.Origin{ .upstream = &up, .ctx = &ctx };

    const action_digest = cas.Digest.fromBytes("upstream action");
    const raw = try rawActionResultForTest(allocator, 0, cas.Digest.fromBytes("output"));
    defer allocator.free(raw);
    var hash: [64]u8 = undefined;
    try fake.putActionResult(io, action_digest.toReapi(&hash), raw);

    var entry = (try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)).?;
    defer entry.deinit(allocator);
    try std.testing.expectEqualSlices(u8, raw, entry.bytes);
    try std.testing.expectEqualStrings("out/file", entry.result.output_files[0].path);
    try std.testing.expectEqual(action_cache.Entry.Source.upstream, entry.source);
    try std.testing.expectEqual(@as(u32, 1), fake.callCount(.get_action_result));

    // Stored locally byte for byte; the next lookup does not reach upstream.
    var local = try store.get(io, allocator, action_digest);
    defer local.deinit(allocator);
    try std.testing.expectEqualSlices(u8, raw, local.bytes);
    var again = (try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)).?;
    defer again.deinit(allocator);
    try std.testing.expectEqualSlices(u8, raw, again.bytes);
    try std.testing.expectEqual(action_cache.Entry.Source.local, again.source);
    try std.testing.expectEqual(@as(u32, 1), fake.callCount(.get_action_result));
}

test "lookupUnion serves a recorded upstream hit only while the upstream still holds its outputs" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const blobs = cas.Store.init(tmp.dir);
    try blobs.ensureLayout(io);
    var store = action_cache.Store.init(tmp.dir);
    store.blobs = blobs;
    store.may_reference_upstream = true;
    var fake = fake_upstream.FakeUpstream.init(allocator);
    defer fake.deinit();
    var up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    const origin = blob_fetch.Origin{ .upstream = &up, .ctx = &ctx };

    var output_hash: [64]u8 = undefined;
    const output_value = try fake.putBlob(io, "output only the upstream holds", &output_hash);
    const output = try cas.Digest.fromReapi(output_value);
    const action_digest = cas.Digest.fromBytes("upstream action with an upstream output");
    const raw = try rawActionResultForTest(allocator, 0, output);
    defer allocator.free(raw);
    var hash: [64]u8 = undefined;
    try fake.putActionResult(io, action_digest.toReapi(&hash), raw);

    var first = (try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)).?;
    first.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), fake.callCount(.get_action_result));
    // Served from the local record after asking the upstream about the output.
    var second = (try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)).?;
    second.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), fake.callCount(.get_action_result));
    try std.testing.expectEqual(@as(u32, 1), fake.callCount(.find_missing_blobs));

    // Without an upstream to ask, the local record is a miss but is kept.
    try std.testing.expect((try lookupUnion(io, allocator, store, null, action_digest, .get_action_result)) == null);
    var kept = try store.get(io, allocator, action_digest);
    kept.deinit(allocator);
}

test "an Execute lookup right after a GetActionResult miss does not ask the upstream again" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = action_cache.Store.init(tmp.dir);
    var fake = fake_upstream.FakeUpstream.init(allocator);
    defer fake.deinit();
    var misses: upstream.RecentMisses = .{};
    var up = fake.interface();
    up.recent_misses = &misses;
    const ctx = grpc_call.RequestContext{};
    const origin = blob_fetch.Origin{ .upstream = &up, .ctx = &ctx };
    const action_digest = cas.Digest.fromBytes("missing action");

    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)) == null);
    try std.testing.expectEqual(@as(u32, 1), fake.callCount(.get_action_result));
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .execute)) == null);
    try std.testing.expectEqual(@as(u32, 1), fake.callCount(.get_action_result));
    // The recorded miss answered once; a retried Execute asks again.
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .execute)) == null);
    try std.testing.expectEqual(@as(u32, 2), fake.callCount(.get_action_result));
    // Execute misses are not recorded, and errors are not misses.
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .execute)) == null);
    try std.testing.expectEqual(@as(u32, 3), fake.callCount(.get_action_result));
    fake.injectFailure(io, .get_action_result, .{ .status = .{ .code = .permission_denied } }, 1);
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)) == null);
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .execute)) == null);
    try std.testing.expectEqual(@as(u32, 5), fake.callCount(.get_action_result));
}

test "lookupUnion treats upstream misses, errors, offline and garbage as misses" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = action_cache.Store.init(tmp.dir);
    var fake = fake_upstream.FakeUpstream.init(allocator);
    defer fake.deinit();
    fake.availability.backoff = .{ .initial_ns = std.time.ns_per_s * 3600, .max_ns = std.time.ns_per_s * 3600 };
    var up = fake.interface();
    const ctx = grpc_call.RequestContext{};
    const origin = blob_fetch.Origin{ .upstream = &up, .ctx = &ctx };
    const action_digest = cas.Digest.fromBytes("action");

    // Not found upstream.
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)) == null);

    // An upstream status error.
    fake.injectFailure(io, .get_action_result, .{ .status = .{ .code = .permission_denied } }, 1);
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)) == null);

    // Bytes that are not an ActionResult are neither returned nor stored.
    var hash: [64]u8 = undefined;
    try fake.putActionResult(io, action_digest.toReapi(&hash), &.{ 0xff, 0xff });
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)) == null);
    try std.testing.expectError(error.FileNotFound, store.get(io, allocator, action_digest));

    // Transport failure, then offline: no upstream call at all.
    fake.setTransportDown(true);
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)) == null);
    const calls = fake.callCount(.get_action_result);
    try std.testing.expect((try lookupUnion(io, allocator, store, origin, action_digest, .get_action_result)) == null);
    try std.testing.expectEqual(calls, fake.callCount(.get_action_result));

    // Without an origin the upstream is never consulted.
    fake.setTransportDown(false);
    fake.availability.recordSuccess();
    try std.testing.expect((try lookupUnion(io, allocator, store, null, action_digest, .get_action_result)) == null);
    try std.testing.expectEqual(calls, fake.callCount(.get_action_result));
}

test "getActionResultUnion without an origin behaves like getActionResult" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = action_cache.Store.init(tmp.dir);
    const action_digest = cas.Digest.fromBytes("local only");
    var hash: [64]u8 = undefined;
    try std.testing.expectError(error.FileNotFound, getActionResultUnion(io, std.testing.allocator, store, null, .{
        .action_digest = action_digest.toReapi(&hash),
    }));
    try store.put(io, std.testing.allocator, action_digest, .{ .exit_code = 4 });
    var entry = try getActionResultUnion(io, std.testing.allocator, store, null, .{ .action_digest = action_digest.toReapi(&hash) });
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(i32, 4), entry.result.exit_code);
}
