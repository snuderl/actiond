const std = @import("std");
const build_options = @import("actiond_build_options");
const blob_fetch = @import("blob_fetch.zig");
const cas = @import("cas.zig");
const reapi = @import("reapi.zig");
const staged_cas_index = @import("staged_cas_index.zig");

pub const max_batch_total_size_bytes: usize = 4 * 1024 * 1024;

pub fn findMissingBlobsWithIndex(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    presence_index: ?*staged_cas_index.Index,
    request: reapi.FindMissingBlobsRequest,
) !reapi.FindMissingBlobsResponse {
    var missing: std.ArrayListUnmanaged(reapi.Digest) = .empty;
    errdefer missing.deinit(allocator);

    for (request.blob_digests) |digest| {
        const local = try cas.Digest.fromReapi(digest);
        if (presence_index) |index| {
            if (index.contains(io, local)) continue;
        }
        if (!try store.has(io, local)) {
            try missing.append(allocator, digest);
        } else if (presence_index) |index| {
            try index.add(io, allocator, local);
        }
    }

    return .{ .missing_blob_digests = try missing.toOwnedSlice(allocator) };
}

/// FindMissingBlobs over the union of the local CAS and `through`'s upstream
/// (hybrid task 2.2): the local misses are sent upstream in one call, and a
/// blob is reported missing only when both sides lack it. Blobs found only
/// upstream are not added to `presence_index`, which keeps meaning "in the
/// local CAS". When the upstream is offline or fails, the local misses are
/// reported, so Bazel uploads them here. Blobs whose fetch from the upstream
/// recently failed (`blob_fetch.RecentFailures`) are reported missing without
/// asking, so Bazel uploads them instead of retrying a fetch that keeps
/// failing. With a null `through` this is `findMissingBlobsWithIndex`.
pub fn findMissingBlobsUnion(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    presence_index: ?*staged_cas_index.Index,
    through: ?blob_fetch.ReadThrough,
    request: reapi.FindMissingBlobsRequest,
) !reapi.FindMissingBlobsResponse {
    var response = try findMissingBlobsWithIndex(io, allocator, store, presence_index, request);
    const source = (through orelse return response).origin;
    const fetcher = through.?.fetcher;
    const local_misses = response.missing_blob_digests;
    if (local_misses.len == 0) return response;
    errdefer response.deinit(allocator);

    const missing_upstream = try allocator.alloc(bool, local_misses.len);
    defer allocator.free(missing_upstream);
    var ask: std.ArrayListUnmanaged(reapi.Digest) = .empty;
    defer ask.deinit(allocator);
    var ask_slots: std.ArrayListUnmanaged(usize) = .empty;
    defer ask_slots.deinit(allocator);
    for (local_misses, missing_upstream, 0..) |digest, *missing, slot| {
        // `findMissingBlobsWithIndex` already validated every digest.
        const local = cas.Digest.fromReapi(digest) catch unreachable;
        missing.* = fetcher.recentlyFailed(io, local);
        if (missing.*) continue;
        try ask.append(allocator, digest);
        try ask_slots.append(allocator, slot);
    }
    if (ask.items.len != 0) {
        const ask_missing = try allocator.alloc(bool, ask.items.len);
        defer allocator.free(ask_missing);
        source.upstream.findMissingBlobs(io, allocator, source.callOptions(), ask.items, ask_missing) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return response,
        };
        for (ask_slots.items, ask_missing) |slot, missing| missing_upstream[slot] = missing;
        if (source.upstream.blob_presence) |presence| {
            for (ask.items, ask_missing) |digest, missing| {
                presence.record(io, source.instance_name, cas.Digest.fromReapi(digest) catch unreachable, missing);
            }
        }
    }

    var count: usize = 0;
    for (missing_upstream) |missing| count += @intFromBool(missing);
    const missing_both = try allocator.alloc(reapi.Digest, count);
    var next: usize = 0;
    for (local_misses, missing_upstream) |digest, missing| {
        if (!missing) continue;
        missing_both[next] = digest;
        next += 1;
    }
    allocator.free(local_misses);
    response.missing_blob_digests = missing_both;
    return response;
}

pub fn batchUpdateBlobsWithIndex(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    presence_index: ?*staged_cas_index.Index,
    request: reapi.BatchUpdateBlobsRequest,
) !reapi.BatchUpdateBlobsResponse {
    const start = if (comptime build_options.executor_timing_logs)
        std.Io.Clock.awake.now(io)
    else
        undefined;
    var responses: std.ArrayListUnmanaged(reapi.BatchUpdateBlobsResponse.Item) = .empty;
    errdefer responses.deinit(allocator);

    var total_bytes: u64 = 0;
    var ok_count: usize = 0;
    var invalid_count: usize = 0;
    var remaining_batch_bytes: usize = max_batch_total_size_bytes;
    for (request.requests) |item| {
        total_bytes = std.math.add(u64, total_bytes, item.data.len) catch std.math.maxInt(u64);
        if (item.data.len > remaining_batch_bytes) {
            try responses.append(allocator, .{
                .digest = item.digest,
                .status = .{ .code = .resource_exhausted, .message = "batch update exceeds maximum size" },
            });
            invalid_count += 1;
            continue;
        }
        remaining_batch_bytes -= item.data.len;

        const expected = cas.Digest.fromReapi(item.digest) catch {
            try responses.append(allocator, .{
                .digest = item.digest,
                .status = .{ .code = .invalid_argument, .message = "invalid digest" },
            });
            invalid_count += 1;
            continue;
        };
        store.putKnownBytes(io, expected, item.data) catch |err| switch (err) {
            error.DigestMismatch, error.InvalidDigestSize => {
                try responses.append(allocator, .{
                    .digest = item.digest,
                    .status = .{ .code = .invalid_argument, .message = "digest mismatch" },
                });
                invalid_count += 1;
                continue;
            },
            else => |e| return e,
        };
        if (presence_index) |index| try index.add(io, allocator, expected);
        ok_count += 1;
        try responses.append(allocator, .{
            .digest = item.digest,
            .status = .{},
        });
    }

    if (comptime build_options.executor_timing_logs) {
        const elapsed_ns = elapsedNs(start, std.Io.Clock.awake.now(io));
        if (shouldLogCasUpload(request.requests.len, total_bytes, elapsed_ns)) {
            std.log.info(
                "cas batch_update timing blobs={d} ok={d} invalid={d} bytes={d} elapsed_ns={d}",
                .{ request.requests.len, ok_count, invalid_count, total_bytes, elapsed_ns },
            );
        }
    }

    return .{ .responses = try responses.toOwnedSlice(allocator) };
}

fn shouldLogCasUpload(blob_count: usize, bytes: u64, elapsed_ns: i96) bool {
    return blob_count >= 128 or
        bytes >= 1024 * 1024 or
        (bytes >= 64 * 1024 and elapsed_ns >= 10 * std.time.ns_per_ms);
}

fn elapsedNs(start: std.Io.Timestamp, end: std.Io.Timestamp) i96 {
    return start.durationTo(end).nanoseconds;
}

pub const BatchReadResult = struct {
    response: reapi.BatchReadBlobsResponse,

    pub fn deinit(self: *BatchReadResult, allocator: std.mem.Allocator) void {
        for (self.response.responses) |item| allocator.free(item.data);
        self.response.deinit(allocator);
        self.* = undefined;
    }
};

pub fn batchReadBlobs(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    request: reapi.BatchReadBlobsRequest,
) !BatchReadResult {
    var responses: std.ArrayListUnmanaged(reapi.BatchReadBlobsResponse.Item) = .empty;
    errdefer {
        for (responses.items) |item| allocator.free(item.data);
        responses.deinit(allocator);
    }

    var remaining_batch_bytes: usize = max_batch_total_size_bytes;
    for (request.digests) |digest| {
        const local = cas.Digest.fromReapi(digest) catch {
            try responses.append(allocator, .{
                .digest = digest,
                .status = .{ .code = .invalid_argument, .message = "invalid digest" },
            });
            continue;
        };

        const data = store.readAllocLimit(io, allocator, local, remaining_batch_bytes) catch |err| switch (err) {
            error.FileNotFound, error.InvalidDigestSize => {
                try responses.append(allocator, .{
                    .digest = digest,
                    .status = .{ .code = .not_found, .message = "blob not found" },
                });
                continue;
            },
            error.FileTooBig => {
                try responses.append(allocator, .{
                    .digest = digest,
                    .status = .{ .code = .resource_exhausted, .message = "batch read exceeds maximum size" },
                });
                continue;
            },
            else => |e| return e,
        };
        errdefer allocator.free(data);

        remaining_batch_bytes -= data.len;
        try responses.append(allocator, .{
            .digest = digest,
            .data = data,
            .status = .{},
        });
    }

    return .{ .response = .{ .responses = try responses.toOwnedSlice(allocator) } };
}

/// BatchReadBlobs that fetches local misses from the upstream through
/// `read_through` (hybrid task 2.2) and fills them in, within the same
/// aggregate response limit. Blobs the upstream lacks, or that cannot be
/// fetched (offline, errors, bad bytes), stay NOT_FOUND. With a null
/// `read_through` this is `batchReadBlobs`.
pub fn batchReadBlobsUnion(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    read_through: ?blob_fetch.ReadThrough,
    request: reapi.BatchReadBlobsRequest,
) !BatchReadResult {
    var result = try batchReadBlobs(io, allocator, store, request);
    const through = read_through orelse return result;
    errdefer result.deinit(allocator);
    // Allocated by `batchReadBlobs` above.
    const items: []reapi.BatchReadBlobsResponse.Item = @constCast(result.response.responses);

    var slots: std.ArrayListUnmanaged(usize) = .empty;
    defer slots.deinit(allocator);
    var digests: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer digests.deinit(allocator);
    var used_bytes: usize = 0;
    for (items, 0..) |item, slot| {
        used_bytes += item.data.len;
        if (item.status.code != .not_found) continue;
        const digest = cas.Digest.fromReapi(item.digest) catch continue;
        try slots.append(allocator, slot);
        try digests.append(allocator, digest);
    }
    if (slots.items.len == 0) return result;

    const fetched = try allocator.alloc(blob_fetch.Result, slots.items.len);
    defer allocator.free(fetched);
    through.fetcher.fetch(io, through.origin, digests.items, fetched) catch |err| switch (err) {
        error.ExecutionCancelled => return result,
        error.OutOfMemory => return error.OutOfMemory,
    };

    var remaining_batch_bytes = max_batch_total_size_bytes -| used_bytes;
    for (slots.items, digests.items, fetched) |slot, digest, outcome| {
        if (outcome != .local) continue;
        const item = &items[slot];
        const data = store.readAllocLimit(io, allocator, digest, remaining_batch_bytes) catch |err| switch (err) {
            error.FileNotFound, error.InvalidDigestSize => continue,
            error.FileTooBig => {
                item.status = .{ .code = .resource_exhausted, .message = "batch read exceeds maximum size" };
                continue;
            },
            else => |e| return e,
        };
        remaining_batch_bytes -= data.len;
        item.data = data;
        item.status = .{};
    }
    return result;
}

test "findMissingBlobs returns only absent digests" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const present = try store.putBytes(std.testing.io, "present");
    const absent = cas.Digest.fromBytes("absent");

    var present_hash: [64]u8 = undefined;
    var absent_hash: [64]u8 = undefined;
    var response = try findMissingBlobsWithIndex(std.testing.io, std.testing.allocator, store, null, .{
        .blob_digests = &.{
            present.toReapi(&present_hash),
            absent.toReapi(&absent_hash),
        },
    });
    defer response.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 1), response.missing_blob_digests.len);
    try std.testing.expect(response.missing_blob_digests[0].eql(absent.toReapi(&absent_hash)));
}

test "findMissingBlobs treats forged digest sizes as missing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const actual = try store.putBytes(std.testing.io, "present");
    const forged_short: cas.Digest = .{ .hash = actual.hash, .size_bytes = actual.size_bytes - 1 };
    const forged_huge: cas.Digest = .{ .hash = actual.hash, .size_bytes = std.math.maxInt(i64) };

    var actual_hash: [64]u8 = undefined;
    var short_hash: [64]u8 = undefined;
    var huge_hash: [64]u8 = undefined;
    var response = try findMissingBlobsWithIndex(std.testing.io, std.testing.allocator, store, null, .{
        .blob_digests = &.{
            actual.toReapi(&actual_hash),
            forged_short.toReapi(&short_hash),
            forged_huge.toReapi(&huge_hash),
        },
    });
    defer response.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 2), response.missing_blob_digests.len);
    try std.testing.expect(response.missing_blob_digests[0].eql(forged_short.toReapi(&short_hash)));
    try std.testing.expect(response.missing_blob_digests[1].eql(forged_huge.toReapi(&huge_hash)));
}

test "batchUpdateBlobs verifies digest before storing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const good = cas.Digest.fromBytes("good");
    const bad = cas.Digest.fromBytes("bad");

    var good_hash: [64]u8 = undefined;
    var bad_hash: [64]u8 = undefined;
    var response = try batchUpdateBlobsWithIndex(std.testing.io, std.testing.allocator, store, null, .{
        .requests = &.{
            .{ .digest = good.toReapi(&good_hash), .data = "good" },
            .{ .digest = bad.toReapi(&bad_hash), .data = "different" },
        },
    });
    defer response.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 2), response.responses.len);
    try std.testing.expectEqual(reapi.StatusCode.ok, response.responses[0].status.code);
    try std.testing.expectEqual(reapi.StatusCode.invalid_argument, response.responses[1].status.code);
    try std.testing.expect(try store.has(std.testing.io, good));
    try std.testing.expect(!try store.has(std.testing.io, bad));
}

test "batchUpdateBlobs enforces the advertised aggregate request size" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    var index = staged_cas_index.Index{};
    defer index.deinit(std.testing.io, std.testing.allocator);

    const first_bytes = try std.testing.allocator.alloc(u8, 3 * 1024 * 1024);
    defer std.testing.allocator.free(first_bytes);
    @memset(first_bytes, 0x41);
    const second_bytes = try std.testing.allocator.alloc(u8, 2 * 1024 * 1024);
    defer std.testing.allocator.free(second_bytes);
    @memset(second_bytes, 0x42);

    const first = cas.Digest.fromBytes(first_bytes);
    const second = cas.Digest.fromBytes(second_bytes);
    const third = cas.Digest.fromBytes("small");
    const invalid = cas.Digest.fromBytes("expected");
    var first_hash: [64]u8 = undefined;
    var second_hash: [64]u8 = undefined;
    var third_hash: [64]u8 = undefined;
    var invalid_hash: [64]u8 = undefined;
    var response = try batchUpdateBlobsWithIndex(std.testing.io, std.testing.allocator, store, &index, .{
        .requests = &.{
            .{ .digest = first.toReapi(&first_hash), .data = first_bytes },
            .{ .digest = second.toReapi(&second_hash), .data = second_bytes },
            .{ .digest = third.toReapi(&third_hash), .data = "small" },
            .{ .digest = invalid.toReapi(&invalid_hash), .data = "different" },
        },
    });
    defer response.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 4), response.responses.len);
    try std.testing.expectEqual(reapi.StatusCode.ok, response.responses[0].status.code);
    try std.testing.expectEqual(reapi.StatusCode.resource_exhausted, response.responses[1].status.code);
    try std.testing.expectEqual(reapi.StatusCode.ok, response.responses[2].status.code);
    try std.testing.expectEqual(reapi.StatusCode.invalid_argument, response.responses[3].status.code);
    try std.testing.expect(try store.has(std.testing.io, first));
    try std.testing.expect(!try store.has(std.testing.io, second));
    try std.testing.expect(try store.has(std.testing.io, third));
    try std.testing.expect(index.contains(std.testing.io, first));
    try std.testing.expect(!index.contains(std.testing.io, second));
    try std.testing.expect(index.contains(std.testing.io, third));
}

test "batchUpdateBlobs charges invalid uploads against the aggregate request limit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    var index = staged_cas_index.Index{};
    defer index.deinit(std.testing.io, std.testing.allocator);

    const invalid_bytes = try std.testing.allocator.alloc(u8, 3 * 1024 * 1024);
    defer std.testing.allocator.free(invalid_bytes);
    @memset(invalid_bytes, 0x43);

    var first_invalid = cas.Digest.fromBytes(invalid_bytes);
    first_invalid.hash[0] ^= 0xff;
    var second_invalid = first_invalid;
    second_invalid.hash[1] ^= 0xff;
    const valid = cas.Digest.fromBytes("small");
    var first_hash: [64]u8 = undefined;
    var second_hash: [64]u8 = undefined;
    var valid_hash: [64]u8 = undefined;
    var response = try batchUpdateBlobsWithIndex(std.testing.io, std.testing.allocator, store, &index, .{
        .requests = &.{
            .{ .digest = first_invalid.toReapi(&first_hash), .data = invalid_bytes },
            .{ .digest = second_invalid.toReapi(&second_hash), .data = invalid_bytes },
            .{ .digest = valid.toReapi(&valid_hash), .data = "small" },
        },
    });
    defer response.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 3), response.responses.len);
    try std.testing.expectEqual(reapi.StatusCode.invalid_argument, response.responses[0].status.code);
    try std.testing.expectEqual(reapi.StatusCode.resource_exhausted, response.responses[1].status.code);
    try std.testing.expectEqual(reapi.StatusCode.ok, response.responses[2].status.code);
    try std.testing.expect(!try store.has(std.testing.io, first_invalid));
    try std.testing.expect(!try store.has(std.testing.io, second_invalid));
    try std.testing.expect(try store.has(std.testing.io, valid));
    try std.testing.expect(!index.contains(std.testing.io, first_invalid));
    try std.testing.expect(!index.contains(std.testing.io, second_invalid));
    try std.testing.expect(index.contains(std.testing.io, valid));
}

test "batchReadBlobs returns data or not_found status" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const present = try store.putBytes(std.testing.io, "present");
    const absent = cas.Digest.fromBytes("absent");

    var present_hash: [64]u8 = undefined;
    var absent_hash: [64]u8 = undefined;
    var result = try batchReadBlobs(std.testing.io, std.testing.allocator, store, .{
        .digests = &.{
            present.toReapi(&present_hash),
            absent.toReapi(&absent_hash),
        },
    });
    defer result.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 2), result.response.responses.len);
    try std.testing.expectEqual(reapi.StatusCode.ok, result.response.responses[0].status.code);
    try std.testing.expectEqualStrings("present", result.response.responses[0].data);
    try std.testing.expectEqual(reapi.StatusCode.not_found, result.response.responses[1].status.code);
}

test "batchReadBlobs rejects forged digest sizes without allocating their size" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const actual = try store.putBytes(std.testing.io, "present");
    const forged_short: cas.Digest = .{ .hash = actual.hash, .size_bytes = actual.size_bytes - 1 };
    const forged_huge: cas.Digest = .{ .hash = actual.hash, .size_bytes = std.math.maxInt(i64) };

    var short_hash: [64]u8 = undefined;
    var huge_hash: [64]u8 = undefined;
    var actual_hash: [64]u8 = undefined;
    var result = try batchReadBlobs(std.testing.io, std.testing.allocator, store, .{
        .digests = &.{
            forged_short.toReapi(&short_hash),
            forged_huge.toReapi(&huge_hash),
            actual.toReapi(&actual_hash),
        },
    });
    defer result.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 3), result.response.responses.len);
    try std.testing.expectEqual(reapi.StatusCode.not_found, result.response.responses[0].status.code);
    try std.testing.expectEqual(reapi.StatusCode.not_found, result.response.responses[1].status.code);
    try std.testing.expectEqual(reapi.StatusCode.ok, result.response.responses[2].status.code);
    try std.testing.expectEqualStrings("present", result.response.responses[2].data);
}

test "batchReadBlobs enforces the advertised aggregate response size" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const first_bytes = try std.testing.allocator.alloc(u8, 3 * 1024 * 1024);
    defer std.testing.allocator.free(first_bytes);
    @memset(first_bytes, 0x41);
    const second_bytes = try std.testing.allocator.alloc(u8, 2 * 1024 * 1024);
    defer std.testing.allocator.free(second_bytes);
    @memset(second_bytes, 0x42);

    const first = try store.putBytes(std.testing.io, first_bytes);
    const second = try store.putBytes(std.testing.io, second_bytes);
    const third = try store.putBytes(std.testing.io, "small");
    var first_hash: [64]u8 = undefined;
    var second_hash: [64]u8 = undefined;
    var third_hash: [64]u8 = undefined;
    var result = try batchReadBlobs(std.testing.io, std.testing.allocator, store, .{
        .digests = &.{
            first.toReapi(&first_hash),
            second.toReapi(&second_hash),
            third.toReapi(&third_hash),
        },
    });
    defer result.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 3), result.response.responses.len);
    try std.testing.expectEqual(reapi.StatusCode.ok, result.response.responses[0].status.code);
    try std.testing.expectEqualSlices(u8, first_bytes, result.response.responses[0].data);
    try std.testing.expectEqual(reapi.StatusCode.resource_exhausted, result.response.responses[1].status.code);
    try std.testing.expectEqual(reapi.StatusCode.ok, result.response.responses[2].status.code);
    try std.testing.expectEqualStrings("small", result.response.responses[2].data);
}

const fake_upstream = @import("fake_upstream.zig");
const grpc_call = @import("grpc_call.zig");
const upstream = @import("upstream.zig");

const UnionEnv = struct {
    tmp: std.testing.TmpDir,
    store: cas.Store,
    index: staged_cas_index.Index,
    fake: fake_upstream.FakeUpstream,
    up: upstream.Upstream,
    ctx: grpc_call.RequestContext,
    fetcher: blob_fetch.Fetcher,

    fn init(self: *UnionEnv) void {
        self.tmp = std.testing.tmpDir(.{});
        self.store = cas.Store.init(self.tmp.dir);
        self.index = .{};
        self.fake = fake_upstream.FakeUpstream.init(std.testing.allocator);
        self.fake.availability.backoff = .{ .initial_ns = std.time.ns_per_s * 3600, .max_ns = std.time.ns_per_s * 3600 };
        self.up = self.fake.interface();
        self.ctx = .{};
        self.fetcher = blob_fetch.Fetcher.init(std.testing.allocator, self.store, &self.index, .{});
    }

    fn deinit(self: *UnionEnv) void {
        self.fetcher.deinit(std.testing.io);
        self.index.deinit(std.testing.io, std.testing.allocator);
        self.fake.deinit();
        self.tmp.cleanup();
    }

    fn origin(self: *UnionEnv) blob_fetch.Origin {
        return .{ .upstream = &self.up, .ctx = &self.ctx };
    }

    fn readThrough(self: *UnionEnv) blob_fetch.ReadThrough {
        return .{ .fetcher = &self.fetcher, .origin = self.origin() };
    }

    fn putUpstream(self: *UnionEnv, data: []const u8) !cas.Digest {
        var hash: [64]u8 = undefined;
        return cas.Digest.fromReapi(try self.fake.putBlob(std.testing.io, data, &hash));
    }
};

test "findMissingBlobsUnion reports only blobs missing on both sides" {
    var env: UnionEnv = undefined;
    env.init();
    defer env.deinit();
    const io = std.testing.io;

    const local = try env.store.putBytes(io, "local");
    const upstream_only = try env.putUpstream("upstream only");
    const nowhere = cas.Digest.fromBytes("nowhere");
    var hashes: [3][64]u8 = undefined;
    const request = reapi.FindMissingBlobsRequest{ .blob_digests = &.{
        local.toReapi(&hashes[0]),
        upstream_only.toReapi(&hashes[1]),
        nowhere.toReapi(&hashes[2]),
    } };

    var response = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), request);
    defer response.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), response.missing_blob_digests.len);
    try std.testing.expect(response.missing_blob_digests[0].eql(nowhere.toReapi(&hashes[2])));
    try std.testing.expectEqual(@as(u32, 1), env.fake.callCount(.find_missing_blobs));
    // Upstream-only blobs are not "present in the local CAS".
    try std.testing.expect(env.index.contains(io, local));
    try std.testing.expect(!env.index.contains(io, upstream_only));
    try std.testing.expect(!try env.store.has(io, upstream_only));

    // No local misses: no upstream call.
    var all_local = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), .{
        .blob_digests = &.{local.toReapi(&hashes[0])},
    });
    defer all_local.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 0), all_local.missing_blob_digests.len);
    try std.testing.expectEqual(@as(u32, 1), env.fake.callCount(.find_missing_blobs));
}

test "findMissingBlobsUnion remembers the upstream's answers for the Execute that follows" {
    var env: UnionEnv = undefined;
    env.init();
    defer env.deinit();
    const io = std.testing.io;
    const presence = try std.testing.allocator.create(upstream.BlobPresence);
    defer std.testing.allocator.destroy(presence);
    presence.* = .{};
    env.up.blob_presence = presence;

    const local = try env.store.putBytes(io, "local");
    const upstream_only = try env.putUpstream("upstream only");
    const nowhere = cas.Digest.fromBytes("nowhere");
    var hashes: [3][64]u8 = undefined;
    var through = env.readThrough();
    through.origin.instance_name = "main";
    var response = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, through, .{
        .instance_name = "main",
        .blob_digests = &.{ local.toReapi(&hashes[0]), upstream_only.toReapi(&hashes[1]), nowhere.toReapi(&hashes[2]) },
    });
    defer response.deinit(std.testing.allocator);

    try std.testing.expectEqual(upstream.BlobPresence.Answer.present, presence.lookup(io, "main", upstream_only));
    try std.testing.expectEqual(upstream.BlobPresence.Answer.missing, presence.lookup(io, "main", nowhere));
    // Not asked upstream: nothing is known about it there.
    try std.testing.expectEqual(upstream.BlobPresence.Answer.unknown, presence.lookup(io, "main", local));
    try std.testing.expectEqual(upstream.BlobPresence.Answer.unknown, presence.lookup(io, "other", nowhere));
}

test "findMissingBlobsUnion falls back to local misses when the upstream fails or is offline" {
    var env: UnionEnv = undefined;
    env.init();
    defer env.deinit();
    const io = std.testing.io;

    const upstream_only = try env.putUpstream("upstream only");
    const nowhere = cas.Digest.fromBytes("nowhere");
    var hashes: [2][64]u8 = undefined;
    const request = reapi.FindMissingBlobsRequest{ .blob_digests = &.{
        upstream_only.toReapi(&hashes[0]),
        nowhere.toReapi(&hashes[1]),
    } };

    env.fake.injectFailure(io, .find_missing_blobs, .{ .status = .{ .code = .permission_denied } }, 1);
    var failed = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), request);
    defer failed.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), failed.missing_blob_digests.len);

    env.fake.setTransportDown(true);
    var down = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), request);
    defer down.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), down.missing_blob_digests.len);
    const calls = env.fake.callCount(.find_missing_blobs);
    var offline = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), request);
    defer offline.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), offline.missing_blob_digests.len);
    try std.testing.expect(offline.missing_blob_digests[0].eql(upstream_only.toReapi(&hashes[0])));
    try std.testing.expectEqual(calls, env.fake.callCount(.find_missing_blobs));

    // Without an origin the upstream is not consulted.
    env.fake.setTransportDown(false);
    env.fake.availability.recordSuccess();
    var local_only = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, null, request);
    defer local_only.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 2), local_only.missing_blob_digests.len);
    try std.testing.expectEqual(calls, env.fake.callCount(.find_missing_blobs));
}

test "findMissingBlobsUnion reports a blob missing once fetching it from the upstream failed" {
    var env: UnionEnv = undefined;
    env.init();
    defer env.deinit();
    const io = std.testing.io;

    // The upstream claims `broken` but serves bytes that do not match it.
    const broken = cas.Digest.fromBytes("the real bytes");
    var hashes: [2][64]u8 = undefined;
    try env.fake.putBlobAs(io, broken.toReapi(&hashes[0]), "the fake bytes");
    const healthy = try env.putUpstream("healthy upstream blob");
    const request = reapi.FindMissingBlobsRequest{ .blob_digests = &.{
        broken.toReapi(&hashes[0]),
        healthy.toReapi(&hashes[1]),
    } };

    var before = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), request);
    defer before.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 0), before.missing_blob_digests.len);

    // What an Execute's input pre-fetch or a BatchReadBlobs would do.
    try std.testing.expectEqual(blob_fetch.Result.unavailable, try env.fetcher.fetchOne(io, env.origin(), broken));

    // Now reported missing, so Bazel uploads it; the healthy blob is still
    // checked upstream.
    const calls = env.fake.callCount(.find_missing_blobs);
    var after = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), request);
    defer after.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), after.missing_blob_digests.len);
    try std.testing.expect(after.missing_blob_digests[0].eql(broken.toReapi(&hashes[0])));
    try std.testing.expectEqual(calls + 1, env.fake.callCount(.find_missing_blobs));

    // When every local miss recently failed, the upstream is not asked.
    var only_broken = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), .{
        .blob_digests = &.{broken.toReapi(&hashes[0])},
    });
    defer only_broken.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), only_broken.missing_blob_digests.len);
    try std.testing.expectEqual(calls + 1, env.fake.callCount(.find_missing_blobs));

    // After Bazel uploads the real bytes the blob is local and not missing.
    _ = try env.store.putBytes(io, "the real bytes");
    var uploaded = try findMissingBlobsUnion(io, std.testing.allocator, env.store, &env.index, env.readThrough(), request);
    defer uploaded.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 0), uploaded.missing_blob_digests.len);
}

test "batchReadBlobsUnion fills local misses from the upstream" {
    var env: UnionEnv = undefined;
    env.init();
    defer env.deinit();
    const io = std.testing.io;

    const local = try env.store.putBytes(io, "local");
    const upstream_only = try env.putUpstream("upstream only");
    const nowhere = cas.Digest.fromBytes("nowhere");
    var hashes: [3][64]u8 = undefined;
    const request = reapi.BatchReadBlobsRequest{ .digests = &.{
        local.toReapi(&hashes[0]),
        upstream_only.toReapi(&hashes[1]),
        nowhere.toReapi(&hashes[2]),
    } };

    var result = try batchReadBlobsUnion(io, std.testing.allocator, env.store, env.readThrough(), request);
    defer result.deinit(std.testing.allocator);
    const items = result.response.responses;
    try std.testing.expectEqual(reapi.StatusCode.ok, items[0].status.code);
    try std.testing.expectEqualStrings("local", items[0].data);
    try std.testing.expectEqual(reapi.StatusCode.ok, items[1].status.code);
    try std.testing.expectEqualStrings("upstream only", items[1].data);
    try std.testing.expectEqual(reapi.StatusCode.not_found, items[2].status.code);
    try std.testing.expect(try env.store.has(io, upstream_only));
    try std.testing.expect(env.index.contains(io, upstream_only));
    // Only the two local misses were asked for, in one call.
    try std.testing.expectEqual(@as(u32, 1), env.fake.callCount(.batch_read_blobs));
}

test "batchReadBlobsUnion keeps misses when the upstream is offline and applies the size limit" {
    var env: UnionEnv = undefined;
    env.init();
    defer env.deinit();
    const io = std.testing.io;

    const big_local_bytes = try std.testing.allocator.alloc(u8, 3 * 1024 * 1024);
    defer std.testing.allocator.free(big_local_bytes);
    @memset(big_local_bytes, 'l');
    const big_upstream_bytes = try std.testing.allocator.alloc(u8, 2 * 1024 * 1024);
    defer std.testing.allocator.free(big_upstream_bytes);
    @memset(big_upstream_bytes, 'u');
    const big_local = try env.store.putBytes(io, big_local_bytes);
    const big_upstream = try env.putUpstream(big_upstream_bytes);
    const small_upstream = try env.putUpstream("small");
    var hashes: [3][64]u8 = undefined;
    const request = reapi.BatchReadBlobsRequest{ .digests = &.{
        big_local.toReapi(&hashes[0]),
        big_upstream.toReapi(&hashes[1]),
        small_upstream.toReapi(&hashes[2]),
    } };

    env.fake.setTransportDown(true);
    var offline = try batchReadBlobsUnion(io, std.testing.allocator, env.store, env.readThrough(), request);
    defer offline.deinit(std.testing.allocator);
    try std.testing.expectEqual(reapi.StatusCode.ok, offline.response.responses[0].status.code);
    try std.testing.expectEqual(reapi.StatusCode.not_found, offline.response.responses[1].status.code);
    try std.testing.expectEqual(reapi.StatusCode.not_found, offline.response.responses[2].status.code);

    env.fake.setTransportDown(false);
    env.fake.availability.recordSuccess();
    var online = try batchReadBlobsUnion(io, std.testing.allocator, env.store, env.readThrough(), request);
    defer online.deinit(std.testing.allocator);
    try std.testing.expectEqual(reapi.StatusCode.ok, online.response.responses[0].status.code);
    // 3 MiB + 2 MiB exceeds the 4 MiB response limit; the blob is local now
    // and readable through ByteStream.
    try std.testing.expectEqual(reapi.StatusCode.resource_exhausted, online.response.responses[1].status.code);
    try std.testing.expect(try env.store.has(io, big_upstream));
    try std.testing.expectEqual(reapi.StatusCode.ok, online.response.responses[2].status.code);
    try std.testing.expectEqualStrings("small", online.response.responses[2].data);
}
