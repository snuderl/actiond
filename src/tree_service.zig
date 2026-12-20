const std = @import("std");
const blob_fetch = @import("blob_fetch.zig");
const body_sink = @import("body_sink.zig");
const cas = @import("cas.zig");
const grpc_record = @import("grpc_record.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");

pub const Error = error{
    MissingRootDigest,
};

pub fn writeGetTreeGrpcRecords(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    request: reapi.GetTreeRequest,
    writer: body_sink.Writer,
) !void {
    return writeGetTreeGrpcRecordsReadThrough(io, allocator, store, null, request, writer);
}

/// `writeGetTreeGrpcRecords` with upstream read-through (hybrid task 2.4):
/// directories missing from the local CAS are fetched through
/// `read_through`, the children of each directory in one batch. A directory
/// the upstream lacks fails the call with NOT_FOUND as before.
pub fn writeGetTreeGrpcRecordsReadThrough(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    read_through: ?blob_fetch.ReadThrough,
    request: reapi.GetTreeRequest,
    writer: body_sink.Writer,
) !void {
    const root_digest = try cas.Digest.fromReapi(request.root_digest orelse return error.MissingRootDigest);
    if (read_through) |through| _ = try through.fetcher.fetchOne(io, through.origin, root_digest);
    try writeDirectoryTree(io, allocator, store, read_through, root_digest, writer);
}

fn writeDirectoryTree(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    read_through: ?blob_fetch.ReadThrough,
    digest: cas.Digest,
    writer: body_sink.Writer,
) !void {
    const bytes = try store.readAlloc(io, allocator, digest);
    defer allocator.free(bytes);

    var reader = protobuf.Reader.init(bytes);
    var directory = try reapi.Directory.decodeOwned(allocator, &reader);
    defer directory.deinit(allocator);

    try writeGetTreeResponseRecord(io, allocator, writer, directory);

    if (read_through) |through| try fetchChildren(io, allocator, through, directory);

    for (directory.directories) |child| {
        const child_digest = try cas.Digest.fromReapi(child.digest orelse return error.MissingRootDigest);
        try writeDirectoryTree(io, allocator, store, read_through, child_digest, writer);
    }
}

/// Fetches the child directories of `directory` that are not local, in one
/// batch. Malformed children are left for the caller to report.
fn fetchChildren(
    io: std.Io,
    allocator: std.mem.Allocator,
    through: blob_fetch.ReadThrough,
    directory: reapi.Directory,
) !void {
    var children: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer children.deinit(allocator);
    for (directory.directories) |child| {
        const reapi_digest = child.digest orelse continue;
        try children.append(allocator, cas.Digest.fromReapi(reapi_digest) catch continue);
    }
    const fetched = try allocator.alloc(blob_fetch.Result, children.items.len);
    defer allocator.free(fetched);
    try through.fetcher.fetch(io, through.origin, children.items, fetched);
}

fn writeGetTreeResponseRecord(
    io: std.Io,
    allocator: std.mem.Allocator,
    writer: body_sink.Writer,
    directory: reapi.Directory,
) !void {
    const response = reapi.GetTreeResponse{
        .directories = &.{directory},
    };
    const payload = try reapi.encodeAlloc(allocator, response);
    defer allocator.free(payload);
    const record = try grpc_record.encodeAlloc(allocator, .{ .payload = payload });
    defer allocator.free(record);
    try writer.writeAll(io, allocator, record);
}

fn putProto(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    value: anytype,
) !cas.Digest {
    const bytes = try reapi.encodeAlloc(allocator, value);
    defer allocator.free(bytes);
    return try store.putBytes(io, bytes);
}

test "writeGetTreeGrpcRecords streams one response per directory" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const child_file_digest = try store.putBytes(std.testing.io, "child");
    var child_file_hash: [64]u8 = undefined;
    const child_digest = try putProto(std.testing.io, std.testing.allocator, store, reapi.Directory{
        .files = &.{
            .{ .name = "child.txt", .digest = child_file_digest.toReapi(&child_file_hash) },
        },
    });

    var child_hash: [64]u8 = undefined;
    const root_digest = try putProto(std.testing.io, std.testing.allocator, store, reapi.Directory{
        .directories = &.{
            .{ .name = "sub", .digest = child_digest.toReapi(&child_hash) },
        },
    });

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(std.testing.allocator);
    var list_writer = body_sink.ArrayListWriter{ .out = &out };
    var root_hash: [64]u8 = undefined;
    try writeGetTreeGrpcRecords(std.testing.io, std.testing.allocator, store, .{
        .root_digest = root_digest.toReapi(&root_hash),
    }, list_writer.writer());

    var it = grpc_record.Iterator.init(out.items);
    const root_record = (try it.next()).?;
    var root_reader = protobuf.Reader.init(root_record.payload);
    var root_response = try reapi.GetTreeResponse.decodeOwned(std.testing.allocator, &root_reader);
    defer root_response.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), root_response.directories.len);
    try std.testing.expectEqualStrings("sub", root_response.directories[0].directories[0].name);

    const child_record = (try it.next()).?;
    var child_reader = protobuf.Reader.init(child_record.payload);
    var child_response = try reapi.GetTreeResponse.decodeOwned(std.testing.allocator, &child_reader);
    defer child_response.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), child_response.directories.len);
    try std.testing.expectEqualStrings("child.txt", child_response.directories[0].files[0].name);

    try std.testing.expectEqual(@as(?grpc_record.Message, null), try it.next());
}

test "GetTree fetches directories missing locally from the upstream" {
    const fake_upstream = @import("fake_upstream.zig");
    const grpc_call = @import("grpc_call.zig");
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = cas.Store.init(tmp.dir);
    var fake = fake_upstream.FakeUpstream.init(allocator);
    defer fake.deinit();
    var up = fake.interface();
    var fetcher = blob_fetch.Fetcher.init(allocator, store, null, .{});
    defer fetcher.deinit(io);
    const ctx = grpc_call.RequestContext{};
    const through = blob_fetch.ReadThrough{ .fetcher = &fetcher, .origin = .{ .upstream = &up, .ctx = &ctx } };

    // Two children only upstream, the root local.
    var child_hashes: [2][64]u8 = undefined;
    var child_digests: [2]reapi.Digest = undefined;
    for ([_][]const u8{ "a.txt", "b.txt" }, &child_hashes, &child_digests) |name, *hash, *digest| {
        const bytes = try reapi.encodeAlloc(allocator, reapi.Directory{ .files = &.{.{ .name = name }} });
        defer allocator.free(bytes);
        digest.* = try fake.putBlob(io, bytes, hash);
    }
    const root_digest = try putProto(io, allocator, store, reapi.Directory{ .directories = &.{
        .{ .name = "a", .digest = child_digests[0] },
        .{ .name = "b", .digest = child_digests[1] },
    } });

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);
    var list_writer = body_sink.ArrayListWriter{ .out = &out };
    var root_hash: [64]u8 = undefined;
    const request = reapi.GetTreeRequest{ .root_digest = root_digest.toReapi(&root_hash) };

    try std.testing.expectError(error.FileNotFound, writeGetTreeGrpcRecords(io, allocator, store, request, list_writer.writer()));
    try std.testing.expectEqual(@as(u32, 0), fake.callCount(.batch_read_blobs));

    out.clearRetainingCapacity();
    try writeGetTreeGrpcRecordsReadThrough(io, allocator, store, through, request, list_writer.writer());
    var it = grpc_record.Iterator.init(out.items);
    var count: usize = 0;
    while (try it.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 3), count);
    // Both children in one batch.
    try std.testing.expectEqual(@as(u32, 1), fake.callCount(.batch_read_blobs));
}
