const std = @import("std");
const cas = @import("cas.zig");
const protobuf = @import("protobuf_wire.zig");

pub const Error = error{
    InvalidResourceName,
    InvalidSize,
};

pub const BlobResource = struct {
    instance_name: []const u8 = "",
    upload_uuid: ?[]const u8 = null,
    digest: cas.Digest,
};

const Segment = struct {
    start: usize,
    end: usize,
};

pub fn parseBlobResource(allocator: std.mem.Allocator, resource_name: []const u8) !BlobResource {
    var segments: std.ArrayListUnmanaged(Segment) = .empty;
    defer segments.deinit(allocator);

    var start: usize = 0;
    while (start <= resource_name.len) {
        const end = std.mem.indexOfScalarPos(u8, resource_name, start, '/') orelse resource_name.len;
        if (end == start) return error.InvalidResourceName;
        try segments.append(allocator, .{ .start = start, .end = end });
        if (end == resource_name.len) break;
        start = end + 1;
    }

    var blobs_index: ?usize = null;
    for (segments.items, 0..) |segment, i| {
        if (std.mem.eql(u8, slice(resource_name, segment), "blobs")) {
            blobs_index = i;
            break;
        }
    }
    const i = blobs_index orelse return error.InvalidResourceName;
    if (i + 2 >= segments.items.len) return error.InvalidResourceName;
    if (i + 3 != segments.items.len) return error.InvalidResourceName;

    const hash = slice(resource_name, segments.items[i + 1]);
    const size_text = slice(resource_name, segments.items[i + 2]);
    const size = std.fmt.parseInt(u64, size_text, 10) catch return error.InvalidSize;

    var instance_name: []const u8 = "";
    var upload_uuid: ?[]const u8 = null;
    if (i >= 2 and std.mem.eql(u8, slice(resource_name, segments.items[i - 2]), "uploads")) {
        upload_uuid = slice(resource_name, segments.items[i - 1]);
        if (i > 2) instance_name = resource_name[0 .. segments.items[i - 2].start - 1];
    } else if (i > 0) {
        instance_name = resource_name[0 .. segments.items[i].start - 1];
    }

    return .{
        .instance_name = instance_name,
        .upload_uuid = upload_uuid,
        .digest = .{
            .hash = try cas.parseHexHash(hash),
            .size_bytes = size,
        },
    };
}

fn slice(bytes: []const u8, segment: Segment) []const u8 {
    return bytes[segment.start..segment.end];
}

/// ByteStream blob encodings (REAPI `Compressor.Value`). Only zstd is used.
pub const Compressor = enum {
    identity,
    zstd,

    fn segment(self: Compressor) []const u8 {
        return switch (self) {
            .identity => unreachable,
            .zstd => "zstd",
        };
    }
};

/// A client-side ByteStream resource name, borrowing from the parsed text.
pub const Resource = struct {
    instance_name: []const u8 = "",
    /// Set for Write resource names.
    upload_uuid: ?[]const u8 = null,
    compressor: Compressor = .identity,
    /// Lowercase hex digest hash.
    hash: []const u8,
    /// Uncompressed size, also for compressed resources.
    size_bytes: u64,

    /// `{instance}/[uploads/{uuid}/]blobs/{hash}/{size}` or
    /// `.../compressed-blobs/{compressor}/{hash}/{size}`. Caller owns the result.
    pub fn allocName(self: Resource, allocator: std.mem.Allocator) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        const w = &out.writer;
        if (self.instance_name.len > 0) try w.print("{s}/", .{self.instance_name});
        if (self.upload_uuid) |uuid| try w.print("uploads/{s}/", .{uuid});
        switch (self.compressor) {
            .identity => try w.writeAll("blobs/"),
            else => |c| try w.print("compressed-blobs/{s}/", .{c.segment()}),
        }
        try w.print("{s}/{d}", .{ self.hash, self.size_bytes });
        return out.toOwnedSlice();
    }
};

pub const ResourceOptions = struct {
    instance_name: []const u8 = "",
    compressor: Compressor = .identity,
};

/// Resource name for ByteStream.Read of a blob. Caller owns the result.
pub fn readResourceName(allocator: std.mem.Allocator, hash: []const u8, size_bytes: u64, options: ResourceOptions) ![]u8 {
    return (Resource{ .instance_name = options.instance_name, .compressor = options.compressor, .hash = hash, .size_bytes = size_bytes }).allocName(allocator);
}

/// Resource name for ByteStream.Write of a blob. `upload_uuid` comes from
/// `newUploadUuid`. Caller owns the result.
pub fn writeResourceName(allocator: std.mem.Allocator, upload_uuid: []const u8, hash: []const u8, size_bytes: u64, options: ResourceOptions) ![]u8 {
    return (Resource{ .instance_name = options.instance_name, .upload_uuid = upload_uuid, .compressor = options.compressor, .hash = hash, .size_bytes = size_bytes }).allocName(allocator);
}

/// A random version 4 UUID in canonical lowercase form.
pub fn newUploadUuid(io: std.Io) [36]u8 {
    var bytes: [16]u8 = undefined;
    io.random(&bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    var out: [36]u8 = undefined;
    const hex = "0123456789abcdef";
    var o: usize = 0;
    for (bytes, 0..) |byte, i| {
        if (i == 4 or i == 6 or i == 8 or i == 10) {
            out[o] = '-';
            o += 1;
        }
        out[o] = hex[byte >> 4];
        out[o + 1] = hex[byte & 0x0f];
        o += 2;
    }
    return out;
}

/// Parses a `blobs` or `compressed-blobs` resource name without allocating.
/// The result borrows from `resource_name`. Unlike `parseBlobResource`, the
/// hash is not decoded, so any digest length is accepted.
pub fn parseResource(resource_name: []const u8) Error!Resource {
    var segments: [64]Segment = undefined;
    var count: usize = 0;
    var start: usize = 0;
    while (true) {
        const end = std.mem.indexOfScalarPos(u8, resource_name, start, '/') orelse resource_name.len;
        if (end == start) return error.InvalidResourceName;
        if (count == segments.len) return error.InvalidResourceName;
        segments[count] = .{ .start = start, .end = end };
        count += 1;
        if (end == resource_name.len) break;
        start = end + 1;
    }

    const segs = segments[0..count];
    for (segs, 0..) |segment, i| {
        const name = slice(resource_name, segment);
        var compressor: Compressor = .identity;
        var tail: usize = undefined;
        if (std.mem.eql(u8, name, "blobs")) {
            tail = i + 1;
        } else if (std.mem.eql(u8, name, "compressed-blobs")) {
            if (i + 1 >= segs.len) return error.InvalidResourceName;
            const value = slice(resource_name, segs[i + 1]);
            compressor = if (std.mem.eql(u8, value, "zstd")) .zstd else return error.InvalidResourceName;
            tail = i + 2;
        } else continue;
        if (tail + 2 != segs.len) return error.InvalidResourceName;

        const hash = slice(resource_name, segs[tail]);
        for (hash) |ch| if (!std.ascii.isHex(ch)) return error.InvalidResourceName;
        const size = std.fmt.parseInt(u64, slice(resource_name, segs[tail + 1]), 10) catch return error.InvalidSize;

        var upload_uuid: ?[]const u8 = null;
        var prefix_end = i;
        if (i >= 2 and std.mem.eql(u8, slice(resource_name, segs[i - 2]), "uploads")) {
            upload_uuid = slice(resource_name, segs[i - 1]);
            prefix_end = i - 2;
        }
        return .{
            .instance_name = if (prefix_end == 0) "" else resource_name[0 .. segs[prefix_end].start - 1],
            .upload_uuid = upload_uuid,
            .compressor = compressor,
            .hash = hash,
            .size_bytes = size,
        };
    }
    return error.InvalidResourceName;
}

pub const ReadRequest = struct {
    resource_name: []const u8 = "",
    read_offset: i64 = 0,
    read_limit: i64 = 0,

    pub fn encode(self: ReadRequest, writer: *protobuf.Writer) !void {
        if (self.resource_name.len != 0) try writer.writeStringField(1, self.resource_name);
        if (self.read_offset != 0) try writer.writeInt64Field(2, self.read_offset);
        if (self.read_limit != 0) try writer.writeInt64Field(3, self.read_limit);
    }

    pub fn decode(reader: *protobuf.Reader) !ReadRequest {
        var out: ReadRequest = .{};
        while (try reader.next()) |tag| {
            switch (tag.field_number) {
                1 => out.resource_name = try reader.readString(),
                2 => out.read_offset = try reader.readInt64(),
                3 => out.read_limit = try reader.readInt64(),
                else => try reader.skipField(tag.wire_type),
            }
        }
        return out;
    }
};

pub const ReadResponse = struct {
    data: []const u8 = "",

    pub fn encode(self: ReadResponse, writer: *protobuf.Writer) !void {
        if (self.data.len != 0) try writer.writeBytesField(10, self.data);
    }

    pub fn decode(reader: *protobuf.Reader) !ReadResponse {
        var out: ReadResponse = .{};
        while (try reader.next()) |tag| {
            switch (tag.field_number) {
                10 => out.data = try reader.readBytes(),
                else => try reader.skipField(tag.wire_type),
            }
        }
        return out;
    }
};

pub const WriteRequest = struct {
    resource_name: []const u8 = "",
    write_offset: i64 = 0,
    finish_write: bool = false,
    data: []const u8 = "",

    pub fn encode(self: WriteRequest, writer: *protobuf.Writer) !void {
        if (self.resource_name.len != 0) try writer.writeStringField(1, self.resource_name);
        if (self.write_offset != 0) try writer.writeInt64Field(2, self.write_offset);
        if (self.finish_write) try writer.writeBoolField(3, true);
        if (self.data.len != 0) try writer.writeBytesField(10, self.data);
    }

    pub fn decode(reader: *protobuf.Reader) !WriteRequest {
        var out: WriteRequest = .{};
        while (try reader.next()) |tag| {
            switch (tag.field_number) {
                1 => out.resource_name = try reader.readString(),
                2 => out.write_offset = try reader.readInt64(),
                3 => out.finish_write = try reader.readBool(),
                10 => out.data = try reader.readBytes(),
                else => try reader.skipField(tag.wire_type),
            }
        }
        return out;
    }
};

pub const WriteResponse = struct {
    committed_size: i64 = 0,

    pub fn encode(self: WriteResponse, writer: *protobuf.Writer) !void {
        if (self.committed_size != 0) try writer.writeInt64Field(1, self.committed_size);
    }

    pub fn decode(reader: *protobuf.Reader) !WriteResponse {
        var out: WriteResponse = .{};
        while (try reader.next()) |tag| {
            switch (tag.field_number) {
                1 => out.committed_size = try reader.readInt64(),
                else => try reader.skipField(tag.wire_type),
            }
        }
        return out;
    }
};

test "parseBlobResource accepts upload and non-upload resource names" {
    const digest = cas.Digest.fromBytes("hello");
    var hash: [64]u8 = undefined;
    _ = digest.formatHex(&hash);

    const plain_name = try std.fmt.allocPrint(
        std.testing.allocator,
        "instance/blobs/{s}/{d}",
        .{ &hash, digest.size_bytes },
    );
    defer std.testing.allocator.free(plain_name);
    const plain = try parseBlobResource(std.testing.allocator, plain_name);
    try std.testing.expectEqualStrings("instance", plain.instance_name);
    try std.testing.expectEqual(@as(?[]const u8, null), plain.upload_uuid);
    try std.testing.expect(digest.eql(plain.digest));

    const upload_name = try std.fmt.allocPrint(
        std.testing.allocator,
        "instance/uploads/uuid-1/blobs/{s}/{d}",
        .{ &hash, digest.size_bytes },
    );
    defer std.testing.allocator.free(upload_name);
    const upload = try parseBlobResource(std.testing.allocator, upload_name);
    try std.testing.expectEqualStrings("instance", upload.instance_name);
    try std.testing.expectEqualStrings("uuid-1", upload.upload_uuid.?);
    try std.testing.expect(digest.eql(upload.digest));
}

test "ByteStream messages round-trip borrowed protobuf views" {
    const write_request: WriteRequest = .{
        .resource_name = "uploads/u/blobs/hash/4",
        .write_offset = 1,
        .finish_write = true,
        .data = "data",
    };

    const encoded = try @import("reapi.zig").encodeAlloc(std.testing.allocator, write_request);
    defer std.testing.allocator.free(encoded);

    var reader = protobuf.Reader.init(encoded);
    const decoded = try WriteRequest.decode(&reader);
    try std.testing.expectEqualStrings(write_request.resource_name, decoded.resource_name);
    try std.testing.expectEqual(write_request.write_offset, decoded.write_offset);
    try std.testing.expect(decoded.finish_write);
    try std.testing.expectEqualStrings(write_request.data, decoded.data);

    const response_encoded = try @import("reapi.zig").encodeAlloc(
        std.testing.allocator,
        WriteResponse{ .committed_size = 4 },
    );
    defer std.testing.allocator.free(response_encoded);
    var response_reader = protobuf.Reader.init(response_encoded);
    const response = try WriteResponse.decode(&response_reader);
    try std.testing.expectEqual(@as(i64, 4), response.committed_size);
}

test "client resource names round-trip for blobs and compressed-blobs" {
    const allocator = std.testing.allocator;
    const hash = "0bcd" ** 16;
    const uuid = newUploadUuid(std.testing.io);

    const cases = [_]struct { resource: Resource, text: []const u8 }{
        .{ .resource = .{ .hash = hash, .size_bytes = 5 }, .text = "blobs/" ++ hash ++ "/5" },
        .{ .resource = .{ .instance_name = "a/b", .compressor = .zstd, .hash = hash, .size_bytes = 12345678 }, .text = "a/b/compressed-blobs/zstd/" ++ hash ++ "/12345678" },
        .{ .resource = .{ .instance_name = "main", .upload_uuid = &uuid, .compressor = .zstd, .hash = hash, .size_bytes = 0 }, .text = "" },
        .{ .resource = .{ .upload_uuid = &uuid, .hash = hash, .size_bytes = 7 }, .text = "" },
    };
    for (cases) |case| {
        const name = try case.resource.allocName(allocator);
        defer allocator.free(name);
        if (case.text.len > 0) try std.testing.expectEqualStrings(case.text, name);
        const parsed = try parseResource(name);
        try std.testing.expectEqualStrings(case.resource.instance_name, parsed.instance_name);
        try std.testing.expectEqual(case.resource.compressor, parsed.compressor);
        try std.testing.expectEqualStrings(case.resource.hash, parsed.hash);
        try std.testing.expectEqual(case.resource.size_bytes, parsed.size_bytes);
        if (case.resource.upload_uuid) |expected| {
            try std.testing.expectEqualStrings(expected, parsed.upload_uuid.?);
        } else try std.testing.expect(parsed.upload_uuid == null);
    }

    const read_name = try readResourceName(allocator, hash, 9, .{ .instance_name = "x", .compressor = .zstd });
    defer allocator.free(read_name);
    try std.testing.expectEqualStrings("x/compressed-blobs/zstd/" ++ hash ++ "/9", read_name);
    const write_name = try writeResourceName(allocator, &uuid, hash, 9, .{ .compressor = .zstd });
    defer allocator.free(write_name);
    try std.testing.expectEqualStrings("uploads/" ++ uuid ++ "/compressed-blobs/zstd/" ++ hash ++ "/9", write_name);
}

test "parseResource rejects malformed names" {
    const hash = "0bcd" ** 16;
    const bad = [_][]const u8{
        "",
        "blobs/" ++ hash,
        "blobs/" ++ hash ++ "/5/extra",
        "compressed-blobs/deflate/" ++ hash ++ "/5",
        "compressed-blobs/zstd/" ++ hash,
        "a//blobs/" ++ hash ++ "/5",
        "blobs/not-hex/5",
        "instance/actions/" ++ hash ++ "/5",
    };
    for (bad) |name| try std.testing.expectError(error.InvalidResourceName, parseResource(name));
    try std.testing.expectError(error.InvalidSize, parseResource("blobs/" ++ hash ++ "/-1"));
}

test "upload UUIDs are random version 4 UUIDs" {
    const a = newUploadUuid(std.testing.io);
    const b = newUploadUuid(std.testing.io);
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
    try std.testing.expectEqual(@as(u8, '4'), a[14]);
    try std.testing.expect(std.mem.indexOfScalar(u8, "89ab", a[19]) != null);
    for (a, 0..) |ch, i| {
        if (i == 8 or i == 13 or i == 18 or i == 23) try std.testing.expectEqual(@as(u8, '-'), ch) else try std.testing.expect(std.ascii.isHex(ch));
    }
}
