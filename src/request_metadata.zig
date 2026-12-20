//! Decodes REAPI `RequestMetadata` from the
//! `build.bazel.remote.execution.v2.requestmetadata-bin` header (hybrid task
//! 1.6). Used for routing (mnemonic, target label) and per-invocation
//! fairness and reporting (tool invocation id). The raw header is forwarded
//! upstream unchanged; this decoding is for local decisions only.
//!
//! Decoding never fails a request: a missing, non-base64 or malformed value
//! yields empty metadata (every field "").
const std = @import("std");
const grpc_call = @import("grpc_call.zig");
const protobuf = @import("protobuf_wire.zig");

/// Header values longer than this are ignored (Bazel's are a few hundred bytes).
pub const max_encoded_len = 16 * 1024;

/// Every string borrows from the buffer it was decoded from. Empty means
/// absent.
pub const RequestMetadata = struct {
    tool_name: []const u8 = "",
    tool_version: []const u8 = "",
    action_id: []const u8 = "",
    tool_invocation_id: []const u8 = "",
    correlated_invocations_id: []const u8 = "",
    action_mnemonic: []const u8 = "",
    target_id: []const u8 = "",
    configuration_id: []const u8 = "",

    pub fn isEmpty(self: RequestMetadata) bool {
        inline for (@typeInfo(RequestMetadata).@"struct".fields) |field| {
            if (@field(self, field.name).len != 0) return false;
        }
        return true;
    }
};

/// Metadata plus the decoded bytes its strings point into. Free with `deinit`
/// using the allocator passed to `fromContext`/`fromBase64`.
pub const Decoded = struct {
    metadata: RequestMetadata = .{},
    buffer: []u8 = &.{},

    pub fn deinit(self: *Decoded, allocator: std.mem.Allocator) void {
        allocator.free(self.buffer);
        self.* = .{};
    }
};

/// Decodes `ctx.request_metadata_bin`. Never fails; see the module comment.
pub fn fromContext(allocator: std.mem.Allocator, ctx: *const grpc_call.RequestContext) Decoded {
    const encoded = ctx.request_metadata_bin orelse return .{};
    return fromBase64(allocator, encoded);
}

/// Decodes a base64 (padded or unpadded) RequestMetadata header value.
/// Never fails; out of memory also yields empty metadata.
pub fn fromBase64(allocator: std.mem.Allocator, encoded: []const u8) Decoded {
    const trimmed = std.mem.trim(u8, encoded, " \t");
    if (trimmed.len == 0 or trimmed.len > max_encoded_len) return .{};
    const unpadded = std.mem.trimEnd(u8, trimmed, "=");
    const decoder = std.base64.standard_no_pad.Decoder;
    const size = decoder.calcSizeForSlice(unpadded) catch return .{};
    const buffer = allocator.alloc(u8, size) catch return .{};
    decoder.decode(buffer, unpadded) catch {
        allocator.free(buffer);
        return .{};
    };
    const metadata = decodeBytes(buffer) catch {
        allocator.free(buffer);
        return .{};
    };
    return .{ .metadata = metadata, .buffer = buffer };
}

/// Decodes serialized RequestMetadata. Strings borrow from `bytes`.
pub fn decodeBytes(bytes: []const u8) !RequestMetadata {
    var out: RequestMetadata = .{};
    var reader = protobuf.Reader.init(bytes);
    while (try reader.next()) |tag| {
        switch (tag.field_number) {
            1 => {
                var nested = try reader.readMessage();
                while (try nested.next()) |inner| {
                    switch (inner.field_number) {
                        1 => out.tool_name = try nested.readString(),
                        2 => out.tool_version = try nested.readString(),
                        else => try nested.skipField(inner.wire_type),
                    }
                }
            },
            2 => out.action_id = try reader.readString(),
            3 => out.tool_invocation_id = try reader.readString(),
            4 => out.correlated_invocations_id = try reader.readString(),
            5 => out.action_mnemonic = try reader.readString(),
            6 => out.target_id = try reader.readString(),
            7 => out.configuration_id = try reader.readString(),
            else => try reader.skipField(tag.wire_type),
        }
    }
    return out;
}

/// An unpadded header value as Bazel 9 sends it for a KotlinCompile action.
const bazel_header = "Cg4KBWJhemVsEgU5LjAuMBI/OGYxYTVjN2UyYjNkNGY2MDcxODI5M2E0YjVjNmQ3ZThmOTAxMTIyMzM0NDU1NjY3Nzg4OTkwMGFhYmJjY2RkGiQ0ZTJmOGExMC0zYjVjLTRkNmUtOWY3MC04MTkyYTNiNGM1ZDYiJDBjMWQyZTNmLTRhNWItNGM2ZC04ZTdmLTlhMGIxYzJkM2U0ZioNS290bGluQ29tcGlsZTIhLy9zcmMvbWFpbi9rb3RsaW4vY29tL2V4YW1wbGU6bGliOkA5YTBmM2MyYjFlNGQ1ZjZhN2I4YzlkMGUxZjJhM2I0YzVkNmU3ZjgwOTFhMmIzYzRkNWU2ZjcwODE5MmEzYjRj";

test "fromContext decodes a Bazel RequestMetadata header" {
    var ctx = grpc_call.RequestContext{};
    defer ctx.deinit(std.testing.allocator);
    try ctx.capture(std.testing.allocator, grpc_call.request_metadata_header, bazel_header);

    var decoded = fromContext(std.testing.allocator, &ctx);
    defer decoded.deinit(std.testing.allocator);
    const metadata = decoded.metadata;
    try std.testing.expectEqualStrings("bazel", metadata.tool_name);
    try std.testing.expectEqualStrings("9.0.0", metadata.tool_version);
    try std.testing.expectEqualStrings("8f1a5c7e2b3d4f60718293a4b5c6d7e8f9011223344556677889900aabbccdd", metadata.action_id);
    try std.testing.expectEqualStrings("4e2f8a10-3b5c-4d6e-9f70-8192a3b4c5d6", metadata.tool_invocation_id);
    try std.testing.expectEqualStrings("0c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f", metadata.correlated_invocations_id);
    try std.testing.expectEqualStrings("KotlinCompile", metadata.action_mnemonic);
    try std.testing.expectEqualStrings("//src/main/kotlin/com/example:lib", metadata.target_id);
    try std.testing.expectEqualStrings("9a0f3c2b1e4d5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c", metadata.configuration_id);
}

test "fromBase64 accepts padded values and skips unknown fields" {
    var writer = protobuf.Writer.init(std.testing.allocator);
    defer writer.deinit();
    try writer.writeStringField(5, "Javac");
    try writer.writeInt64Field(42, 7);
    // 16 bytes in all, so the standard encoding ends in "==".
    try writer.writeStringField(3, "invo");
    const bytes = writer.writtenBytes();

    var padded: [64]u8 = undefined;
    const text = std.base64.standard.Encoder.encode(&padded, bytes);
    try std.testing.expect(std.mem.endsWith(u8, text, "="));

    var decoded = fromBase64(std.testing.allocator, text);
    defer decoded.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("Javac", decoded.metadata.action_mnemonic);
    try std.testing.expectEqualStrings("invo",decoded.metadata.tool_invocation_id);
    try std.testing.expectEqualStrings("", decoded.metadata.target_id);
}

test "absent or malformed metadata is empty, not an error" {
    const ctx = grpc_call.RequestContext{};
    var absent = fromContext(std.testing.allocator, &ctx);
    defer absent.deinit(std.testing.allocator);
    try std.testing.expect(absent.metadata.isEmpty());

    const cases = [_][]const u8{
        "",
        "not base64!",
        "Cg4KBWJhemVs", // valid base64, truncated message
        "/////w", // varint that never ends
    };
    for (cases) |case| {
        var decoded = fromBase64(std.testing.allocator, case);
        defer decoded.deinit(std.testing.allocator);
        try std.testing.expect(decoded.metadata.isEmpty());
        try std.testing.expectEqual(@as(usize, 0), decoded.buffer.len);
    }

    const huge = try std.testing.allocator.alloc(u8, max_encoded_len + 4);
    defer std.testing.allocator.free(huge);
    @memset(huge, 'A');
    var too_long = fromBase64(std.testing.allocator, huge);
    defer too_long.deinit(std.testing.allocator);
    try std.testing.expect(too_long.metadata.isEmpty());
}

test "out of memory yields empty metadata" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var decoded = fromBase64(failing.allocator(), bazel_header);
    defer decoded.deinit(failing.allocator());
    try std.testing.expect(decoded.metadata.isEmpty());
}
