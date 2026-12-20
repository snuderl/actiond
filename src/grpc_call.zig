const std = @import("std");
const body_sink = @import("body_sink.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");

pub const authorization_header = "authorization";
pub const buildbuddy_api_key_header = "x-buildbuddy-api-key";
pub const request_metadata_header = "build.bazel.remote.execution.v2.requestmetadata-bin";
pub const grpc_timeout_header = "grpc-timeout";
pub const grpc_status_details_header = "grpc-status-details-bin";

/// Raw request header values a handler may need: credentials and metadata to
/// forward upstream, and the client deadline. Values are owned copies, freed
/// with the HTTP/2 stream. `-bin` values are still base64-encoded.
pub const RequestContext = struct {
    authorization: ?[]u8 = null,
    buildbuddy_api_key: ?[]u8 = null,
    request_metadata_bin: ?[]u8 = null,
    grpc_timeout: ?[]u8 = null,

    /// Keeps a copy of `value` if `name` is one of the captured headers.
    pub fn capture(
        self: *RequestContext,
        allocator: std.mem.Allocator,
        name: []const u8,
        value: []const u8,
    ) !void {
        const slot = self.slotFor(name) orelse return;
        const copy = try allocator.dupe(u8, value);
        if (slot.*) |old| allocator.free(old);
        slot.* = copy;
    }

    pub fn deinit(self: *RequestContext, allocator: std.mem.Allocator) void {
        inline for (.{ "authorization", "buildbuddy_api_key", "request_metadata_bin", "grpc_timeout" }) |field| {
            if (@field(self, field)) |value| allocator.free(value);
        }
        self.* = .{};
    }

    fn slotFor(self: *RequestContext, name: []const u8) ?*?[]u8 {
        if (std.mem.eql(u8, name, authorization_header)) return &self.authorization;
        if (std.mem.eql(u8, name, buildbuddy_api_key_header)) return &self.buildbuddy_api_key;
        if (std.mem.eql(u8, name, request_metadata_header)) return &self.request_metadata_bin;
        if (std.mem.eql(u8, name, grpc_timeout_header)) return &self.grpc_timeout;
        return null;
    }
};

/// A gRPC status set by a handler, sent in place of the status the server
/// would map from the handler's returned error. `details_bin` is the encoded
/// `google.rpc.Status`, sent base64-encoded as `grpc-status-details-bin`.
pub const ResponseStatus = struct {
    code: ?reapi.StatusCode = null,
    message: []u8 = &.{},
    details_bin: []u8 = &.{},

    pub fn set(self: *ResponseStatus, allocator: std.mem.Allocator, status: reapi.Status) !void {
        const message = try allocator.dupe(u8, status.message);
        errdefer allocator.free(message);
        const details_bin: []u8 = if (status.details.len == 0)
            &.{}
        else
            try protobuf.encodeAlloc(allocator, status);
        self.deinit(allocator);
        self.* = .{ .code = status.code, .message = message, .details_bin = details_bin };
    }

    pub fn deinit(self: *ResponseStatus, allocator: std.mem.Allocator) void {
        allocator.free(self.message);
        allocator.free(self.details_bin);
        self.* = .{};
    }
};

/// One gRPC request as seen by a `Dispatcher` handler. `writer` is set for
/// server-streaming methods; `cancellation` is set when the stream can be
/// cancelled by RST_STREAM or connection loss.
pub const Call = struct {
    method: []const u8,
    body: []const u8 = "",
    ctx: *const RequestContext,
    writer: ?body_sink.Writer = null,
    cancellation: ?*const std.atomic.Value(bool) = null,
    status: ?*ResponseStatus = null,

    /// Records `status` (including its details) as this call's gRPC status and
    /// returns `error.GrpcStatus` for the handler to return.
    pub fn fail(
        self: Call,
        allocator: std.mem.Allocator,
        status: reapi.Status,
    ) error{ GrpcStatus, OutOfMemory } {
        const out = self.status orelse return error.GrpcStatus;
        out.set(allocator, status) catch return error.OutOfMemory;
        return error.GrpcStatus;
    }
};

test "RequestContext keeps owned copies of forwarded headers only" {
    var ctx = RequestContext{};
    defer ctx.deinit(std.testing.allocator);

    var value = "Bearer one".*;
    try ctx.capture(std.testing.allocator, authorization_header, &value);
    try ctx.capture(std.testing.allocator, authorization_header, "Bearer two");
    try ctx.capture(std.testing.allocator, buildbuddy_api_key_header, "key");
    try ctx.capture(std.testing.allocator, request_metadata_header, "CgQ");
    try ctx.capture(std.testing.allocator, grpc_timeout_header, "10S");
    try ctx.capture(std.testing.allocator, "user-agent", "bazel");
    @memset(&value, 'x');

    try std.testing.expectEqualStrings("Bearer two", ctx.authorization.?);
    try std.testing.expectEqualStrings("key", ctx.buildbuddy_api_key.?);
    try std.testing.expectEqualStrings("CgQ", ctx.request_metadata_bin.?);
    try std.testing.expectEqualStrings("10S", ctx.grpc_timeout.?);
}

test "Call.fail records the status and its encoded details" {
    var response_status = ResponseStatus{};
    defer response_status.deinit(std.testing.allocator);
    const ctx = RequestContext{};
    const call = Call{ .method = "/m", .ctx = &ctx, .status = &response_status };

    const failure = try (reapi.PreconditionFailure{
        .violations = &.{.{ .type = reapi.PreconditionFailure.missing, .subject = "blobs/abc/1" }},
    }).toAny(std.testing.allocator);
    defer std.testing.allocator.free(failure.value);
    const status = reapi.Status{
        .code = .failed_precondition,
        .message = "missing input",
        .details = &.{failure},
    };

    try std.testing.expectEqual(error.GrpcStatus, call.fail(std.testing.allocator, status));
    try std.testing.expectEqual(reapi.StatusCode.failed_precondition, response_status.code.?);
    try std.testing.expectEqualStrings("missing input", response_status.message);
    const expected = try protobuf.encodeAlloc(std.testing.allocator, status);
    defer std.testing.allocator.free(expected);
    try std.testing.expectEqualSlices(u8, expected, response_status.details_bin);

    const without_sink = Call{ .method = "/m", .ctx = &ctx };
    try std.testing.expectEqual(error.GrpcStatus, without_sink.fail(std.testing.allocator, status));
}
