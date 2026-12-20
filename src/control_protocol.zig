const std = @import("std");

pub const Error = error{
    InvalidCallKind,
    MessageTooLarge,
    UnexpectedEof,
};

const magic = "ACTD";
const version: u8 = 1;
pub const encoded_header_len = 18;
const max_message_bytes = 512 * 1024 * 1024;
pub const actiondfs_stats_method = "/actiond.internal.Guest/ActiondfsStats";
/// Host to guest at startup (and after a guest restart): the upstream tunnel is
/// enabled. Body: `encodeUpstreamConfig`. Response body: empty.
pub const configure_upstream_method = "/actiond.internal.Guest/ConfigureUpstream";
/// Debug: the guest dials the upstream through the tunnel, writes the request
/// body, half-closes, and returns every byte read until EOF.
pub const egress_echo_method = "/actiond.internal.Guest/EgressEcho";
/// Host to guest right before the host stops the VM: write the guest's dirty
/// pages (CAS blobs, ActionCache entries) to the disk image and freeze the CAS
/// filesystem, so nothing is written after the flush. The guest cannot write
/// to /cas afterwards. Body and response body: empty.
pub const sync_method = "/actiond.internal.Guest/Sync";

/// DNS names are at most 253 bytes; IPv6 literals are shorter.
pub const max_upstream_host_len = 253;
const upstream_config_port_len = 2;

pub const UpstreamConfigError = error{InvalidUpstreamConfig};

/// The upstream address the host tunnel dials. `host` is also the TLS SNI name.
pub const UpstreamConfig = struct {
    host: []const u8,
    port: u16,

    pub fn validate(self: UpstreamConfig) UpstreamConfigError!void {
        if (self.port == 0) return error.InvalidUpstreamConfig;
        if (self.host.len == 0 or self.host.len > max_upstream_host_len) return error.InvalidUpstreamConfig;
        for (self.host) |c| {
            if (c <= ' ' or c >= 0x7f) return error.InvalidUpstreamConfig;
        }
    }
};

pub const max_upstream_config_len = upstream_config_port_len + max_upstream_host_len;

/// Wire form: port (u16 little-endian) followed by the host bytes.
pub fn encodeUpstreamConfig(out: *[max_upstream_config_len]u8, config: UpstreamConfig) UpstreamConfigError![]const u8 {
    try config.validate();
    std.mem.writeInt(u16, out[0..upstream_config_port_len], config.port, .little);
    @memcpy(out[upstream_config_port_len..][0..config.host.len], config.host);
    return out[0 .. upstream_config_port_len + config.host.len];
}

/// Borrows `host` from `body`.
pub fn decodeUpstreamConfig(body: []const u8) UpstreamConfigError!UpstreamConfig {
    if (body.len <= upstream_config_port_len) return error.InvalidUpstreamConfig;
    const config: UpstreamConfig = .{
        .port = std.mem.readInt(u16, body[0..upstream_config_port_len], .little),
        .host = body[upstream_config_port_len..],
    };
    try config.validate();
    return config;
}

pub const CallKind = enum(u8) {
    unary = 0,
};

pub const Request = struct {
    kind: CallKind,
    method: []const u8,
    body: []const u8,
};

pub const Response = struct {
    status: Status,
    body: []const u8,
};

pub const Status = enum(u8) {
    ok = 0,
    application_error = 1,
};

pub const Header = struct {
    tag: u8,
    method_len: u32,
    body_len: u64,

    pub fn payloadLen(self: Header) !usize {
        if (self.body_len > max_message_bytes) return error.MessageTooLarge;
        return @as(usize, self.method_len) + @as(usize, @intCast(self.body_len));
    }
};

pub fn encodeRequestAlloc(allocator: std.mem.Allocator, request: Request) ![]u8 {
    return encodeAlloc(allocator, @intFromEnum(request.kind), request.method, request.body);
}

pub fn encodeRequestHeader(out: *[encoded_header_len]u8, request: Request) !void {
    try encodeHeader(out, @intFromEnum(request.kind), request.method.len, request.body.len);
}

pub fn decodeRequest(bytes: []const u8) !Request {
    const decoded = try decode(bytes);
    return .{
        .kind = try decodeCallKind(decoded.tag),
        .method = decoded.method,
        .body = decoded.body,
    };
}

pub fn decodeCallKind(tag: u8) !CallKind {
    return decodeEnum(CallKind, tag);
}

pub fn encodeResponseAlloc(allocator: std.mem.Allocator, response: Response) ![]u8 {
    return encodeAlloc(allocator, @intFromEnum(response.status), "", response.body);
}

pub fn encodeResponseHeader(out: *[encoded_header_len]u8, response: Response) !void {
    try encodeHeader(out, @intFromEnum(response.status), 0, response.body.len);
}

pub fn decodeResponse(bytes: []const u8) !Response {
    const decoded = try decode(bytes);
    return .{
        .status = try decodeEnum(Status, decoded.tag),
        .body = decoded.body,
    };
}

fn decodeEnum(comptime Enum: type, tag: u8) !Enum {
    inline for (@typeInfo(Enum).@"enum".fields) |field| {
        if (field.value == tag) return @enumFromInt(tag);
    }
    return error.InvalidCallKind;
}

fn encodeAlloc(
    allocator: std.mem.Allocator,
    tag: u8,
    method: []const u8,
    body: []const u8,
) ![]u8 {
    const total_len = encoded_header_len + method.len + body.len;
    var out = try allocator.alloc(u8, total_len);
    try encodeHeader(out[0..encoded_header_len], tag, method.len, body.len);
    @memcpy(out[encoded_header_len..][0..method.len], method);
    @memcpy(out[encoded_header_len + method.len ..][0..body.len], body);
    return out;
}

fn encodeHeader(out: []u8, tag: u8, method_len: usize, body_len: usize) !void {
    std.debug.assert(out.len >= encoded_header_len);
    if (method_len > std.math.maxInt(u32)) return error.MessageTooLarge;
    if (body_len > max_message_bytes) return error.MessageTooLarge;

    @memcpy(out[0..4], magic);
    out[4] = version;
    out[5] = tag;
    std.mem.writeInt(u32, out[6..10], @intCast(method_len), .little);
    std.mem.writeInt(u64, out[10..18], @intCast(body_len), .little);
}

const Decoded = struct {
    tag: u8,
    method: []const u8,
    body: []const u8,
};

fn decode(bytes: []const u8) !Decoded {
    const header = try decodeHeader(bytes);
    if (header.body_len > max_message_bytes) return error.MessageTooLarge;

    const method_start = encoded_header_len;
    const body_start = method_start + @as(usize, header.method_len);
    const end = body_start + @as(usize, @intCast(header.body_len));
    if (end > bytes.len) return error.UnexpectedEof;

    return .{
        .tag = header.tag,
        .method = bytes[method_start..body_start],
        .body = bytes[body_start..end],
    };
}

pub fn decodeHeader(bytes: []const u8) !Header {
    if (bytes.len < encoded_header_len) return error.UnexpectedEof;
    if (!std.mem.eql(u8, bytes[0..4], magic)) return error.InvalidCallKind;
    if (bytes[4] != version) return error.InvalidCallKind;

    const header: Header = .{
        .tag = bytes[5],
        .method_len = std.mem.readInt(u32, bytes[6..10], .little),
        .body_len = std.mem.readInt(u64, bytes[10..18], .little),
    };
    const body_len = header.body_len;
    if (body_len > max_message_bytes) return error.MessageTooLarge;
    return header;
}

test "control protocol round-trips request envelope" {
    const encoded = try encodeRequestAlloc(std.testing.allocator, .{
        .kind = .unary,
        .method = actiondfs_stats_method,
        .body = "",
    });
    defer std.testing.allocator.free(encoded);

    const decoded = try decodeRequest(encoded);
    try std.testing.expectEqual(CallKind.unary, decoded.kind);
    try std.testing.expectEqualStrings(actiondfs_stats_method, decoded.method);
    try std.testing.expectEqualStrings("", decoded.body);
}

test "upstream config round-trips host and port" {
    var buffer: [max_upstream_config_len]u8 = undefined;
    const encoded = try encodeUpstreamConfig(&buffer, .{ .host = "remote.buildbuddy.io", .port = 443 });
    try std.testing.expectEqual(@as(usize, 2 + "remote.buildbuddy.io".len), encoded.len);

    const decoded = try decodeUpstreamConfig(encoded);
    try std.testing.expectEqualStrings("remote.buildbuddy.io", decoded.host);
    try std.testing.expectEqual(@as(u16, 443), decoded.port);

    const longest = "a" ** max_upstream_host_len;
    const decoded_longest = try decodeUpstreamConfig(try encodeUpstreamConfig(&buffer, .{ .host = longest, .port = 65535 }));
    try std.testing.expectEqualStrings(longest, decoded_longest.host);
    try std.testing.expectEqual(@as(u16, 65535), decoded_longest.port);
}

test "upstream config rejects empty, oversized and malformed values" {
    var buffer: [max_upstream_config_len]u8 = undefined;
    try std.testing.expectError(error.InvalidUpstreamConfig, encodeUpstreamConfig(&buffer, .{ .host = "", .port = 443 }));
    try std.testing.expectError(error.InvalidUpstreamConfig, encodeUpstreamConfig(&buffer, .{ .host = "example.com", .port = 0 }));
    try std.testing.expectError(error.InvalidUpstreamConfig, encodeUpstreamConfig(&buffer, .{ .host = "a" ** (max_upstream_host_len + 1), .port = 443 }));
    try std.testing.expectError(error.InvalidUpstreamConfig, encodeUpstreamConfig(&buffer, .{ .host = "bad host", .port = 443 }));

    try std.testing.expectError(error.InvalidUpstreamConfig, decodeUpstreamConfig(""));
    try std.testing.expectError(error.InvalidUpstreamConfig, decodeUpstreamConfig(&.{ 0xbb, 0x01 }));
    try std.testing.expectError(error.InvalidUpstreamConfig, decodeUpstreamConfig(&.{ 0x00, 0x00, 'h' }));
    try std.testing.expectError(error.InvalidUpstreamConfig, decodeUpstreamConfig(&.{ 0xbb, 0x01, 'h', 0 }));
}

test "control protocol round-trips response envelope" {
    const encoded = try encodeResponseAlloc(std.testing.allocator, .{
        .status = .ok,
        .body = "response-records",
    });
    defer std.testing.allocator.free(encoded);

    const decoded = try decodeResponse(encoded);
    try std.testing.expectEqual(Status.ok, decoded.status);
    try std.testing.expectEqualStrings("response-records", decoded.body);
}
