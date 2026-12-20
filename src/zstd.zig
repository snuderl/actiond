const std = @import("std");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

const magic = [_]u8{ 0x28, 0xb5, 0x2f, 0xfd };

/// One-shot decompression of a single frame that records its content size.
/// Returns `error.UnknownZstdContentSize` for frames without one; use
/// `decompressStreamAlloc` or `Decompressor` for those.
pub fn decompressAlloc(
    allocator: std.mem.Allocator,
    compressed: []const u8,
    max_raw_bytes: u64,
) ![]u8 {
    const content_size = ZSTD_getFrameContentSize(compressed.ptr, compressed.len);
    if (content_size == contentSizeError()) return error.InvalidZstdFrame;
    if (content_size == contentSizeUnknown()) return error.UnknownZstdContentSize;
    if (content_size > max_raw_bytes) return error.FileTooBig;

    const raw = try allocator.alloc(u8, @intCast(content_size));
    errdefer allocator.free(raw);
    const actual_size = ZSTD_decompress(raw.ptr, raw.len, compressed.ptr, compressed.len);
    if (ZSTD_isError(actual_size) != 0 or actual_size != raw.len) return error.InvalidZstdFrame;
    return raw;
}

pub fn isFrame(bytes: []const u8) bool {
    return bytes.len >= magic.len and std.mem.eql(u8, bytes[0..magic.len], &magic);
}

pub const StreamError = error{
    ZstdOutOfMemory,
    InvalidZstdFrame,
    /// `finish` was called in the middle of a frame.
    TruncatedZstdFrame,
    /// Decompressed output exceeded `Decompressor.max_output_bytes`.
    FileTooBig,
    WriteFailed,
};

/// Streaming compression into an `std.Io.Writer`. Produces one frame:
/// `update` any number of times, then `finish` once.
pub const Compressor = struct {
    ctx: *ZSTD_CCtx,

    pub const Options = struct {
        level: i32 = 3,
        /// Recorded in the frame header when known. `finish` fails if the
        /// input does not match.
        pledged_size: ?u64 = null,
    };

    pub fn init(options: Options) StreamError!Compressor {
        const ctx = ZSTD_createCCtx() orelse return error.ZstdOutOfMemory;
        errdefer _ = ZSTD_freeCCtx(ctx);
        if (ZSTD_isError(ZSTD_CCtx_setParameter(ctx, ZSTD_c_compressionLevel, options.level)) != 0) return error.InvalidZstdFrame;
        if (options.pledged_size) |size| {
            if (ZSTD_isError(ZSTD_CCtx_setPledgedSrcSize(ctx, size)) != 0) return error.InvalidZstdFrame;
        }
        return .{ .ctx = ctx };
    }

    pub fn deinit(self: *Compressor) void {
        _ = ZSTD_freeCCtx(self.ctx);
        self.* = undefined;
    }

    /// Compresses `input`; may buffer it internally.
    pub fn update(self: *Compressor, input: []const u8, out: *Writer) StreamError!void {
        var in: InBuffer = .{ .src = input.ptr, .size = input.len, .pos = 0 };
        while (in.pos < in.size) _ = try self.step(&in, out, ZSTD_e_continue);
    }

    /// Flushes remaining data and ends the frame.
    pub fn finish(self: *Compressor, out: *Writer) StreamError!void {
        var in: InBuffer = .{ .src = "", .size = 0, .pos = 0 };
        while (try self.step(&in, out, ZSTD_e_end) != 0) {}
    }

    fn step(self: *Compressor, in: *InBuffer, out: *Writer, end_op: c_int) StreamError!usize {
        var buf: [16 * 1024]u8 = undefined;
        var ob: OutBuffer = .{ .dst = &buf, .size = buf.len, .pos = 0 };
        const remaining = ZSTD_compressStream2(self.ctx, &ob, in, end_op);
        if (ZSTD_isError(remaining) != 0) return error.InvalidZstdFrame;
        try out.writeAll(buf[0..ob.pos]);
        return remaining;
    }
};

/// Streaming decompression into an `std.Io.Writer`. Accepts frames with or
/// without a recorded content size, and concatenated frames.
pub const Decompressor = struct {
    ctx: *ZSTD_DCtx,
    /// Output beyond this fails with `error.FileTooBig`.
    max_output_bytes: u64,
    output_bytes: u64 = 0,
    /// True between frames (including before the first byte).
    at_frame_boundary: bool = true,

    pub fn init(max_output_bytes: u64) StreamError!Decompressor {
        const ctx = ZSTD_createDCtx() orelse return error.ZstdOutOfMemory;
        return .{ .ctx = ctx, .max_output_bytes = max_output_bytes };
    }

    pub fn deinit(self: *Decompressor) void {
        _ = ZSTD_freeDCtx(self.ctx);
        self.* = undefined;
    }

    /// Decompresses `input` (any split of the compressed stream).
    pub fn update(self: *Decompressor, input: []const u8, out: *Writer) StreamError!void {
        var buf: [16 * 1024]u8 = undefined;
        var in: InBuffer = .{ .src = input.ptr, .size = input.len, .pos = 0 };
        while (true) {
            var ob: OutBuffer = .{ .dst = &buf, .size = buf.len, .pos = 0 };
            const consumed_before = in.pos;
            const hint = ZSTD_decompressStream(self.ctx, &ob, &in);
            if (ZSTD_isError(hint) != 0) return error.InvalidZstdFrame;
            // A call that made no progress says nothing about frame state.
            if (in.pos != consumed_before or ob.pos != 0) self.at_frame_boundary = hint == 0;
            self.output_bytes += ob.pos;
            if (self.output_bytes > self.max_output_bytes) return error.FileTooBig;
            try out.writeAll(buf[0..ob.pos]);
            // A full output buffer may leave decoded data inside the context.
            if (in.pos == in.size and ob.pos < ob.size) return;
        }
    }

    /// Checks that the stream ended on a frame boundary.
    pub fn finish(self: *Decompressor) StreamError!void {
        if (!self.at_frame_boundary) return error.TruncatedZstdFrame;
    }
};

/// Compresses `raw` into one frame that records its content size.
pub fn compressAlloc(allocator: Allocator, raw: []const u8, level: i32) ![]u8 {
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    var compressor: Compressor = try .init(.{ .level = level, .pledged_size = raw.len });
    defer compressor.deinit();
    compressor.update(raw, &out.writer) catch |err| return mapAllocating(err);
    compressor.finish(&out.writer) catch |err| return mapAllocating(err);
    return out.toOwnedSlice();
}

/// Decompresses a complete stream, with or without recorded content sizes.
pub fn decompressStreamAlloc(allocator: Allocator, compressed: []const u8, max_raw_bytes: u64) ![]u8 {
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    var decompressor: Decompressor = try .init(max_raw_bytes);
    defer decompressor.deinit();
    decompressor.update(compressed, &out.writer) catch |err| return mapAllocating(err);
    try decompressor.finish();
    return out.toOwnedSlice();
}

/// `Writer.Allocating` only fails writes when allocation fails.
fn mapAllocating(err: StreamError) (StreamError || Allocator.Error) {
    return if (err == error.WriteFailed) error.OutOfMemory else err;
}

fn contentSizeUnknown() c_ulonglong {
    return std.math.maxInt(c_ulonglong);
}

fn contentSizeError() c_ulonglong {
    return std.math.maxInt(c_ulonglong) - 1;
}

const ZSTD_CCtx = opaque {};
const ZSTD_DCtx = opaque {};
const InBuffer = extern struct { src: ?*const anyopaque, size: usize, pos: usize };
const OutBuffer = extern struct { dst: ?*anyopaque, size: usize, pos: usize };
const ZSTD_c_compressionLevel: c_int = 100;
const ZSTD_e_continue: c_int = 0;
const ZSTD_e_end: c_int = 2;

extern fn ZSTD_getFrameContentSize(src: *const anyopaque, src_size: usize) c_ulonglong;
extern fn ZSTD_decompress(dst: *anyopaque, dst_capacity: usize, src: *const anyopaque, compressed_size: usize) usize;
extern fn ZSTD_isError(code: usize) c_uint;
extern fn ZSTD_createCCtx() ?*ZSTD_CCtx;
extern fn ZSTD_freeCCtx(ctx: *ZSTD_CCtx) usize;
extern fn ZSTD_CCtx_setParameter(ctx: *ZSTD_CCtx, param: c_int, value: c_int) usize;
extern fn ZSTD_CCtx_setPledgedSrcSize(ctx: *ZSTD_CCtx, size: c_ulonglong) usize;
extern fn ZSTD_compressStream2(ctx: *ZSTD_CCtx, output: *OutBuffer, input: *InBuffer, end_op: c_int) usize;
extern fn ZSTD_createDCtx() ?*ZSTD_DCtx;
extern fn ZSTD_freeDCtx(ctx: *ZSTD_DCtx) usize;
extern fn ZSTD_decompressStream(ctx: *ZSTD_DCtx, output: *OutBuffer, input: *InBuffer) usize;

const testing = std.testing;

fn testPayload(allocator: Allocator, len: usize) ![]u8 {
    const raw = try allocator.alloc(u8, len);
    var prng: std.Random.DefaultPrng = .init(len);
    // Half compressible text, half random bytes.
    for (raw, 0..) |*byte, i| byte.* = if ((i / 4096) % 2 == 0) @intCast('a' + i % 23) else prng.random().int(u8);
    return raw;
}

test "streaming compression round-trips through one-shot and streaming decompression" {
    const raw = try testPayload(testing.allocator, 3 * 1024 * 1024 + 17);
    defer testing.allocator.free(raw);

    const compressed = try compressAlloc(testing.allocator, raw, 3);
    defer testing.allocator.free(compressed);
    try testing.expect(isFrame(compressed));
    try testing.expect(compressed.len < raw.len);

    const one_shot = try decompressAlloc(testing.allocator, compressed, raw.len);
    defer testing.allocator.free(one_shot);
    try testing.expectEqualSlices(u8, raw, one_shot);

    // Feed the compressed stream in small, uneven pieces.
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var decompressor: Decompressor = try .init(raw.len);
    defer decompressor.deinit();
    var pos: usize = 0;
    var piece: usize = 1;
    while (pos < compressed.len) : (piece = piece * 3 % 7919 + 1) {
        const end = @min(compressed.len, pos + piece);
        try decompressor.update(compressed[pos..end], &out.writer);
        pos = end;
    }
    try decompressor.finish();
    try testing.expectEqualSlices(u8, raw, out.written());
}

test "frames without a recorded content size decompress with the streaming API" {
    const raw = try testPayload(testing.allocator, 1024 * 1024 + 3);
    defer testing.allocator.free(raw);

    // Several updates without a pledged size: the header has no content size.
    var compressed: Writer.Allocating = .init(testing.allocator);
    defer compressed.deinit();
    var compressor: Compressor = try .init(.{ .level = 1 });
    defer compressor.deinit();
    var pos: usize = 0;
    while (pos < raw.len) : (pos += 100_000) try compressor.update(raw[pos..@min(raw.len, pos + 100_000)], &compressed.writer);
    try compressor.finish(&compressed.writer);

    try testing.expectError(error.UnknownZstdContentSize, decompressAlloc(testing.allocator, compressed.written(), raw.len));
    const decoded = try decompressStreamAlloc(testing.allocator, compressed.written(), raw.len);
    defer testing.allocator.free(decoded);
    try testing.expectEqualSlices(u8, raw, decoded);
}

test "streaming decompression accepts concatenated frames and empty input" {
    const a = try compressAlloc(testing.allocator, "hello, ", 3);
    defer testing.allocator.free(a);
    const b = try compressAlloc(testing.allocator, "", 3);
    defer testing.allocator.free(b);
    const c = try compressAlloc(testing.allocator, "world", 3);
    defer testing.allocator.free(c);
    const joined = try std.mem.concat(testing.allocator, u8, &.{ a, b, c });
    defer testing.allocator.free(joined);

    const decoded = try decompressStreamAlloc(testing.allocator, joined, 1024);
    defer testing.allocator.free(decoded);
    try testing.expectEqualStrings("hello, world", decoded);

    const empty = try decompressStreamAlloc(testing.allocator, "", 1024);
    defer testing.allocator.free(empty);
    try testing.expectEqual(@as(usize, 0), empty.len);
}

test "streaming decompression rejects truncated, corrupt and oversized input" {
    const raw = try testPayload(testing.allocator, 200_000);
    defer testing.allocator.free(raw);
    const compressed = try compressAlloc(testing.allocator, raw, 3);
    defer testing.allocator.free(compressed);

    try testing.expectError(error.TruncatedZstdFrame, decompressStreamAlloc(testing.allocator, compressed[0 .. compressed.len - 1], raw.len));
    try testing.expectError(error.FileTooBig, decompressStreamAlloc(testing.allocator, compressed, raw.len - 1));
    try testing.expectError(error.InvalidZstdFrame, decompressStreamAlloc(testing.allocator, "not a zstd frame", raw.len));
}

test "a pledged size that does not match the input fails" {
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var compressor: Compressor = try .init(.{ .pledged_size = 10 });
    defer compressor.deinit();
    try compressor.update("short", &out.writer);
    try testing.expectError(error.InvalidZstdFrame, compressor.finish(&out.writer));
}
