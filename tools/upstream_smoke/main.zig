//! Manual smoke test of the upstream client against a real REAPI server
//! (BuildBuddy) over TLS. Needs credentials and network, so it is not a test
//! target; run it with tools/upstream_smoke/run.sh.
//!
//! Credentials come only from the environment: UPSTREAM_SMOKE_HEADER_NAME
//! ("x-buildbuddy-api-key" or "authorization") and
//! UPSTREAM_SMOKE_HEADER_VALUE. Header values are never printed.
//!
//! Steps: TLS fail-closed check (wrong server name), GetCapabilities, an
//! ActionCache miss, FindMissingBlobs, a small BatchUpdate/BatchRead and
//! ByteStream (zstd) round trip, a multi-megabyte ByteStream round trip, a
//! second write of that blob once it exists, and
//! with --execute exactly one Execute of `/bin/true` (do_not_cache) to see
//! whether the credentials may use remote execution.
//!
//! Flags: --roots=system|embedded (default: platform default),
//! --execute, --host=NAME (default remote.buildbuddy.io), --upload-dir=PATH
//! (only upload each file in PATH as a CAS blob, after GetCapabilities).

const std = @import("std");
const actiond = @import("actiond");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const cas = actiond.cas;
const grpc_call = actiond.grpc_call;
const http2 = actiond.http2_client;
const protobuf = actiond.protobuf_wire;
const reapi = actiond.reapi;
const tls_stream = actiond.tls_stream;
const upstream = actiond.upstream;
const upstream_grpc = actiond.upstream_grpc;

var failures: usize = 0;

fn report(step: []const u8, comptime fmt: []const u8, args: anytype) void {
    std.debug.print("[{s}] " ++ fmt ++ "\n", .{step} ++ args);
}

fn fail(step: []const u8, err: anyerror, status: *const grpc_call.ResponseStatus) void {
    failures += 1;
    if (status.code) |code| {
        report(step, "FAILED: {t} (status {t} = {d}: {s})", .{ err, code, @intFromEnum(code), status.message });
    } else {
        report(step, "FAILED: {t}", .{err});
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();

    var roots: tls_stream.RootSource = .default;
    var run_execute = false;
    var host: []const u8 = "remote.buildbuddy.io";
    var upload_dir: ?[]const u8 = null;
    const args = try init.minimal.args.toSlice(arena);
    for (args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--roots=system")) {
            roots = .system;
        } else if (std.mem.eql(u8, arg, "--roots=embedded")) {
            roots = .embedded_mozilla;
        } else if (std.mem.eql(u8, arg, "--execute")) {
            run_execute = true;
        } else if (std.mem.startsWith(u8, arg, "--host=")) {
            host = arg["--host=".len..];
        } else if (std.mem.startsWith(u8, arg, "--upload-dir=")) {
            upload_dir = arg["--upload-dir=".len..];
        } else {
            std.debug.print("unknown flag {s}\n", .{arg});
            return error.UnknownFlag;
        }
    }

    var ctx: grpc_call.RequestContext = .{};
    defer ctx.deinit(gpa);
    if (init.environ_map.get("UPSTREAM_SMOKE_HEADER_NAME")) |raw_name| {
        const name = try std.ascii.allocLowerString(arena, raw_name);
        const value = init.environ_map.get("UPSTREAM_SMOKE_HEADER_VALUE") orelse return error.MissingHeaderValue;
        if (!std.mem.eql(u8, name, grpc_call.buildbuddy_api_key_header) and !std.mem.eql(u8, name, grpc_call.authorization_header)) return error.UnsupportedHeader;
        try ctx.capture(gpa, name, value);
        report("setup", "host={s} roots={t} credential header={s} (value not shown)", .{ host, roots, name });
    } else {
        report("setup", "host={s} roots={t} no credentials", .{ host, roots });
    }

    var tcp: http2.TcpDialer = .{ .host = host, .port = 443 };

    // Fail closed: the right server under the wrong name must be refused.
    {
        var wrong: tls_stream.Connector = .init(gpa, tcp.dialer(), .{ .server_name = "wrong-name.invalid", .roots = roots });
        defer wrong.deinit();
        if (wrong.connect(io, gpa)) |transport| {
            transport.destroy();
            failures += 1;
            report("tls-fail-closed", "FAILED: handshake with a wrong server name succeeded", .{});
        } else |err| {
            report("tls-fail-closed", "ok: refused with {t}", .{err});
        }
    }

    var connector: tls_stream.Connector = .init(gpa, tcp.dialer(), .{ .server_name = host, .roots = roots });
    defer connector.deinit();
    var grpc: upstream_grpc.GrpcUpstream = .init(gpa, io, connector.connector(), .{ .authority = host }, .{});
    defer grpc.deinit();
    const up = grpc.interface();

    var status: grpc_call.ResponseStatus = .{};
    defer status.deinit(gpa);
    const options: upstream.CallOptions = .{ .ctx = &ctx, .status = &status };

    var nonce: [16]u8 = undefined;
    io.random(&nonce);

    if (upload_dir) |path| {
        try uploadDir(io, gpa, arena, up, options, &status, path);
        if (failures != 0) return error.SmokeFailed;
        return;
    }

    // GetCapabilities
    if (grpc.getCapabilities(io, gpa, options)) |caps| {
        defer gpa.free(caps);
        report("capabilities", "ok: {d} bytes, {d} trusted roots; {f}", .{ caps.len, connector.rootCount(), CapabilitiesSummary{ .bytes = caps } });
    } else |err| {
        fail("capabilities", err, &status);
        report("summary", "{d} step(s) failed; stopping", .{failures});
        return error.SmokeFailed;
    }

    // ActionCache miss for a random action digest.
    {
        var hex: [64]u8 = undefined;
        const digest = digestOf(&nonce, &hex);
        if (up.getActionResult(io, gpa, options, .{ .action_digest = digest })) |result| {
            if (result) |bytes| {
                gpa.free(bytes);
                failures += 1;
                report("ac-miss", "FAILED: unexpected hit", .{});
            } else report("ac-miss", "ok: NOT_FOUND", .{});
        } else |err| fail("ac-miss", err, &status);
    }

    // Small blob: FindMissing, BatchUpdate, FindMissing, BatchRead, ByteStream.
    {
        const small = try std.fmt.allocPrint(arena, "actiond upstream smoke {x}", .{nonce});
        var hex: [64]u8 = undefined;
        const digest = digestOf(small, &hex);
        var missing: [2]bool = undefined;
        const empty_hex = cas.Digest.empty().formatHex(&hex_empty);
        const queried = [_]reapi.Digest{ digest, .{ .hash = empty_hex, .size_bytes = 0 } };
        if (up.findMissingBlobs(io, gpa, options, &queried, &missing)) {
            report("find-missing", "ok: new blob missing={}, empty blob missing={}", .{ missing[0], missing[1] });
            if (!missing[0]) failures += 1;
        } else |err| fail("find-missing", err, &status);

        var statuses: [1]reapi.StatusCode = undefined;
        if (up.batchUpdateBlobs(io, gpa, options, &.{.{ .digest = digest, .data = small }}, &statuses)) {
            report("batch-update", "ok: per-blob status {t}", .{statuses[0]});
            if (statuses[0] != .ok) failures += 1;
        } else |err| fail("batch-update", err, &status);

        if (up.findMissingBlobs(io, gpa, options, queried[0..1], missing[0..1])) {
            report("find-missing-after-write", "ok: missing={}", .{missing[0]});
            if (missing[0]) failures += 1;
        } else |err| fail("find-missing-after-write", err, &status);

        if (up.batchReadBlobs(io, gpa, options, queried[0..1])) |reads| {
            defer upstream.freeBlobReads(gpa, reads);
            const same = reads[0].status == .ok and std.mem.eql(u8, reads[0].data, small);
            report("batch-read", "{s}: status {t}, {d} bytes", .{ if (same) "ok" else "FAILED", reads[0].status, reads[0].data.len });
            if (!same) failures += 1;
        } else |err| fail("batch-read", err, &status);

        var collected: Collector = .{};
        if (up.readBlob(io, gpa, options, digest, collected.sink())) {
            const same = std.mem.eql(u8, collected.list.items, small);
            report("bytestream-read-small-zstd", "{s}: {d} bytes", .{ if (same) "ok" else "FAILED", collected.list.items.len });
            if (!same) failures += 1;
        } else |err| fail("bytestream-read-small-zstd", err, &status);
        collected.list.deinit(gpa);
    }

    // Multi-megabyte ByteStream write and read (zstd).
    {
        const big = try arena.alloc(u8, 12 * 1024 * 1024 + 7);
        var prng: std.Random.DefaultPrng = .init(std.mem.readInt(u64, nonce[0..8], .little));
        for (big, 0..) |*b, i| b.* = if ((i / 4096) % 2 == 0) prng.random().int(u8) else @truncate(i / 4096);
        var hex: [64]u8 = undefined;
        const digest = digestOf(big, &hex);

        var source: Io.Reader = .fixed(big);
        const write_start = Io.Clock.awake.now(io);
        if (up.writeBlob(io, gpa, options, digest, &source)) {
            report("bytestream-write-12MiB", "ok in {d} ms", .{write_start.durationTo(Io.Clock.awake.now(io)).toMilliseconds()});
        } else |err| fail("bytestream-write-12MiB", err, &status);

        var collected: Collector = .{};
        defer collected.list.deinit(gpa);
        const read_start = Io.Clock.awake.now(io);
        if (up.readBlob(io, gpa, options, digest, collected.sink())) {
            const same = std.mem.eql(u8, collected.list.items, big);
            report("bytestream-read-12MiB", "{s}: {d} bytes in {d} ms", .{ if (same) "ok" else "FAILED", collected.list.items.len, read_start.durationTo(Io.Clock.awake.now(io)).toMilliseconds() });
            if (!same) failures += 1;
        } else |err| fail("bytestream-read-12MiB", err, &status);

        // The blob exists now: the upstream may end the call early with OK
        // (and reset the rest of the request stream); that is a success.
        var again: Io.Reader = .fixed(big);
        if (up.writeBlob(io, gpa, options, digest, &again)) {
            report("bytestream-write-existing", "ok", .{});
        } else |err| fail("bytestream-write-existing", err, &status);
    }

    if (run_execute) try executeTrue(io, gpa, arena, up, options, &status);

    const connectivity = grpc.client.connectivity();
    report("summary", "{d} step(s) failed; connections opened: {d}; state {t}", .{ failures, grpc.client.connectAttempts(), connectivity.state });
    if (failures != 0) return error.SmokeFailed;
}

var hex_empty: [64]u8 = undefined;

/// `--upload-dir=PATH`: uploads every regular file directly in PATH as one
/// CAS blob (BatchUpdateBlobs; nothing else is run). Used to set up upstream
/// CAS states for reproductions, e.g. a Directory without its children.
fn uploadDir(io: Io, gpa: Allocator, arena: Allocator, up: upstream.Upstream, options: upstream.CallOptions, status: *grpc_call.ResponseStatus, path: []const u8) !void {
    var dir = try Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const data = try dir.readFileAlloc(io, entry.name, arena, .limited(2 * 1024 * 1024));
        const hex = try arena.create([64]u8);
        const digest = digestOf(data, hex);
        var statuses: [1]reapi.StatusCode = undefined;
        up.batchUpdateBlobs(io, gpa, options, &.{.{ .digest = digest, .data = data }}, &statuses) catch |err| {
            fail("upload", err, status);
            continue;
        };
        report("upload", "{s}: blobs/{s}/{d} status {t}", .{ entry.name, digest.hash, digest.size_bytes, statuses[0] });
        if (statuses[0] != .ok) failures += 1;
    }
}

/// Exactly one Execute: `/bin/true` on linux/arm64 with do_not_cache.
fn executeTrue(io: Io, gpa: Allocator, arena: Allocator, up: upstream.Upstream, options: upstream.CallOptions, status: *grpc_call.ResponseStatus) !void {
    const platform: reapi.Platform = .{ .properties = &.{
        .{ .name = "Arch", .value = "arm64" },
        .{ .name = "OSFamily", .value = "linux" },
    } };
    const command_bytes = try protobuf.encodeAlloc(arena, reapi.Command{ .arguments = &.{"/bin/true"}, .platform = platform });
    var command_hex: [64]u8 = undefined;
    const command_digest = digestOf(command_bytes, &command_hex);
    var empty_dir_hex: [64]u8 = undefined;
    const empty_dir = digestOf("", &empty_dir_hex);
    const action_bytes = try protobuf.encodeAlloc(arena, reapi.Action{
        .command_digest = command_digest,
        .input_root_digest = empty_dir,
        .do_not_cache = true,
        .platform = platform,
    });
    var action_hex: [64]u8 = undefined;
    const action_digest = digestOf(action_bytes, &action_hex);

    var statuses: [2]reapi.StatusCode = undefined;
    up.batchUpdateBlobs(io, gpa, options, &.{
        .{ .digest = command_digest, .data = command_bytes },
        .{ .digest = action_digest, .data = action_bytes },
    }, &statuses) catch |err| {
        fail("execute-upload", err, status);
        return;
    };
    report("execute-upload", "Command {t}, Action {t}", .{ statuses[0], statuses[1] });

    var printer: OperationPrinter = .{};
    if (up.execute(io, gpa, options, .{ .action_digest = action_digest, .skip_cache_lookup = true }, printer.sink())) {
        report("execute", "stream finished after {d} operation message(s)", .{printer.count});
    } else |err| {
        fail("execute", err, status);
    }
}

const OperationPrinter = struct {
    count: usize = 0,

    fn sink(self: *OperationPrinter) upstream.OperationSink {
        return .{ .ctx = self, .on_operation = onOperation };
    }

    fn onOperation(ctx: *anyopaque, _: Io, bytes: []const u8) anyerror!void {
        const self: *OperationPrinter = @ptrCast(@alignCast(ctx));
        self.count += 1;
        var reader = protobuf.Reader.init(bytes);
        const operation = try reapi.Operation.decode(&reader);
        report("execute", "operation {s} done={}", .{ operation.name, operation.done });
        if (operation.err) |err| report("execute", "operation error: code {t} ({d}): {s}", .{ err.code, @intFromEnum(err.code), err.message });
        if (operation.response) |any| {
            var response_reader = protobuf.Reader.init(any.value);
            const response = reapi.ExecuteResponse.decode(&response_reader) catch |err| {
                report("execute", "response {s}: undecodable ({t})", .{ any.type_url, err });
                return;
            };
            if (response.status) |s| report("execute", "ExecuteResponse.status: code {t} ({d}): {s}", .{ s.code, @intFromEnum(s.code), s.message });
            if (response.result) |result| report("execute", "ActionResult.exit_code = {d}, cached_result = {}", .{ result.exit_code, response.cached_result });
            if (response.message.len > 0) report("execute", "ExecuteResponse.message: {s}", .{response.message});
        }
    }
};

const Collector = struct {
    list: std.ArrayListUnmanaged(u8) = .empty,

    fn sink(self: *Collector) actiond.body_sink.Writer {
        return .{ .ctx = self, .write_all = append };
    }

    fn append(ctx: *anyopaque, _: Io, allocator: Allocator, bytes: []const u8) anyerror!void {
        const self: *Collector = @ptrCast(@alignCast(ctx));
        try self.list.appendSlice(allocator, bytes);
    }
};

fn digestOf(data: []const u8, hex: *[64]u8) reapi.Digest {
    return .{ .hash = cas.Digest.fromBytes(data).formatHex(hex), .size_bytes = @intCast(data.len) };
}

/// A few fields of ServerCapabilities: cache compressors, batch limit and
/// whether execution is enabled.
const CapabilitiesSummary = struct {
    bytes: []const u8,

    pub fn format(self: CapabilitiesSummary, w: *Io.Writer) Io.Writer.Error!void {
        var reader = protobuf.Reader.init(self.bytes);
        while (reader.next() catch null) |tag| {
            switch (tag.field_number) {
                1 => {
                    var cache = reader.readMessage() catch return;
                    while (cache.next() catch null) |field| switch (field.field_number) {
                        4 => try w.print("max_batch_total_size_bytes={d} ", .{cache.readInt64() catch 0}),
                        6 => switch (field.wire_type) {
                            .varint => try w.print("compressor={d} ", .{cache.readInt64() catch -1}),
                            else => {
                                var packed_values = cache.readMessage() catch return;
                                while (packed_values.bytes.len > packed_values.offset) try w.print("compressor={d} ", .{packed_values.readInt64() catch return});
                            },
                        },
                        else => cache.skipField(field.wire_type) catch return,
                    };
                },
                2 => {
                    var exec = reader.readMessage() catch return;
                    while (exec.next() catch null) |field| switch (field.field_number) {
                        2 => try w.print("exec_enabled={} ", .{exec.readBool() catch false}),
                        else => exec.skipField(field.wire_type) catch return,
                    };
                },
                else => reader.skipField(tag.wire_type) catch return,
            }
        }
    }
};
