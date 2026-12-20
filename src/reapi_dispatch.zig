const std = @import("std");
const body_sink = @import("body_sink.zig");
const bytestream = @import("bytestream.zig");
const bytestream_service = @import("bytestream_service.zig");
const action_cache = @import("action_cache.zig");
const action_cache_service = @import("action_cache_service.zig");
const action_executor = @import("action_executor.zig");
const blob_fetch = @import("blob_fetch.zig");
const cache_service = @import("cache_service.zig");
const capabilities_service = @import("capabilities_service.zig");
const cas = @import("cas.zig");
const execution_service = @import("execution_service.zig");
const grpc_call = @import("grpc_call.zig");
const grpc_record = @import("grpc_record.zig");
const input_prefetch = @import("input_prefetch.zig");
const invocation_stats = @import("invocation_stats.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");
const request_metadata = @import("request_metadata.zig");
const scheduler = @import("scheduler.zig");
const staged_cas_index = @import("staged_cas_index.zig");
const tree_service = @import("tree_service.zig");
const upstream = @import("upstream.zig");

pub const Error = error{
    ExtraGrpcMessage,
    MissingGrpcMessage,
    MissingResponseWriter,
    UnsupportedMethod,
};

pub const cas_find_missing_blobs = "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs";
pub const cas_batch_update_blobs = "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs";
pub const cas_batch_read_blobs = "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs";
pub const cas_get_tree = "/build.bazel.remote.execution.v2.ContentAddressableStorage/GetTree";
pub const ac_get_action_result = "/build.bazel.remote.execution.v2.ActionCache/GetActionResult";
pub const ac_update_action_result = "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult";
pub const bytestream_read = "/google.bytestream.ByteStream/Read";
pub const bytestream_write = "/google.bytestream.ByteStream/Write";
pub const capabilities_get = "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities";
pub const execution_execute = "/build.bazel.remote.execution.v2.Execution/Execute";
pub const execution_wait_execution = "/build.bazel.remote.execution.v2.Execution/WaitExecution";

pub const Server = struct {
    store: cas.Store,
    action_cache_store: ?action_cache.Store = null,
    cas_presence_index: ?*staged_cas_index.Index = null,
    work_root: ?std.Io.Dir = null,
    execution_options: action_executor.ExecuteOptions = .{},
    /// Hybrid execution (tasks 1.7 and 3.2). Null keeps everything local.
    upstream: ?*upstream.Upstream = null,
    scheduler: ?*scheduler.Scheduler = null,
    /// Copies upstream blobs into `store` for the CAS read-through paths
    /// (hybrid task 2.3). Used only when `upstream` is set.
    blob_fetcher: ?*blob_fetch.Fetcher = null,
    /// Subtrees known to be local, for input pre-fetch (hybrid task 2.5).
    input_memo: ?*input_prefetch.Memo = null,
    /// Per-invocation build summary counters; null counts nothing and
    /// answers `admin_stats_method` with an empty report.
    invocations: ?*invocation_stats.Registry = null,

    pub fn init(store: cas.Store) Server {
        return .{ .store = store };
    }

    pub fn handleUnary(
        self: Server,
        io: std.Io,
        allocator: std.mem.Allocator,
        call: grpc_call.Call,
    ) ![]u8 {
        const method = call.method;
        const payload = try singlePayload(call.body);

        if (std.mem.eql(u8, method, invocation_stats.admin_stats_method)) {
            var report: std.ArrayListUnmanaged(u8) = .empty;
            defer report.deinit(allocator);
            if (self.invocations) |registry| try registry.appendReport(io, allocator, &report);
            const message = try invocation_stats.encodeResponse(allocator, report.items);
            defer allocator.free(message);
            return try grpc_record.encodeAlloc(allocator, .{ .payload = message });
        }

        var tracked = self.track(io, allocator, call);
        defer tracked.end();

        if (std.mem.eql(u8, method, capabilities_get)) {
            var reader = protobuf.Reader.init(payload);
            const request = try reapi.GetCapabilitiesRequest.decode(&reader);
            return try encodeResponse(allocator, capabilities_service.getCapabilities(request));
        }

        if (std.mem.eql(u8, method, cas_find_missing_blobs)) {
            var reader = protobuf.Reader.init(payload);
            var request = try reapi.FindMissingBlobsRequest.decodeOwned(allocator, &reader);
            defer request.deinit(allocator);
            var response = try cache_service.findMissingBlobsUnion(
                io,
                allocator,
                self.store,
                self.cas_presence_index,
                self.readThrough(call, request.instance_name),
                request,
            );
            defer response.deinit(allocator);
            return try encodeResponse(allocator, response);
        }

        if (std.mem.eql(u8, method, cas_batch_update_blobs)) {
            var reader = protobuf.Reader.init(payload);
            var request = try reapi.BatchUpdateBlobsRequest.decodeOwned(allocator, &reader);
            defer request.deinit(allocator);
            var uploaded: u64 = 0;
            for (request.requests) |item| uploaded += item.data.len;
            tracked.add(.bytes_uploaded, uploaded);
            var response = try cache_service.batchUpdateBlobsWithIndex(
                io,
                allocator,
                self.store,
                self.cas_presence_index,
                request,
            );
            defer response.deinit(allocator);
            return try encodeResponse(allocator, response);
        }

        if (std.mem.eql(u8, method, cas_batch_read_blobs)) {
            var reader = protobuf.Reader.init(payload);
            var request = try reapi.BatchReadBlobsRequest.decodeOwned(allocator, &reader);
            defer request.deinit(allocator);
            var result = try cache_service.batchReadBlobsUnion(io, allocator, self.store, self.readThrough(call, request.instance_name), request);
            defer result.deinit(allocator);
            var downloaded: u64 = 0;
            for (result.response.responses) |item| downloaded += item.data.len;
            tracked.add(.bytes_downloaded, downloaded);
            return try encodeResponse(allocator, result.response);
        }

        if (std.mem.eql(u8, method, ac_get_action_result)) {
            const result_store = self.action_cache_store orelse return error.UnsupportedMethod;
            var reader = protobuf.Reader.init(payload);
            const request = try reapi.GetActionResultRequest.decode(&reader);
            const origin = self.upstreamOrigin(call, request.instance_name);
            tracked.add(.ac_lookups, 1);
            var entry = try action_cache_service.getActionResultUnion(io, allocator, result_store, origin, request);
            defer entry.deinit(allocator);
            switch (entry.source) {
                .local => tracked.add(.ac_hits_local, 1),
                .upstream => tracked.add(.ac_hits_upstream, 1),
            }
            // Entries may come from the upstream: relay their bytes as stored.
            if (origin != null) return try grpc_record.encodeAlloc(allocator, .{ .payload = entry.bytes });
            return try encodeResponse(allocator, entry.result);
        }

        if (std.mem.eql(u8, method, ac_update_action_result)) {
            const result_store = self.action_cache_store orelse return error.UnsupportedMethod;
            var reader = protobuf.Reader.init(payload);
            var request = try reapi.UpdateActionResultRequest.decodeOwned(allocator, &reader);
            defer request.deinit(allocator);
            const response = try action_cache_service.updateActionResult(io, allocator, result_store, request);
            return try encodeResponse(allocator, response);
        }

        return error.UnsupportedMethod;
    }

    /// Where `call` reads through to, or null without an upstream, in which
    /// case every handler serves local state only.
    fn upstreamOrigin(self: Server, call: grpc_call.Call, instance_name: []const u8) ?blob_fetch.Origin {
        const up = self.upstream orelse return null;
        return .{ .upstream = up, .ctx = call.ctx, .instance_name = instance_name, .cancellation = call.cancellation };
    }

    /// `upstreamOrigin` plus the fetcher, for paths that copy upstream blobs
    /// into the local CAS.
    fn readThrough(self: Server, call: grpc_call.Call, instance_name: []const u8) ?blob_fetch.ReadThrough {
        const fetcher = self.blob_fetcher orelse return null;
        const origin = self.upstreamOrigin(call, instance_name) orelse return null;
        return .{ .fetcher = fetcher, .origin = origin };
    }

    pub fn handleServerStreamingResponse(
        self: Server,
        io: std.Io,
        allocator: std.mem.Allocator,
        call: grpc_call.Call,
    ) !void {
        const method = call.method;
        const request_record = call.body;
        const writer = call.writer orelse return error.MissingResponseWriter;
        const cancellation = call.cancellation;
        var tracked = self.track(io, allocator, call);
        defer tracked.end();
        if (std.mem.eql(u8, method, bytestream_read)) {
            const payload = try singlePayload(request_record);
            var reader = protobuf.Reader.init(payload);
            const request = try bytestream.ReadRequest.decode(&reader);
            var counting = CountingWriter{ .inner = writer };
            defer tracked.add(.bytes_downloaded, counting.bytes);
            // The instance name is taken from the resource name.
            return try bytestream_service.writeReadGrpcRecordsReadThrough(io, allocator, self.store, self.readThrough(call, ""), request, counting.writer());
        }

        if (std.mem.eql(u8, method, cas_get_tree)) {
            const payload = try singlePayload(request_record);
            var reader = protobuf.Reader.init(payload);
            const request = try reapi.GetTreeRequest.decode(&reader);
            return try tree_service.writeGetTreeGrpcRecordsReadThrough(io, allocator, self.store, self.readThrough(call, request.instance_name), request, writer);
        }

        if (std.mem.eql(u8, method, execution_execute)) {
            const payload = try singlePayload(request_record);
            const work_root = self.work_root orelse return error.UnsupportedMethod;
            var reader = protobuf.Reader.init(payload);
            const request = try reapi.ExecuteRequest.decode(&reader);
            tracked.add(.execute_requests, 1);
            if (self.scheduler) |execution_scheduler| return try execution_scheduler.execute(io, allocator, call, request);
            var operation = try execution_service.executeOperation(
                io,
                allocator,
                .{
                    .blob_store = self.store,
                    .result_store = self.action_cache_store,
                    .work_root = work_root,
                    .options = self.execution_options,
                    .upstream = self.upstream,
                    .scheduler = self.scheduler,
                    .blob_fetcher = self.blob_fetcher,
                    .input_memo = self.input_memo,
                },
                call.ctx,
                request,
                cancellation,
            );
            defer operation.deinit(allocator);
            const response = try encodeResponse(allocator, operation.operation);
            defer allocator.free(response);
            // Without the scheduler every Execute runs here; count it the
            // way the scheduler counts its outcomes.
            const summary = scheduler.OperationSummary.parse(response[grpc_record.header_len..]) orelse scheduler.OperationSummary{};
            if (summary.cached_result) tracked.countExecution(.cache_hits) else tracked.countExecution(.local);
            if (summary.status_code != .ok or summary.exit_code != 0) tracked.countExecution(.failures);
            return try writer.writeAll(io, allocator, response);
        }

        if (std.mem.eql(u8, method, execution_wait_execution)) {
            const execution_scheduler = self.scheduler orelse return error.UnsupportedMethod;
            return try execution_scheduler.waitExecution(io, allocator, call, try singlePayload(request_record));
        }

        return error.UnsupportedMethod;
    }

    /// Notes the call in the invocation registry until `Tracked.end`.
    fn track(self: Server, io: std.Io, allocator: std.mem.Allocator, call: grpc_call.Call) Tracked {
        const registry = self.invocations orelse return .{ .io = io, .allocator = allocator };
        const metadata = request_metadata.fromContext(allocator, call.ctx);
        registry.begin(io, metadata.metadata.tool_invocation_id);
        return .{ .registry = registry, .io = io, .allocator = allocator, .metadata = metadata };
    }
};

/// One call's invocation, for the per-invocation counters.
const Tracked = struct {
    registry: ?*invocation_stats.Registry = null,
    io: std.Io,
    allocator: std.mem.Allocator,
    metadata: request_metadata.Decoded = .{},

    fn id(self: *const Tracked) []const u8 {
        return self.metadata.metadata.tool_invocation_id;
    }

    fn add(self: *const Tracked, comptime field: invocation_stats.RequestField, n: u64) void {
        const registry = self.registry orelse return;
        registry.add(self.io, self.id(), field, n);
    }

    fn countExecution(self: *const Tracked, comptime field: invocation_stats.ExecutionField) void {
        const registry = self.registry orelse return;
        registry.countExecution(self.io, self.id(), field);
    }

    fn end(self: *Tracked) void {
        if (self.registry) |registry| registry.end(self.io, self.id());
        self.metadata.deinit(self.allocator);
    }
};

/// Counts the bytes written through it (gRPC records, for ByteStream.Read).
const CountingWriter = struct {
    inner: body_sink.Writer,
    bytes: u64 = 0,

    fn writer(self: *CountingWriter) body_sink.Writer {
        return .{
            .ctx = self,
            .write_all = writeAll,
            .write_file_with_prefix = if (self.inner.canWriteFileWithPrefix()) writeFileWithPrefix else null,
        };
    }

    fn writeAll(ctx: *anyopaque, io: std.Io, allocator: std.mem.Allocator, bytes: []const u8) anyerror!void {
        const self: *CountingWriter = @ptrCast(@alignCast(ctx));
        try self.inner.writeAll(io, allocator, bytes);
        self.bytes += bytes.len;
    }

    fn writeFileWithPrefix(ctx: *anyopaque, io: std.Io, allocator: std.mem.Allocator, prefix: []const u8, handle: std.Io.File.Handle, offset: u64, len: usize) anyerror!void {
        const self: *CountingWriter = @ptrCast(@alignCast(ctx));
        try self.inner.writeFileWithPrefix(io, allocator, prefix, handle, offset, len);
        self.bytes += prefix.len + len;
    }
};

fn singlePayload(record_bytes: []const u8) ![]const u8 {
    var it = grpc_record.Iterator.init(record_bytes);
    const message = (try it.next()) orelse return error.MissingGrpcMessage;
    if ((try it.next()) != null) return error.ExtraGrpcMessage;
    return message.payload;
}

fn encodeRequest(allocator: std.mem.Allocator, value: anytype) ![]u8 {
    const proto = try reapi.encodeAlloc(allocator, value);
    defer allocator.free(proto);
    return try grpc_record.encodeAlloc(allocator, .{ .payload = proto });
}

fn encodeResponse(allocator: std.mem.Allocator, value: anytype) ![]u8 {
    return encodeRequest(allocator, value);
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

const test_context = grpc_call.RequestContext{};

fn testCall(method: []const u8, body: []const u8, writer: ?body_sink.Writer) grpc_call.Call {
    return .{ .method = method, .body = body, .ctx = &test_context, .writer = writer };
}

test "Server dispatches FindMissingBlobs over gRPC records" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const present = try store.putBytes(std.testing.io, "present");
    const absent = cas.Digest.fromBytes("absent");
    const server = Server.init(store);

    var present_hash: [64]u8 = undefined;
    var absent_hash: [64]u8 = undefined;
    const request = try encodeRequest(std.testing.allocator, reapi.FindMissingBlobsRequest{
        .blob_digests = &.{
            present.toReapi(&present_hash),
            absent.toReapi(&absent_hash),
        },
    });
    defer std.testing.allocator.free(request);

    const response_record = try server.handleUnary(
        std.testing.io,
        std.testing.allocator,
        testCall(cas_find_missing_blobs, request, null),
    );
    defer std.testing.allocator.free(response_record);

    const response_payload = try singlePayload(response_record);
    var reader = protobuf.Reader.init(response_payload);
    var response = try reapi.FindMissingBlobsResponse.decodeOwned(std.testing.allocator, &reader);
    defer response.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 1), response.missing_blob_digests.len);
    try std.testing.expect(response.missing_blob_digests[0].eql(absent.toReapi(&absent_hash)));
}

test "Server dispatches BatchUpdateBlobs and BatchReadBlobs" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const server = Server.init(store);
    const digest = cas.Digest.fromBytes("payload");

    var hash: [64]u8 = undefined;
    const update_request = try encodeRequest(std.testing.allocator, reapi.BatchUpdateBlobsRequest{
        .requests = &.{
            .{ .digest = digest.toReapi(&hash), .data = "payload" },
        },
    });
    defer std.testing.allocator.free(update_request);

    const update_response_record = try server.handleUnary(
        std.testing.io,
        std.testing.allocator,
        testCall(cas_batch_update_blobs, update_request, null),
    );
    defer std.testing.allocator.free(update_response_record);

    var update_reader = protobuf.Reader.init(try singlePayload(update_response_record));
    var update_response = try reapi.BatchUpdateBlobsResponse.decodeOwned(std.testing.allocator, &update_reader);
    defer update_response.deinit(std.testing.allocator);
    try std.testing.expectEqual(reapi.StatusCode.ok, update_response.responses[0].status.code);

    const read_request = try encodeRequest(std.testing.allocator, reapi.BatchReadBlobsRequest{
        .digests = &.{digest.toReapi(&hash)},
    });
    defer std.testing.allocator.free(read_request);

    const read_response_record = try server.handleUnary(
        std.testing.io,
        std.testing.allocator,
        testCall(cas_batch_read_blobs, read_request, null),
    );
    defer std.testing.allocator.free(read_response_record);

    var read_reader = protobuf.Reader.init(try singlePayload(read_response_record));
    var read_response = try reapi.BatchReadBlobsResponse.decodeOwned(std.testing.allocator, &read_reader);
    defer read_response.deinit(std.testing.allocator);
    try std.testing.expectEqual(reapi.StatusCode.ok, read_response.responses[0].status.code);
    try std.testing.expectEqualStrings("payload", read_response.responses[0].data);
}

test "Server dispatches ByteStream Write and Read record streams" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const server = Server.init(store);
    const digest = cas.Digest.fromBytes("payload");
    var hash: [64]u8 = undefined;
    const resource_name = try std.fmt.allocPrint(
        std.testing.allocator,
        "uploads/u/blobs/{s}/{d}",
        .{ digest.formatHex(&hash), digest.size_bytes },
    );
    defer std.testing.allocator.free(resource_name);

    try store.putKnownBytes(std.testing.io, digest, "payload");

    const read_name = try std.fmt.allocPrint(
        std.testing.allocator,
        "blobs/{s}/{d}",
        .{ digest.formatHex(&hash), digest.size_bytes },
    );
    defer std.testing.allocator.free(read_name);
    const read_request = try encodeRequest(std.testing.allocator, bytestream.ReadRequest{
        .resource_name = read_name,
        .read_offset = 3,
    });
    defer std.testing.allocator.free(read_request);

    var read_response_records: std.ArrayListUnmanaged(u8) = .empty;
    defer read_response_records.deinit(std.testing.allocator);
    var read_list_writer = body_sink.ArrayListWriter{ .out = &read_response_records };
    try server.handleServerStreamingResponse(
        std.testing.io,
        std.testing.allocator,
        testCall(bytestream_read, read_request, read_list_writer.writer()),
    );
    var read_reader = protobuf.Reader.init(try singlePayload(read_response_records.items));
    const read_response = try bytestream.ReadResponse.decode(&read_reader);
    try std.testing.expectEqualStrings("load", read_response.data);
}

test "Server dispatches GetTree" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    const child_digest = try putProto(std.testing.io, std.testing.allocator, store, reapi.Directory{
        .files = &.{.{ .name = "leaf.txt" }},
    });
    var child_hash: [64]u8 = undefined;
    const root_digest = try putProto(std.testing.io, std.testing.allocator, store, reapi.Directory{
        .directories = &.{.{ .name = "child", .digest = child_digest.toReapi(&child_hash) }},
    });

    const server = Server.init(store);
    var root_hash: [64]u8 = undefined;
    const request = try encodeRequest(std.testing.allocator, reapi.GetTreeRequest{
        .root_digest = root_digest.toReapi(&root_hash),
    });
    defer std.testing.allocator.free(request);

    var response_records: std.ArrayListUnmanaged(u8) = .empty;
    defer response_records.deinit(std.testing.allocator);
    var list_writer = body_sink.ArrayListWriter{ .out = &response_records };
    try server.handleServerStreamingResponse(
        std.testing.io,
        std.testing.allocator,
        testCall(cas_get_tree, request, list_writer.writer()),
    );

    var records = grpc_record.Iterator.init(response_records.items);
    const root_record = (try records.next()).?;
    var root_reader = protobuf.Reader.init(root_record.payload);
    var root_response = try reapi.GetTreeResponse.decodeOwned(std.testing.allocator, &root_reader);
    defer root_response.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), root_response.directories.len);
    try std.testing.expectEqualStrings("child", root_response.directories[0].directories[0].name);

    const child_record = (try records.next()).?;
    var child_reader = protobuf.Reader.init(child_record.payload);
    var child_response = try reapi.GetTreeResponse.decodeOwned(std.testing.allocator, &child_reader);
    defer child_response.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), child_response.directories.len);
    try std.testing.expectEqualStrings("leaf.txt", child_response.directories[0].files[0].name);
    try std.testing.expectEqual(@as(?grpc_record.Message, null), try records.next());
}

test "Server dispatches ActionCache update and get" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var cas_dir = try tmp.dir.createDirPathOpen(std.testing.io, "cas", .{});
    defer cas_dir.close(std.testing.io);
    var ac_dir = try tmp.dir.createDirPathOpen(std.testing.io, "ac", .{});
    defer ac_dir.close(std.testing.io);

    const action_digest = cas.Digest.fromBytes("action");
    const stdout_digest = cas.Digest.fromBytes("stdout");
    const tree_digest = cas.Digest.fromBytes("tree");
    const root_directory_digest = cas.Digest.fromBytes("root directory");
    var action_hash: [64]u8 = undefined;
    var stdout_hash: [64]u8 = undefined;
    var tree_hash: [64]u8 = undefined;
    var root_directory_hash: [64]u8 = undefined;

    const server: Server = .{
        .store = cas.Store.init(cas_dir),
        .action_cache_store = action_cache.Store.init(ac_dir),
    };

    const update_request = try encodeRequest(std.testing.allocator, reapi.UpdateActionResultRequest{
        .action_digest = action_digest.toReapi(&action_hash),
        .action_result = .{
            .exit_code = 2,
            .stdout_digest = stdout_digest.toReapi(&stdout_hash),
            .output_directories = &.{
                .{
                    .path = "out/tree",
                    .tree_digest = tree_digest.toReapi(&tree_hash),
                    .root_directory_digest = root_directory_digest.toReapi(&root_directory_hash),
                },
            },
        },
    });
    defer std.testing.allocator.free(update_request);

    const update_response_record = try server.handleUnary(
        std.testing.io,
        std.testing.allocator,
        testCall(ac_update_action_result, update_request, null),
    );
    defer std.testing.allocator.free(update_response_record);

    const get_request = try encodeRequest(std.testing.allocator, reapi.GetActionResultRequest{
        .action_digest = action_digest.toReapi(&action_hash),
    });
    defer std.testing.allocator.free(get_request);

    const get_response_record = try server.handleUnary(
        std.testing.io,
        std.testing.allocator,
        testCall(ac_get_action_result, get_request, null),
    );
    defer std.testing.allocator.free(get_response_record);

    var reader = protobuf.Reader.init(try singlePayload(get_response_record));
    var result = try reapi.ActionResult.decodeOwned(std.testing.allocator, &reader);
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(i32, 2), result.exit_code);
    try std.testing.expect(result.stdout_digest.?.eql(stdout_digest.toReapi(&stdout_hash)));
    try std.testing.expectEqual(@as(usize, 1), result.output_directories.len);
    try std.testing.expectEqualStrings("out/tree", result.output_directories[0].path);
    try std.testing.expect(result.output_directories[0].tree_digest.?.eql(tree_digest.toReapi(&tree_hash)));
    try std.testing.expect(result.output_directories[0].root_directory_digest.?.eql(root_directory_digest.toReapi(&root_directory_hash)));
}

test "Server dispatches GetCapabilities" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const server = Server.init(cas.Store.init(tmp.dir));
    const request = try encodeRequest(std.testing.allocator, reapi.GetCapabilitiesRequest{
        .instance_name = "local",
    });
    defer std.testing.allocator.free(request);

    const response_record = try server.handleUnary(
        std.testing.io,
        std.testing.allocator,
        testCall(capabilities_get, request, null),
    );
    defer std.testing.allocator.free(response_record);

    const payload = try singlePayload(response_record);
    try std.testing.expect(payload.len > 0);
}

test "Server dispatches cached Execute operation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var cas_dir = try tmp.dir.createDirPathOpen(std.testing.io, "cas", .{});
    defer cas_dir.close(std.testing.io);
    var ac_dir = try tmp.dir.createDirPathOpen(std.testing.io, "ac", .{});
    defer ac_dir.close(std.testing.io);
    var work_dir = try tmp.dir.createDirPathOpen(std.testing.io, "work", .{});
    defer work_dir.close(std.testing.io);

    const blob_store = cas.Store.init(cas_dir);
    const action_digest = cas.Digest.fromBytes("cached dispatch action");
    const result_store = action_cache.Store.init(ac_dir);
    try result_store.put(std.testing.io, std.testing.allocator, action_digest, .{
        .exit_code = 0,
    });

    const server: Server = .{
        .store = blob_store,
        .action_cache_store = result_store,
        .work_root = work_dir,
    };

    var action_hash: [64]u8 = undefined;
    const request = try encodeRequest(std.testing.allocator, reapi.ExecuteRequest{
        .action_digest = action_digest.toReapi(&action_hash),
    });
    defer std.testing.allocator.free(request);

    var response_records: std.ArrayListUnmanaged(u8) = .empty;
    defer response_records.deinit(std.testing.allocator);
    var list_writer = body_sink.ArrayListWriter{ .out = &response_records };
    try server.handleServerStreamingResponse(
        std.testing.io,
        std.testing.allocator,
        testCall(execution_execute, request, list_writer.writer()),
    );

    var operation_reader = protobuf.Reader.init(try singlePayload(response_records.items));
    const operation = try reapi.Operation.decode(&operation_reader);
    try std.testing.expect(operation.done);
    try std.testing.expectEqualStrings(reapi.execute_response_type_url, operation.response.?.type_url);

    var execute_response_reader = protobuf.Reader.init(operation.response.?.value);
    const execute_response = try reapi.ExecuteResponse.decode(&execute_response_reader);
    try std.testing.expect(execute_response.cached_result);
    try std.testing.expectEqual(@as(i32, 0), execute_response.result.?.exit_code);
}

fn invocationContext(allocator: std.mem.Allocator, invocation: []const u8) !grpc_call.RequestContext {
    var writer = protobuf.Writer.init(allocator);
    defer writer.deinit();
    try writer.writeStringField(3, invocation);
    var encoded: [256]u8 = undefined;
    var ctx = grpc_call.RequestContext{};
    try ctx.capture(allocator, grpc_call.request_metadata_header, std.base64.standard.Encoder.encode(&encoded, writer.writtenBytes()));
    return ctx;
}

test "Server counts each invocation's cache lookups, executions and bytes, and reports them" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var cas_dir = try tmp.dir.createDirPathOpen(io, "cas", .{});
    defer cas_dir.close(io);
    var ac_dir = try tmp.dir.createDirPathOpen(io, "ac", .{});
    defer ac_dir.close(io);
    var work_dir = try tmp.dir.createDirPathOpen(io, "work", .{});
    defer work_dir.close(io);

    var registry = invocation_stats.Registry.init(allocator, .{});
    defer registry.deinit();
    const server: Server = .{
        .store = cas.Store.init(cas_dir),
        .action_cache_store = action_cache.Store.init(ac_dir),
        .work_root = work_dir,
        .invocations = &registry,
    };
    var ctx = try invocationContext(allocator, "build-1");
    defer ctx.deinit(allocator);
    const call = struct {
        fn f(context: *const grpc_call.RequestContext, method: []const u8, body: []const u8, writer: ?body_sink.Writer) grpc_call.Call {
            return .{ .method = method, .body = body, .ctx = context, .writer = writer };
        }
    }.f;

    // 7 bytes up, then read back whole (7) and from offset 3 (a record
    // carrying "load").
    const digest = cas.Digest.fromBytes("payload");
    var hash: [64]u8 = undefined;
    const update = try encodeRequest(allocator, reapi.BatchUpdateBlobsRequest{ .requests = &.{.{ .digest = digest.toReapi(&hash), .data = "payload" }} });
    defer allocator.free(update);
    allocator.free(try server.handleUnary(io, allocator, call(&ctx, cas_batch_update_blobs, update, null)));
    const read = try encodeRequest(allocator, reapi.BatchReadBlobsRequest{ .digests = &.{digest.toReapi(&hash)} });
    defer allocator.free(read);
    allocator.free(try server.handleUnary(io, allocator, call(&ctx, cas_batch_read_blobs, read, null)));
    const read_name = try std.fmt.allocPrint(allocator, "blobs/{s}/{d}", .{ digest.formatHex(&hash), digest.size_bytes });
    defer allocator.free(read_name);
    const stream_read = try encodeRequest(allocator, bytestream.ReadRequest{ .resource_name = read_name, .read_offset = 3 });
    defer allocator.free(stream_read);
    var records: std.ArrayListUnmanaged(u8) = .empty;
    defer records.deinit(allocator);
    var list_writer = body_sink.ArrayListWriter{ .out = &records };
    try server.handleServerStreamingResponse(io, allocator, call(&ctx, bytestream_read, stream_read, list_writer.writer()));

    // A miss, then a local hit; a cached Execute without the scheduler.
    const action_digest = cas.Digest.fromBytes("counted action");
    const get = try encodeRequest(allocator, reapi.GetActionResultRequest{ .action_digest = action_digest.toReapi(&hash) });
    defer allocator.free(get);
    try std.testing.expectError(error.FileNotFound, server.handleUnary(io, allocator, call(&ctx, ac_get_action_result, get, null)));
    try server.action_cache_store.?.put(io, allocator, action_digest, .{ .exit_code = 0 });
    allocator.free(try server.handleUnary(io, allocator, call(&ctx, ac_get_action_result, get, null)));
    const execute = try encodeRequest(allocator, reapi.ExecuteRequest{ .action_digest = action_digest.toReapi(&hash) });
    defer allocator.free(execute);
    records.clearRetainingCapacity();
    try server.handleServerStreamingResponse(io, allocator, call(&ctx, execution_execute, execute, list_writer.writer()));

    const counters = registry.counters(io, "build-1").?;
    try std.testing.expectEqual(invocation_stats.ExecutionCounters{ .cache_hits = 1 }, counters.execution);
    try std.testing.expectEqual(@as(u64, 1), counters.requests.execute_requests);
    try std.testing.expectEqual(@as(u64, 2), counters.requests.ac_lookups);
    try std.testing.expectEqual(@as(u64, 1), counters.requests.ac_hits_local);
    try std.testing.expectEqual(@as(u64, 0), counters.requests.ac_hits_upstream);
    try std.testing.expectEqual(@as(u64, 7), counters.requests.bytes_uploaded);
    // 7 from BatchReadBlobs plus the ByteStream record (5-byte gRPC header,
    // protobuf framing and "load").
    try std.testing.expect(counters.requests.bytes_downloaded > 7 + 4);

    // The admin method reports it, with no call in flight.
    const admin = try grpc_record.encodeAlloc(allocator, .{ .payload = "" });
    defer allocator.free(admin);
    const response = try server.handleUnary(io, allocator, testCall(invocation_stats.admin_stats_method, admin, null));
    defer allocator.free(response);
    var report = try invocation_stats.parseReport(allocator, try invocation_stats.decodeResponse(try singlePayload(response)));
    defer report.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), report.invocations.len);
    try std.testing.expectEqualStrings("build-1", report.invocations[0].id);
    try std.testing.expectEqual(@as(u32, 0), report.invocations[0].in_flight);
    try std.testing.expectEqual(counters, report.invocations[0].counters);
}
