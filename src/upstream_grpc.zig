//! The real `upstream.Upstream`: REAPI calls to the upstream cache and RBE
//! (BuildBuddy) over `grpc_client` (hybrid task 1.7).
//!
//! - Per-call credentials and RequestMetadata from `CallOptions.ctx` are
//!   forwarded as gRPC metadata; Bazel's `grpc-timeout` is forwarded as the
//!   call deadline. Nothing is stored between calls.
//! - ByteStream reads and writes use `compressed-blobs/zstd` by default and
//!   stream through `zstd.Decompressor` / `zstd.Compressor`.
//! - Batch calls are split to stay under `Config.max_batch_bytes`; blobs too
//!   large for a batch go through ByteStream.
//! - ActionResult and Operation bytes are relayed as received.
//! - The upstream ActionCache is read-only: this file has no call that writes
//!   to it.

const std = @import("std");
const body_sink = @import("body_sink.zig");
const bytestream = @import("bytestream.zig");
const grpc_call = @import("grpc_call.zig");
const grpc_client = @import("grpc_client.zig");
const http2 = @import("http2_client.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");
const upstream_api = @import("upstream.zig");
const zstd = @import("zstd.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Error = upstream_api.Error;
const CallOptions = upstream_api.CallOptions;

pub const methods = struct {
    pub const get_capabilities = "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities";
    pub const get_action_result = "/build.bazel.remote.execution.v2.ActionCache/GetActionResult";
    pub const find_missing_blobs = "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs";
    pub const batch_read_blobs = "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs";
    pub const batch_update_blobs = "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs";
    pub const bytestream_read = "/google.bytestream.ByteStream/Read";
    pub const bytestream_write = "/google.bytestream.ByteStream/Write";
    pub const execute = "/build.bazel.remote.execution.v2.Execution/Execute";
    pub const wait_execution = "/build.bazel.remote.execution.v2.Execution/WaitExecution";
};

pub const Config = struct {
    /// Use `compressed-blobs/zstd` resource names for ByteStream.
    bytestream_zstd: bool = true,
    zstd_level: i32 = 1,
    /// Bound on the blob bytes (plus per-blob overhead) in one batch request
    /// or response; blobs that do not fit alone use ByteStream. Keep it under
    /// the upstream's `max_batch_total_size_bytes` (BuildBuddy advertises
    /// 4,000,000) and its 4 MiB message limit.
    max_batch_bytes: usize = 4_000_000 - 64 * 1024,
    /// Most digests per FindMissingBlobs request.
    max_find_missing_digests: usize = 10_000,
    /// Payload bytes per ByteStream WriteRequest (after compression).
    write_chunk_bytes: usize = 1024 * 1024,
    backoff: upstream_api.Backoff = .{},
};

/// Estimated protobuf overhead of one blob entry in a batch message.
const batch_entry_overhead = 160;

pub const GrpcUpstream = struct {
    client: grpc_client.Client,
    config: Config,
    availability: upstream_api.Availability,

    const vtable: upstream_api.Upstream.VTable = .{
        .getActionResult = getActionResult,
        .findMissingBlobs = findMissingBlobs,
        .batchReadBlobs = batchReadBlobs,
        .readBlob = readBlob,
        .batchUpdateBlobs = batchUpdateBlobs,
        .writeBlob = writeBlob,
        .execute = execute,
        .waitExecution = waitExecution,
    };

    /// `connector` is plaintext (`http2_client.PlainConnector`) or TLS
    /// (`tls_stream.Connector`) and must outlive this value. Must not move
    /// after the first call.
    pub fn init(allocator: Allocator, io: Io, connector: http2.Connector, client_options: grpc_client.Options, config: Config) GrpcUpstream {
        return .{
            .client = .init(allocator, io, connector, client_options),
            .config = config,
            .availability = .{ .backoff = config.backoff },
        };
    }

    /// Callers must be finished.
    pub fn deinit(self: *GrpcUpstream) void {
        self.client.deinit();
    }

    pub fn interface(self: *GrpcUpstream) upstream_api.Upstream {
        return .{ .ptr = self, .vtable = &vtable, .availability = &self.availability };
    }

    /// Raw `ServerCapabilities` bytes, owned by `allocator`. Updates
    /// availability like the `Upstream` methods.
    pub fn getCapabilities(self: *GrpcUpstream, io: Io, allocator: Allocator, options: CallOptions) Error![]u8 {
        if (options.cancelled()) return error.ExecutionCancelled;
        if (!self.availability.isOnlineAt(upstream_api.nowNs(io))) return error.UpstreamOffline;
        const request = try encode(allocator, reapi.GetCapabilitiesRequest{ .instance_name = options.instance_name });
        defer allocator.free(request);
        const result = self.unaryOk(allocator, options, methods.get_capabilities, request);
        if (result) |_| {
            self.availability.recordSuccess();
        } else |err| switch (err) {
            error.UpstreamUnavailable => self.availability.recordFailure(upstream_api.nowNs(io)),
            error.UpstreamStatus => self.availability.recordSuccess(),
            else => {},
        }
        return result;
    }

    fn fromPtr(ptr: *anyopaque) *GrpcUpstream {
        return @ptrCast(@alignCast(ptr));
    }

    // ActionCache

    fn getActionResult(ptr: *anyopaque, io: Io, allocator: Allocator, options: CallOptions, request: upstream_api.GetActionResultRequest) Error!?[]u8 {
        _ = io;
        const self = fromPtr(ptr);
        const encoded = try encode(allocator, GetActionResultMessage{ .instance_name = options.instance_name, .request = request });
        defer allocator.free(encoded);
        var result = try self.unary(allocator, options, methods.get_action_result, encoded);
        if (result.status.isOk()) {
            result.status.deinit(allocator);
            return result.response;
        }
        allocator.free(result.response);
        if (result.status.from_server and result.status.code == .not_found) {
            result.status.deinit(allocator);
            return null;
        }
        return failWithStatus(allocator, options, &result.status);
    }

    // ContentAddressableStorage

    fn findMissingBlobs(ptr: *anyopaque, io: Io, allocator: Allocator, options: CallOptions, digests: []const reapi.Digest, missing_out: []bool) Error!void {
        _ = io;
        const self = fromPtr(ptr);
        @memset(missing_out, false);
        var start: usize = 0;
        while (start < digests.len) {
            const end = @min(digests.len, start + @max(1, self.config.max_find_missing_digests));
            const chunk = digests[start..end];
            const request = try encode(allocator, reapi.FindMissingBlobsRequest{ .instance_name = options.instance_name, .blob_digests = chunk });
            defer allocator.free(request);
            const response = try self.unaryOk(allocator, options, methods.find_missing_blobs, request);
            defer allocator.free(response);

            var reader = protobuf.Reader.init(response);
            var decoded = reapi.FindMissingBlobsResponse.decodeOwned(allocator, &reader) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return malformed(allocator, options, "FindMissingBlobs"),
            };
            defer decoded.deinit(allocator);

            var missing: DigestSet = .empty;
            defer missing.deinit(allocator);
            for (decoded.missing_blob_digests) |digest| try missing.put(allocator, digest, {});
            for (chunk, start..) |digest, i| missing_out[i] = missing.contains(digest);
            start = end;
        }
    }

    fn batchReadBlobs(ptr: *anyopaque, io: Io, allocator: Allocator, options: CallOptions, digests: []const reapi.Digest) Error![]upstream_api.BlobRead {
        const self = fromPtr(ptr);
        const results = try allocator.alloc(upstream_api.BlobRead, digests.len);
        for (results) |*r| r.* = .{ .status = .internal };
        errdefer upstream_api.freeBlobReads(allocator, results);

        var start: usize = 0;
        while (start < digests.len) {
            if (!self.fitsBatch(digests[start])) {
                results[start] = try self.readBlobAlone(io, allocator, options, digests[start]);
                start += 1;
                continue;
            }
            const end = self.batchEnd(digests, start);
            const chunk = digests[start..end];
            const request = try encode(allocator, reapi.BatchReadBlobsRequest{ .instance_name = options.instance_name, .digests = chunk });
            defer allocator.free(request);
            const response = try self.unaryOk(allocator, options, methods.batch_read_blobs, request);
            defer allocator.free(response);

            var reader = protobuf.Reader.init(response);
            var decoded = reapi.BatchReadBlobsResponse.decodeOwned(allocator, &reader) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return malformed(allocator, options, "BatchReadBlobs"),
            };
            defer decoded.deinit(allocator);

            var by_digest: DigestMap = .empty;
            defer by_digest.deinit(allocator);
            for (decoded.responses, 0..) |item, i| try by_digest.put(allocator, item.digest, i);
            for (chunk, start..) |digest, i| {
                const index = by_digest.get(digest) orelse continue;
                const item = decoded.responses[index];
                results[i].status = item.status.code;
                if (item.status.code == .ok) results[i].data = try allocator.dupe(u8, item.data);
            }
            start = end;
        }
        return results;
    }

    /// A blob too large for BatchReadBlobs, read through ByteStream.
    fn readBlobAlone(self: *GrpcUpstream, io: Io, allocator: Allocator, options: CallOptions, digest: reapi.Digest) Error!upstream_api.BlobRead {
        var collected: std.ArrayListUnmanaged(u8) = .empty;
        errdefer collected.deinit(allocator);
        var status: grpc_call.ResponseStatus = .{};
        defer status.deinit(allocator);
        var blob_options = options;
        blob_options.status = &status;
        var collector: Collector = .{ .list = &collected };
        readBlob(self, io, allocator, blob_options, digest, collector.sink()) catch |err| switch (err) {
            error.NotFound => return .{ .status = .not_found },
            error.UpstreamStatus => return .{ .status = status.code orelse .unknown },
            else => |e| return e,
        };
        return .{ .status = .ok, .data = try collected.toOwnedSlice(allocator) };
    }

    fn batchUpdateBlobs(ptr: *anyopaque, io: Io, allocator: Allocator, options: CallOptions, blobs: []const upstream_api.UploadBlob, status_out: []reapi.StatusCode) Error!void {
        const self = fromPtr(ptr);
        @memset(status_out, .internal);
        var items: std.ArrayListUnmanaged(reapi.BatchUpdateBlobsRequest.Item) = .empty;
        defer items.deinit(allocator);

        var start: usize = 0;
        while (start < blobs.len) {
            if (!self.fitsBatch(blobs[start].digest)) {
                status_out[start] = try self.writeBlobAlone(io, allocator, options, blobs[start]);
                start += 1;
                continue;
            }
            var end = start;
            var total: usize = 0;
            items.clearRetainingCapacity();
            while (end < blobs.len and self.fitsBatch(blobs[end].digest)) : (end += 1) {
                const cost = blobs[end].data.len + batch_entry_overhead;
                if (end > start and total + cost > self.config.max_batch_bytes) break;
                total += cost;
                try items.append(allocator, .{ .digest = blobs[end].digest, .data = blobs[end].data });
            }
            const request = try encode(allocator, reapi.BatchUpdateBlobsRequest{ .instance_name = options.instance_name, .requests = items.items });
            defer allocator.free(request);
            const response = try self.unaryOk(allocator, options, methods.batch_update_blobs, request);
            defer allocator.free(response);

            var reader = protobuf.Reader.init(response);
            var decoded = reapi.BatchUpdateBlobsResponse.decodeOwned(allocator, &reader) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return malformed(allocator, options, "BatchUpdateBlobs"),
            };
            defer decoded.deinit(allocator);

            var by_digest: DigestMap = .empty;
            defer by_digest.deinit(allocator);
            for (decoded.responses, 0..) |item, i| try by_digest.put(allocator, item.digest, i);
            for (blobs[start..end], start..) |blob, i| {
                const index = by_digest.get(blob.digest) orelse continue;
                status_out[i] = decoded.responses[index].status.code;
            }
            start = end;
        }
    }

    /// A blob too large for BatchUpdateBlobs, written through ByteStream.
    fn writeBlobAlone(self: *GrpcUpstream, io: Io, allocator: Allocator, options: CallOptions, blob: upstream_api.UploadBlob) Error!reapi.StatusCode {
        var status: grpc_call.ResponseStatus = .{};
        defer status.deinit(allocator);
        var blob_options = options;
        blob_options.status = &status;
        var source: Io.Reader = .fixed(blob.data);
        writeBlob(self, io, allocator, blob_options, blob.digest, &source) catch |err| switch (err) {
            error.UpstreamStatus => return status.code orelse .unknown,
            // `blob.data` is shorter than the digest says.
            error.ReadFailed => return .invalid_argument,
            else => |e| return e,
        };
        return .ok;
    }

    fn fitsBatch(self: *GrpcUpstream, digest: reapi.Digest) bool {
        const size = std.math.cast(usize, digest.size_bytes) orelse return false;
        return size <= self.config.max_batch_bytes -| batch_entry_overhead;
    }

    /// End of the batch starting at `start`; `digests[start]` fits.
    fn batchEnd(self: *GrpcUpstream, digests: []const reapi.Digest, start: usize) usize {
        var end = start;
        var total: usize = 0;
        while (end < digests.len and self.fitsBatch(digests[end])) : (end += 1) {
            const cost = @as(usize, @intCast(digests[end].size_bytes)) + batch_entry_overhead;
            if (end > start and total + cost > self.config.max_batch_bytes) break;
            total += cost;
        }
        return end;
    }

    // ByteStream

    fn readBlob(ptr: *anyopaque, io: Io, allocator: Allocator, options: CallOptions, digest: reapi.Digest, sink: body_sink.Writer) Error!void {
        const self = fromPtr(ptr);
        const size = std.math.cast(u64, digest.size_bytes) orelse return localStatus(allocator, options, .invalid_argument, "negative digest size");
        // The empty blob is always present and has no content.
        if (size == 0) return;
        const compressor: bytestream.Compressor = if (self.config.bytestream_zstd) .zstd else .identity;
        const name = bytestream.readResourceName(allocator, digest.hash, size, .{ .instance_name = options.instance_name, .compressor = compressor }) catch return error.OutOfMemory;
        defer allocator.free(name);
        const request = try encode(allocator, bytestream.ReadRequest{ .resource_name = name });
        defer allocator.free(request);

        var metadata: [max_metadata]http2.HeaderView = undefined;
        var call = self.client.serverStreaming(allocator, methods.bytestream_read, request, grpcOptions(options, &metadata)) catch |err| return clientError(allocator, options, err);
        defer call.deinit();

        const buffer = try allocator.alloc(u8, 64 * 1024);
        defer allocator.free(buffer);
        var out: SinkWriter = .init(io, allocator, sink, buffer);
        var decompressor: ?zstd.Decompressor = if (compressor == .zstd)
            zstd.Decompressor.init(size) catch return error.OutOfMemory
        else
            null;
        defer if (decompressor) |*d| d.deinit();

        while (try call.recv(allocator)) |message| {
            defer allocator.free(message);
            var reader = protobuf.Reader.init(message);
            const response = bytestream.ReadResponse.decode(&reader) catch return malformed(allocator, options, "ByteStream.Read");
            if (decompressor) |*d| {
                d.update(response.data, &out.interface) catch |err| switch (err) {
                    error.WriteFailed => return error.WriteFailed,
                    error.ZstdOutOfMemory => return error.OutOfMemory,
                    else => return malformed(allocator, options, "ByteStream.Read (zstd)"),
                };
            } else {
                out.interface.writeAll(response.data) catch return error.WriteFailed;
            }
        }
        var status = try call.finish();
        if (!status.isOk()) {
            if (status.from_server and status.code == .not_found) {
                status.deinit(allocator);
                return error.NotFound;
            }
            return failWithStatus(allocator, options, &status);
        }
        status.deinit(allocator);
        if (decompressor) |*d| d.finish() catch return malformed(allocator, options, "ByteStream.Read (truncated zstd)");
        out.interface.flush() catch return error.WriteFailed;
        if (out.emitted != size) return malformed(allocator, options, "ByteStream.Read (wrong blob size)");
    }

    fn writeBlob(ptr: *anyopaque, io: Io, allocator: Allocator, options: CallOptions, digest: reapi.Digest, source: *Io.Reader) Error!void {
        const self = fromPtr(ptr);
        const size = std.math.cast(u64, digest.size_bytes) orelse return localStatus(allocator, options, .invalid_argument, "negative digest size");
        if (size == 0) return;
        const compressor: bytestream.Compressor = if (self.config.bytestream_zstd) .zstd else .identity;
        const uuid = bytestream.newUploadUuid(io);
        const name = bytestream.writeResourceName(allocator, &uuid, digest.hash, size, .{ .instance_name = options.instance_name, .compressor = compressor }) catch return error.OutOfMemory;
        defer allocator.free(name);

        var metadata: [max_metadata]http2.HeaderView = undefined;
        var call = self.client.clientStreaming(allocator, methods.bytestream_write, grpcOptions(options, &metadata)) catch |err| return clientError(allocator, options, err);
        defer call.deinit();

        const chunk_len = @max(1, self.config.write_chunk_bytes);
        const chunk = try allocator.alloc(u8, chunk_len);
        defer allocator.free(chunk);
        var pending: Io.Writer.Allocating = .init(allocator);
        defer pending.deinit();
        var compressor_state: ?zstd.Compressor = if (compressor == .zstd)
            zstd.Compressor.init(.{ .level = self.config.zstd_level, .pledged_size = size }) catch return error.OutOfMemory
        else
            null;
        defer if (compressor_state) |*c| c.deinit();

        var remaining = size;
        var offset: u64 = 0;
        var first = true;
        while (true) {
            if (remaining > 0) {
                const n: usize = @intCast(@min(remaining, chunk_len));
                source.readSliceAll(chunk[0..n]) catch return error.ReadFailed;
                remaining -= n;
                if (compressor_state) |*c| {
                    c.update(chunk[0..n], &pending.writer) catch return error.OutOfMemory;
                    if (remaining == 0) c.finish(&pending.writer) catch return error.OutOfMemory;
                } else {
                    pending.writer.writeAll(chunk[0..n]) catch return error.OutOfMemory;
                }
            }
            const last = remaining == 0;
            if (!last and pending.written().len < chunk_len) continue;

            const data = pending.written();
            const message = try encode(allocator, bytestream.WriteRequest{
                .resource_name = if (first) name else "",
                .write_offset = @intCast(offset),
                .finish_write = last,
                .data = data,
            });
            defer allocator.free(message);
            const sent = if (last) call.sendLast(message) else call.send(message);
            sent catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                // The server ended the call, possibly early with OK because it
                // already has the blob; the status says which.
                error.CallFailed => break,
            };
            first = false;
            offset += data.len;
            pending.clearRetainingCapacity();
            if (last) break;
        }

        if (try call.recv(allocator)) |response| allocator.free(response);
        var status = try call.finish();
        // BuildBuddy answers ALREADY_EXISTS when a concurrent upload of the
        // same blob finished first: the blob is there, which is all a CAS
        // write is for (Bazel's own uploader treats it the same way).
        if (!status.isOk() and !(status.from_server and status.code == .already_exists)) return failWithStatus(allocator, options, &status);
        status.deinit(allocator);
    }

    // Execution

    fn execute(ptr: *anyopaque, io: Io, allocator: Allocator, options: CallOptions, request: upstream_api.ExecuteRequest, sink: upstream_api.OperationSink) Error!void {
        const self = fromPtr(ptr);
        const encoded = try encode(allocator, ExecuteMessage{ .instance_name = options.instance_name, .request = request });
        defer allocator.free(encoded);
        return self.relayOperations(io, allocator, options, methods.execute, encoded, sink);
    }

    fn waitExecution(ptr: *anyopaque, io: Io, allocator: Allocator, options: CallOptions, operation_name: []const u8, sink: upstream_api.OperationSink) Error!void {
        const self = fromPtr(ptr);
        const encoded = try encode(allocator, WaitExecutionMessage{ .name = operation_name });
        defer allocator.free(encoded);
        return self.relayOperations(io, allocator, options, methods.wait_execution, encoded, sink);
    }

    fn relayOperations(self: *GrpcUpstream, io: Io, allocator: Allocator, options: CallOptions, method: []const u8, request: []const u8, sink: upstream_api.OperationSink) Error!void {
        var metadata: [max_metadata]http2.HeaderView = undefined;
        var call = self.client.serverStreaming(allocator, method, request, grpcOptions(options, &metadata)) catch |err| return clientError(allocator, options, err);
        defer call.deinit();

        while (try call.recv(allocator)) |message| {
            defer allocator.free(message);
            const header = upstream_api.decodeOperationHeader(message) catch return malformed(allocator, options, "Operation");
            sink.emit(io, message) catch return error.WriteFailed;
            // The stream ends here; `call.deinit` resets it if the trailers
            // have not arrived yet.
            if (header.done) return;
        }
        var status = try call.finish();
        if (!status.isOk()) return failWithStatus(allocator, options, &status);
        status.deinit(allocator);
        return localStatusError(allocator, options, .unavailable, "operation stream ended before the operation was done", error.UpstreamUnavailable);
    }

    // Calls

    fn unary(self: *GrpcUpstream, allocator: Allocator, options: CallOptions, method: []const u8, request: []const u8) Error!grpc_client.UnaryResult {
        var metadata: [max_metadata]http2.HeaderView = undefined;
        return self.client.unary(allocator, method, request, grpcOptions(options, &metadata)) catch |err| return clientError(allocator, options, err);
    }

    /// The response of an OK call, owned by `allocator`.
    fn unaryOk(self: *GrpcUpstream, allocator: Allocator, options: CallOptions, method: []const u8, request: []const u8) Error![]u8 {
        var result = try self.unary(allocator, options, method, request);
        if (result.status.isOk()) {
            result.status.deinit(allocator);
            return result.response;
        }
        allocator.free(result.response);
        return failWithStatus(allocator, options, &result.status);
    }
};

const max_metadata = 3;

fn grpcOptions(options: CallOptions, metadata: *[max_metadata]http2.HeaderView) grpc_client.CallOptions {
    const ctx = options.ctx;
    var n: usize = 0;
    inline for (.{
        .{ "authorization", grpc_call.authorization_header },
        .{ "buildbuddy_api_key", grpc_call.buildbuddy_api_key_header },
        .{ "request_metadata_bin", grpc_call.request_metadata_header },
    }) |entry| {
        if (@field(ctx, entry[0])) |value| {
            metadata[n] = .{ .name = entry[1], .value = value };
            n += 1;
        }
    }
    return .{
        .metadata = metadata[0..n],
        .timeout_ms = if (ctx.grpc_timeout) |text| parseGrpcTimeoutMs(text) else null,
        .cancel = options.cancellation,
    };
}

/// Parses a `grpc-timeout` value ("100m", "30S", ...) into milliseconds,
/// rounding up. Invalid values are ignored (null).
pub fn parseGrpcTimeoutMs(text: []const u8) ?u64 {
    if (text.len < 2 or text.len > 9) return null;
    const amount = std.fmt.parseInt(u64, text[0 .. text.len - 1], 10) catch return null;
    return switch (text[text.len - 1]) {
        'H' => amount * std.time.ms_per_hour,
        'M' => amount * std.time.ms_per_min,
        'S' => amount * std.time.ms_per_s,
        'm' => amount,
        'u' => std.math.divCeil(u64, amount, 1000) catch unreachable,
        'n' => std.math.divCeil(u64, amount, 1_000_000) catch unreachable,
        else => null,
    };
}

/// Whether a non-OK status means the upstream could not be reached or did
/// not answer properly, as opposed to an answer.
fn isTransportFailure(status: grpc_client.Status) bool {
    if (status.code == .unavailable) return true;
    if (status.from_server) return false;
    return switch (status.code) {
        // Our own limits, not the upstream's health.
        .deadline_exceeded, .resource_exhausted => false,
        else => true,
    };
}

/// Converts a failed call's status into the interface error, handing the
/// status to `options.status` when set. Consumes `status`.
fn failWithStatus(allocator: Allocator, options: CallOptions, status: *grpc_client.Status) Error {
    if (options.cancelled()) {
        status.deinit(allocator);
        return error.ExecutionCancelled;
    }
    const transport = isTransportFailure(status.*);
    if (options.status) |out| {
        out.deinit(allocator);
        out.* = .{ .code = status.code, .message = status.message, .details_bin = status.details_bin };
        status.* = .{};
    } else {
        status.deinit(allocator);
    }
    return if (transport) error.UpstreamUnavailable else error.UpstreamStatus;
}

fn localStatusError(allocator: Allocator, options: CallOptions, code: reapi.StatusCode, message: []const u8, err: Error) Error {
    if (options.status) |out| {
        const copy = allocator.dupe(u8, message) catch return error.OutOfMemory;
        out.deinit(allocator);
        out.* = .{ .code = code, .message = copy };
    }
    return err;
}

fn localStatus(allocator: Allocator, options: CallOptions, code: reapi.StatusCode, message: []const u8) Error {
    return localStatusError(allocator, options, code, message, error.UpstreamStatus);
}

fn malformed(allocator: Allocator, options: CallOptions, what: []const u8) Error {
    if (options.cancelled()) return error.ExecutionCancelled;
    var buf: [128]u8 = undefined;
    const message = std.fmt.bufPrint(&buf, "malformed {s} response from upstream", .{what}) catch "malformed response from upstream";
    return localStatusError(allocator, options, .internal, message, error.UpstreamUnavailable);
}

fn clientError(allocator: Allocator, options: CallOptions, err: grpc_client.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidMetadata => localStatus(allocator, options, .invalid_argument, "forwarded request metadata is not a valid HTTP/2 header value"),
    };
}

fn encode(allocator: Allocator, message: anytype) Error![]u8 {
    return protobuf.encodeAlloc(allocator, message) catch return error.OutOfMemory;
}

const GetActionResultMessage = struct {
    instance_name: []const u8,
    request: upstream_api.GetActionResultRequest,

    pub fn encode(self: GetActionResultMessage, writer: *protobuf.Writer) !void {
        if (self.instance_name.len != 0) try writer.writeStringField(1, self.instance_name);
        try writer.writeMessageField(2, self.request.action_digest);
        if (self.request.inline_stdout) try writer.writeBoolField(3, true);
        if (self.request.inline_stderr) try writer.writeBoolField(4, true);
    }
};

const ExecuteMessage = struct {
    instance_name: []const u8,
    request: upstream_api.ExecuteRequest,

    const Policy = struct {
        priority: i32,
        pub fn encode(self: Policy, writer: *protobuf.Writer) !void {
            try writer.writeInt32Field(1, self.priority);
        }
    };

    pub fn encode(self: ExecuteMessage, writer: *protobuf.Writer) !void {
        if (self.instance_name.len != 0) try writer.writeStringField(1, self.instance_name);
        if (self.request.skip_cache_lookup) try writer.writeBoolField(3, true);
        try writer.writeMessageField(6, self.request.action_digest);
        if (self.request.priority != 0) try writer.writeMessageField(7, Policy{ .priority = self.request.priority });
    }
};

const WaitExecutionMessage = struct {
    name: []const u8,

    pub fn encode(self: WaitExecutionMessage, writer: *protobuf.Writer) !void {
        try writer.writeStringField(1, self.name);
    }
};

const DigestContext = struct {
    pub fn hash(_: DigestContext, digest: reapi.Digest) u64 {
        return std.hash.Wyhash.hash(@bitCast(digest.size_bytes), digest.hash);
    }
    pub fn eql(_: DigestContext, a: reapi.Digest, b: reapi.Digest) bool {
        return a.size_bytes == b.size_bytes and std.mem.eql(u8, a.hash, b.hash);
    }
};
const DigestSet = std.HashMapUnmanaged(reapi.Digest, void, DigestContext, std.hash_map.default_max_load_percentage);
const DigestMap = std.HashMapUnmanaged(reapi.Digest, usize, DigestContext, std.hash_map.default_max_load_percentage);

/// An `std.Io.Writer` that forwards to a `body_sink.Writer`.
const SinkWriter = struct {
    interface: Io.Writer,
    io: Io,
    allocator: Allocator,
    sink: body_sink.Writer,
    emitted: u64 = 0,

    fn init(io: Io, allocator: Allocator, sink: body_sink.Writer, buffer: []u8) SinkWriter {
        return .{
            .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer },
            .io = io,
            .allocator = allocator,
            .sink = sink,
        };
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *SinkWriter = @alignCast(@fieldParentPtr("interface", w));
        try self.emit(w.buffered());
        w.end = 0;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |bytes| {
            try self.emit(bytes);
            consumed += bytes.len;
        }
        const pattern = data[data.len - 1];
        for (0..splat) |_| {
            try self.emit(pattern);
            consumed += pattern.len;
        }
        return consumed;
    }

    fn emit(self: *SinkWriter, bytes: []const u8) Io.Writer.Error!void {
        if (bytes.len == 0) return;
        self.sink.writeAll(self.io, self.allocator, bytes) catch return error.WriteFailed;
        self.emitted += bytes.len;
    }
};

/// A `body_sink.Writer` that appends to a list.
const Collector = struct {
    list: *std.ArrayListUnmanaged(u8),

    fn sink(self: *Collector) body_sink.Writer {
        return .{ .ctx = self, .write_all = append };
    }

    fn append(ctx: *anyopaque, _: Io, allocator: Allocator, bytes: []const u8) anyerror!void {
        const self: *Collector = @ptrCast(@alignCast(ctx));
        try self.list.appendSlice(allocator, bytes);
    }
};

const testing = std.testing;
const cas = @import("cas.zig");
const grpc_http2_server = @import("grpc_http2_server.zig");
const grpc_record = @import("grpc_record.zig");
const http2_frame = @import("http2_frame.zig");

fn digestOf(data: []const u8, hex: *[64]u8) reapi.Digest {
    return .{ .hash = cas.Digest.fromBytes(data).formatHex(hex), .size_bytes = @intCast(data.len) };
}

fn testBlob(allocator: Allocator, len: usize, seed: u64) ![]u8 {
    const data = try allocator.alloc(u8, len);
    var prng: std.Random.DefaultPrng = .init(seed);
    // Compressible runs mixed with random bytes.
    for (data, 0..) |*b, i| b.* = if ((i / 512) % 3 == 0) prng.random().int(u8) else @truncate(i / 512);
    return data;
}

/// An in-memory REAPI server behind the in-repo HTTP/2 server.
const FakeRemote = struct {
    allocator: Allocator,
    mutex: Io.Mutex = .init,
    blobs: std.StringHashMapUnmanaged([]u8) = .empty,
    action_hash: []const u8 = "",
    action_result: []const u8 = "",
    seen_authorization: ?[]u8 = null,
    seen_api_key: ?[]u8 = null,
    seen_request_metadata: ?[]u8 = null,
    seen_timeout: ?[]u8 = null,
    last_execute: ?[]u8 = null,
    find_missing_calls: std.atomic.Value(u32) = .init(0),
    batch_read_calls: std.atomic.Value(u32) = .init(0),
    batch_update_calls: std.atomic.Value(u32) = .init(0),
    read_calls: std.atomic.Value(u32) = .init(0),
    write_calls: std.atomic.Value(u32) = .init(0),
    zstd_reads: std.atomic.Value(u32) = .init(0),
    zstd_writes: std.atomic.Value(u32) = .init(0),
    read_cancellations: std.atomic.Value(u32) = .init(0),
    /// Delay between ByteStream.Read chunks.
    read_delay_ms: u32 = 0,
    /// ByteStream.Write fails with this after reading the upload, e.g.
    /// error.AlreadyExists (ALREADY_EXISTS), as BuildBuddy answers when a
    /// concurrent upload of the same blob finished first.
    write_error: ?anyerror = null,

    fn deinit(self: *FakeRemote) void {
        var it = self.blobs.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*);
        }
        self.blobs.deinit(self.allocator);
        inline for (.{ "seen_authorization", "seen_api_key", "seen_request_metadata", "seen_timeout", "last_execute" }) |field| {
            if (@field(self, field)) |v| self.allocator.free(v);
        }
    }

    fn dispatcher(self: *FakeRemote) grpc_http2_server.Dispatcher {
        return .{
            .ctx = self,
            .handle_unary = unary,
            .handle_server_streaming_response = serverStreaming,
            .start_client_streaming = startClientStreaming,
        };
    }

    fn store(self: *FakeRemote, io: Io, data: []const u8) !void {
        var hex: [64]u8 = undefined;
        const digest = digestOf(data, &hex);
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.blobs.contains(digest.hash)) return;
        const key = try self.allocator.dupe(u8, digest.hash);
        errdefer self.allocator.free(key);
        try self.blobs.put(self.allocator, key, try self.allocator.dupe(u8, data));
    }

    /// A copy of the stored blob, owned by `allocator`.
    fn lookup(self: *FakeRemote, io: Io, allocator: Allocator, digest: reapi.Digest) !?[]u8 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const data = self.blobs.get(digest.hash) orelse return null;
        if (data.len != digest.size_bytes) return null;
        return try allocator.dupe(u8, data);
    }

    fn record(self: *FakeRemote, io: Io, call: grpc_call.Call) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        inline for (.{
            .{ "seen_authorization", "authorization" },
            .{ "seen_api_key", "buildbuddy_api_key" },
            .{ "seen_request_metadata", "request_metadata_bin" },
            .{ "seen_timeout", "grpc_timeout" },
        }) |pair| {
            if (@field(call.ctx, pair[1])) |value| {
                if (@field(self, pair[0])) |old| self.allocator.free(old);
                @field(self, pair[0]) = try self.allocator.dupe(u8, value);
            }
        }
    }

    fn payloadOf(body: []const u8) ![]const u8 {
        var it = grpc_record.Iterator.init(body);
        const message = (try it.next()) orelse return error.MissingGrpcMessage;
        return message.payload;
    }

    fn framed(allocator: Allocator, message: anytype) ![]u8 {
        const payload = try protobuf.encodeAlloc(allocator, message);
        defer allocator.free(payload);
        return grpc_record.encodeAlloc(allocator, .{ .payload = payload });
    }

    fn framedBytes(allocator: Allocator, payload: []const u8) ![]u8 {
        return grpc_record.encodeAlloc(allocator, .{ .payload = payload });
    }

    fn unary(ctx: *anyopaque, io: Io, allocator: Allocator, call: grpc_call.Call) anyerror![]u8 {
        const self: *FakeRemote = @ptrCast(@alignCast(ctx));
        try self.record(io, call);
        const payload = try payloadOf(call.body);
        var reader = protobuf.Reader.init(payload);

        if (std.mem.eql(u8, call.method, methods.get_capabilities)) return framedBytes(allocator, "capabilities");
        if (std.mem.eql(u8, call.method, methods.get_action_result)) {
            const request = try reapi.GetActionResultRequest.decode(&reader);
            if (request.action_digest) |digest| {
                if (std.mem.eql(u8, digest.hash, self.action_hash)) return framedBytes(allocator, self.action_result);
            }
            return call.fail(allocator, .{ .code = .not_found, .message = "no such action" });
        }
        if (std.mem.eql(u8, call.method, methods.find_missing_blobs)) {
            _ = self.find_missing_calls.fetchAdd(1, .monotonic);
            var request = try reapi.FindMissingBlobsRequest.decodeOwned(allocator, &reader);
            defer request.deinit(allocator);
            var missing: std.ArrayListUnmanaged(reapi.Digest) = .empty;
            defer missing.deinit(allocator);
            for (request.blob_digests) |digest| {
                const found = try self.lookup(io, allocator, digest);
                if (found) |data| allocator.free(data) else try missing.append(allocator, digest);
            }
            return framed(allocator, reapi.FindMissingBlobsResponse{ .missing_blob_digests = missing.items });
        }
        if (std.mem.eql(u8, call.method, methods.batch_read_blobs)) {
            _ = self.batch_read_calls.fetchAdd(1, .monotonic);
            var request = try reapi.BatchReadBlobsRequest.decodeOwned(allocator, &reader);
            defer request.deinit(allocator);
            const items = try allocator.alloc(reapi.BatchReadBlobsResponse.Item, request.digests.len);
            defer allocator.free(items);
            var owned: std.ArrayListUnmanaged([]u8) = .empty;
            defer {
                for (owned.items) |data| allocator.free(data);
                owned.deinit(allocator);
            }
            // Answer in reverse order: clients must match by digest.
            for (request.digests, 0..) |digest, i| {
                const slot = &items[items.len - 1 - i];
                if (try self.lookup(io, allocator, digest)) |data| {
                    try owned.append(allocator, data);
                    slot.* = .{ .digest = digest, .data = data, .status = .{ .code = .ok } };
                } else {
                    slot.* = .{ .digest = digest, .status = .{ .code = .not_found, .message = "missing" } };
                }
            }
            return framed(allocator, reapi.BatchReadBlobsResponse{ .responses = items });
        }
        if (std.mem.eql(u8, call.method, methods.batch_update_blobs)) {
            _ = self.batch_update_calls.fetchAdd(1, .monotonic);
            var request = try reapi.BatchUpdateBlobsRequest.decodeOwned(allocator, &reader);
            defer request.deinit(allocator);
            const items = try allocator.alloc(reapi.BatchUpdateBlobsResponse.Item, request.requests.len);
            defer allocator.free(items);
            for (request.requests, items) |item, *out| {
                var hex: [64]u8 = undefined;
                const actual = digestOf(item.data, &hex);
                if (std.mem.eql(u8, actual.hash, item.digest.hash) and actual.size_bytes == item.digest.size_bytes) {
                    try self.store(io, item.data);
                    out.* = .{ .digest = item.digest, .status = .{ .code = .ok } };
                } else {
                    out.* = .{ .digest = item.digest, .status = .{ .code = .invalid_argument, .message = "digest mismatch" } };
                }
            }
            return framed(allocator, reapi.BatchUpdateBlobsResponse{ .responses = items });
        }
        return call.fail(allocator, .{ .code = .unimplemented, .message = call.method });
    }

    fn serverStreaming(ctx: *anyopaque, io: Io, allocator: Allocator, call: grpc_call.Call) anyerror!void {
        const self: *FakeRemote = @ptrCast(@alignCast(ctx));
        try self.record(io, call);
        const payload = try payloadOf(call.body);
        var reader = protobuf.Reader.init(payload);
        const writer = call.writer.?;

        if (std.mem.eql(u8, call.method, methods.bytestream_read)) {
            _ = self.read_calls.fetchAdd(1, .monotonic);
            const request = try bytestream.ReadRequest.decode(&reader);
            const resource = bytestream.parseResource(request.resource_name) catch
                return call.fail(allocator, .{ .code = .invalid_argument, .message = "bad resource name" });
            const data = try self.lookup(io, allocator, .{ .hash = resource.hash, .size_bytes = @intCast(resource.size_bytes) }) orelse
                return call.fail(allocator, .{ .code = .not_found, .message = "blob not found" });
            defer allocator.free(data);

            var encoded: Io.Writer.Allocating = .init(allocator);
            defer encoded.deinit();
            if (resource.compressor == .zstd) {
                _ = self.zstd_reads.fetchAdd(1, .monotonic);
                // No pledged size: the frame does not record the content size.
                var compressor = try zstd.Compressor.init(.{});
                defer compressor.deinit();
                var pos: usize = 0;
                while (pos < data.len) : (pos += 100_000) try compressor.update(data[pos..@min(data.len, pos + 100_000)], &encoded.writer);
                try compressor.finish(&encoded.writer);
            } else {
                try encoded.writer.writeAll(data);
            }

            const bytes = encoded.written();
            var pos: usize = 0;
            while (pos < bytes.len) {
                if (self.read_delay_ms > 0) {
                    try io.sleep(.fromMilliseconds(self.read_delay_ms), .awake);
                    if (call.cancellation) |flag| if (flag.load(.acquire)) {
                        _ = self.read_cancellations.fetchAdd(1, .monotonic);
                        return error.ExecutionCancelled;
                    };
                }
                const end = @min(bytes.len, pos + 64 * 1024);
                const record_bytes = try framed(allocator, bytestream.ReadResponse{ .data = bytes[pos..end] });
                defer allocator.free(record_bytes);
                writer.writeAll(io, allocator, record_bytes) catch |err| {
                    if (call.cancellation) |flag| if (flag.load(.acquire)) {
                        _ = self.read_cancellations.fetchAdd(1, .monotonic);
                        return error.ExecutionCancelled;
                    };
                    return err;
                };
                pos = end;
            }
            return;
        }
        if (std.mem.eql(u8, call.method, methods.execute)) {
            const request = try reapi.ExecuteRequest.decode(&reader);
            {
                self.mutex.lockUncancelable(io);
                defer self.mutex.unlock(io);
                if (self.last_execute) |old| self.allocator.free(old);
                self.last_execute = try self.allocator.dupe(u8, payload);
            }
            const hash = request.action_digest.?.hash;
            const first = try framed(allocator, reapi.Operation{ .name = "operations/7" });
            defer allocator.free(first);
            try writer.writeAll(io, allocator, first);
            // Actions whose hash starts with "00" never finish.
            if (std.mem.startsWith(u8, hash, "00")) return;
            const done = try framed(allocator, reapi.Operation{ .name = "operations/7", .done = true });
            defer allocator.free(done);
            try writer.writeAll(io, allocator, done);
            return;
        }
        return call.fail(allocator, .{ .code = .unimplemented, .message = call.method });
    }

    const Upload = struct {
        remote: *FakeRemote,
        bytes: std.ArrayListUnmanaged(u8) = .empty,

        fn append(ctx: *anyopaque, _: Io, allocator: Allocator, bytes: []const u8) anyerror!void {
            const self: *Upload = @ptrCast(@alignCast(ctx));
            try self.bytes.appendSlice(allocator, bytes);
        }

        fn finish(ctx: *anyopaque, io: Io, allocator: Allocator) anyerror![]u8 {
            const self: *Upload = @ptrCast(@alignCast(ctx));
            var it = grpc_record.Iterator.init(self.bytes.items);
            var name: []const u8 = "";
            var received: std.ArrayListUnmanaged(u8) = .empty;
            defer received.deinit(allocator);
            var finished = false;
            while (try it.next()) |message| {
                var reader = protobuf.Reader.init(message.payload);
                const request = try bytestream.WriteRequest.decode(&reader);
                if (name.len == 0) name = request.resource_name;
                if (finished) return error.WriteAfterFinish;
                if (request.write_offset != received.items.len) return error.WrongWriteOffset;
                try received.appendSlice(allocator, request.data);
                finished = request.finish_write;
            }
            if (!finished) return error.UploadNotFinished;
            if (self.remote.write_error) |err| return err;
            const resource = try bytestream.parseResource(name);
            if (resource.upload_uuid == null) return error.MissingUploadUuid;
            const raw = if (resource.compressor == .zstd) blk: {
                _ = self.remote.zstd_writes.fetchAdd(1, .monotonic);
                break :blk try zstd.decompressStreamAlloc(allocator, received.items, resource.size_bytes);
            } else try allocator.dupe(u8, received.items);
            defer allocator.free(raw);
            var hex: [64]u8 = undefined;
            const actual = digestOf(raw, &hex);
            if (!std.mem.eql(u8, actual.hash, resource.hash) or raw.len != resource.size_bytes) return error.DigestMismatch;
            try self.remote.store(io, raw);
            return framed(allocator, bytestream.WriteResponse{ .committed_size = @intCast(received.items.len) });
        }

        fn deinit(ctx: *anyopaque, _: Io, allocator: Allocator) void {
            const self: *Upload = @ptrCast(@alignCast(ctx));
            self.bytes.deinit(allocator);
            allocator.destroy(self);
        }
    };

    fn startClientStreaming(ctx: *anyopaque, io: Io, allocator: Allocator, call: grpc_call.Call) anyerror!grpc_http2_server.ClientStream {
        const self: *FakeRemote = @ptrCast(@alignCast(ctx));
        try self.record(io, call);
        _ = self.write_calls.fetchAdd(1, .monotonic);
        const upload = try allocator.create(Upload);
        upload.* = .{ .remote = self };
        return .{ .ctx = upload, .append_fn = Upload.append, .finish_fn = Upload.finish, .deinit_fn = Upload.deinit };
    }
};

const Harness = struct {
    remote: FakeRemote,
    server: grpc_client.TestServer,
    dialer: http2.TcpDialer,
    plain: http2.PlainConnector,
    grpc: GrpcUpstream,

    fn create(config: Config) !*Harness {
        const self = try testing.allocator.create(Harness);
        errdefer testing.allocator.destroy(self);
        self.remote = .{ .allocator = testing.allocator };
        try self.server.start(testing.io, self.remote.dispatcher());
        self.dialer = .{ .host = "127.0.0.1", .port = self.server.port };
        self.plain = .{ .dialer = self.dialer.dialer() };
        self.grpc = .init(testing.allocator, testing.io, self.plain.connector(), .{ .authority = "localhost", .scheme = "http" }, config);
        return self;
    }

    fn destroy(self: *Harness) void {
        self.grpc.deinit();
        self.server.stop();
        self.remote.deinit();
        testing.allocator.destroy(self);
    }
};

const empty_ctx: grpc_call.RequestContext = .{};

const Operations = struct {
    list: std.ArrayListUnmanaged([]u8) = .empty,

    fn sink(self: *Operations) upstream_api.OperationSink {
        return .{ .ctx = self, .on_operation = append };
    }

    fn append(ctx: *anyopaque, _: Io, operation: []const u8) anyerror!void {
        const self: *Operations = @ptrCast(@alignCast(ctx));
        try self.list.append(testing.allocator, try testing.allocator.dupe(u8, operation));
    }

    fn deinit(self: *Operations) void {
        for (self.list.items) |op| testing.allocator.free(op);
        self.list.deinit(testing.allocator);
    }
};

test "unary calls forward per-call metadata and the deadline, and AC misses are null" {
    const h = try Harness.create(.{});
    defer h.destroy();
    const io = testing.io;
    h.remote.action_hash = "ab" ** 32;
    h.remote.action_result = "\x0a\x03raw";

    var ctx: grpc_call.RequestContext = .{};
    defer ctx.deinit(testing.allocator);
    try ctx.capture(testing.allocator, grpc_call.authorization_header, "Bearer token-1");
    try ctx.capture(testing.allocator, grpc_call.buildbuddy_api_key_header, "key-1");
    try ctx.capture(testing.allocator, grpc_call.request_metadata_header, "CgQKAmlk");
    try ctx.capture(testing.allocator, grpc_call.grpc_timeout_header, "30S");
    const up = h.grpc.interface();

    const caps = try h.grpc.getCapabilities(io, testing.allocator, .{ .ctx = &ctx });
    defer testing.allocator.free(caps);
    try testing.expectEqualStrings("capabilities", caps);
    try testing.expectEqualStrings("Bearer token-1", h.remote.seen_authorization.?);
    try testing.expectEqualStrings("key-1", h.remote.seen_api_key.?);
    try testing.expectEqualStrings("CgQKAmlk", h.remote.seen_request_metadata.?);
    // Forwarded as a deadline: the remaining time in milliseconds.
    const seen_timeout = h.remote.seen_timeout.?;
    try testing.expect(std.mem.endsWith(u8, seen_timeout, "m"));
    const remaining_ms = try std.fmt.parseInt(u64, seen_timeout[0 .. seen_timeout.len - 1], 10);
    try testing.expect(remaining_ms > 25_000 and remaining_ms <= 30_000);

    const hit = (try up.getActionResult(io, testing.allocator, .{ .ctx = &ctx }, .{ .action_digest = .{ .hash = "ab" ** 32, .size_bytes = 3 } })).?;
    defer testing.allocator.free(hit);
    try testing.expectEqualSlices(u8, "\x0a\x03raw", hit);
    try testing.expectEqual(@as(?[]u8, null), try up.getActionResult(io, testing.allocator, .{ .ctx = &ctx }, .{ .action_digest = .{ .hash = "cd" ** 32, .size_bytes = 3 } }));
    try testing.expect(up.isOnline(io));
}

test "batch calls are split under the size limit and large blobs use ByteStream" {
    const h = try Harness.create(.{ .max_batch_bytes = 4096, .max_find_missing_digests = 3 });
    defer h.destroy();
    const io = testing.io;
    const up = h.grpc.interface();
    const options: CallOptions = .{ .ctx = &empty_ctx };

    var data: [9][]u8 = undefined;
    var hexes: [9][64]u8 = undefined;
    var blobs: [9]upstream_api.UploadBlob = undefined;
    for (&data, 0..) |*d, i| d.* = try testBlob(testing.allocator, if (i == 4) 20_000 else 1000 + i, i);
    defer for (data) |d| testing.allocator.free(d);
    for (&blobs, 0..) |*b, i| b.* = .{ .digest = digestOf(data[i], &hexes[i]), .data = data[i] };

    var statuses: [9]reapi.StatusCode = undefined;
    try up.batchUpdateBlobs(io, testing.allocator, options, &blobs, &statuses);
    for (statuses) |s| try testing.expectEqual(reapi.StatusCode.ok, s);
    try testing.expect(h.remote.batch_update_calls.load(.acquire) >= 3);
    // The 20 KB blob went through ByteStream.Write, zstd-compressed.
    try testing.expectEqual(@as(u32, 1), h.remote.write_calls.load(.acquire));
    try testing.expectEqual(@as(u32, 1), h.remote.zstd_writes.load(.acquire));

    // A wrong digest is reported per blob.
    var bad_hex: [64]u8 = undefined;
    const bad: upstream_api.UploadBlob = .{ .digest = digestOf("other", &bad_hex), .data = "wrong" };
    var bad_status: [1]reapi.StatusCode = undefined;
    try up.batchUpdateBlobs(io, testing.allocator, options, &.{bad}, &bad_status);
    try testing.expectEqual(reapi.StatusCode.invalid_argument, bad_status[0]);

    var unknown_hex: [64]u8 = undefined;
    const unknown = digestOf("never stored", &unknown_hex);
    const queried = [_]reapi.Digest{ blobs[0].digest, unknown, blobs[4].digest, blobs[8].digest, unknown, blobs[1].digest, blobs[2].digest };
    var missing: [queried.len]bool = undefined;
    try up.findMissingBlobs(io, testing.allocator, options, &queried, &missing);
    try testing.expectEqualSlices(bool, &.{ false, true, false, false, true, false, false }, &missing);
    try testing.expectEqual(@as(u32, 3), h.remote.find_missing_calls.load(.acquire));

    const reads = try up.batchReadBlobs(io, testing.allocator, options, &queried);
    defer upstream_api.freeBlobReads(testing.allocator, reads);
    const expected = [_]?usize{ 0, null, 4, 8, null, 1, 2 };
    for (reads, expected) |read, want| {
        if (want) |i| {
            try testing.expectEqual(reapi.StatusCode.ok, read.status);
            try testing.expectEqualSlices(u8, data[i], read.data);
        } else {
            try testing.expectEqual(reapi.StatusCode.not_found, read.status);
            try testing.expectEqual(@as(usize, 0), read.data.len);
        }
    }
    try testing.expect(h.remote.batch_read_calls.load(.acquire) >= 2);
    try testing.expectEqual(@as(u32, 1), h.remote.read_calls.load(.acquire));
}

const Collected = struct {
    list: std.ArrayListUnmanaged(u8) = .empty,
    fail_after: ?usize = null,
    cancel: ?*std.atomic.Value(bool) = null,

    fn sink(self: *Collected) body_sink.Writer {
        return .{ .ctx = self, .write_all = append };
    }

    fn append(ctx: *anyopaque, _: Io, _: Allocator, bytes: []const u8) anyerror!void {
        const self: *Collected = @ptrCast(@alignCast(ctx));
        try self.list.appendSlice(testing.allocator, bytes);
        if (self.cancel) |flag| flag.store(true, .release);
        if (self.fail_after) |limit| if (self.list.items.len >= limit) return error.DiskFull;
    }
};

test "ByteStream zstd write and read of a multi-megabyte blob, and identity mode" {
    const h = try Harness.create(.{});
    defer h.destroy();
    const io = testing.io;
    const up = h.grpc.interface();
    const options: CallOptions = .{ .ctx = &empty_ctx };

    const data = try testBlob(testing.allocator, 6 * 1024 * 1024 + 123, 42);
    defer testing.allocator.free(data);
    var hex: [64]u8 = undefined;
    const digest = digestOf(data, &hex);

    var source: Io.Reader = .fixed(data);
    try up.writeBlob(io, testing.allocator, options, digest, &source);
    try testing.expectEqual(@as(u32, 1), h.remote.zstd_writes.load(.acquire));

    var collected: Collected = .{};
    defer collected.list.deinit(testing.allocator);
    try up.readBlob(io, testing.allocator, options, digest, collected.sink());
    try testing.expectEqual(@as(u32, 1), h.remote.zstd_reads.load(.acquire));
    try testing.expectEqualSlices(u8, data, collected.list.items);

    // Without zstd, plain `blobs/` resource names.
    h.grpc.config.bytestream_zstd = false;
    const small = "uncompressed bytestream blob";
    var small_hex: [64]u8 = undefined;
    const small_digest = digestOf(small, &small_hex);
    var small_source: Io.Reader = .fixed(small);
    try up.writeBlob(io, testing.allocator, options, small_digest, &small_source);
    var small_collected: Collected = .{};
    defer small_collected.list.deinit(testing.allocator);
    try up.readBlob(io, testing.allocator, options, small_digest, small_collected.sink());
    try testing.expectEqualStrings(small, small_collected.list.items);
    try testing.expectEqual(@as(u32, 1), h.remote.zstd_writes.load(.acquire));
    try testing.expectEqual(@as(u32, 1), h.remote.zstd_reads.load(.acquire));
}

test "ByteStream errors: NOT_FOUND, failing sink and short source" {
    const h = try Harness.create(.{});
    defer h.destroy();
    const io = testing.io;
    const up = h.grpc.interface();
    const options: CallOptions = .{ .ctx = &empty_ctx };

    var missing_hex: [64]u8 = undefined;
    var collected: Collected = .{};
    defer collected.list.deinit(testing.allocator);
    try testing.expectError(error.NotFound, up.readBlob(io, testing.allocator, options, digestOf("absent", &missing_hex), collected.sink()));

    const data = try testBlob(testing.allocator, 1024 * 1024, 3);
    defer testing.allocator.free(data);
    try h.remote.store(io, data);
    var hex: [64]u8 = undefined;
    const digest = digestOf(data, &hex);
    var failing: Collected = .{ .fail_after = 1 };
    defer failing.list.deinit(testing.allocator);
    try testing.expectError(error.WriteFailed, up.readBlob(io, testing.allocator, options, digest, failing.sink()));

    var short: Io.Reader = .fixed(data[0 .. data.len - 1]);
    try testing.expectError(error.ReadFailed, up.writeBlob(io, testing.allocator, options, digest, &short));

    // The connection is still usable and nothing was marked offline.
    try testing.expect(up.isOnline(io));
    var ok: Collected = .{};
    defer ok.list.deinit(testing.allocator);
    try up.readBlob(io, testing.allocator, options, digest, ok.sink());
    try testing.expectEqualSlices(u8, data, ok.list.items);
}

test "a ByteStream write answered ALREADY_EXISTS succeeds; other errors still fail" {
    const h = try Harness.create(.{});
    defer h.destroy();
    const io = testing.io;
    const up = h.grpc.interface();
    var status: grpc_call.ResponseStatus = .{};
    defer status.deinit(testing.allocator);
    const options: CallOptions = .{ .ctx = &empty_ctx, .status = &status };

    const data = try testBlob(testing.allocator, 3 * 1024 * 1024, 11);
    defer testing.allocator.free(data);
    var hex: [64]u8 = undefined;
    const digest = digestOf(data, &hex);

    h.remote.write_error = error.AlreadyExists;
    var source: Io.Reader = .fixed(data);
    try up.writeBlob(io, testing.allocator, options, digest, &source);
    try testing.expectEqual(@as(u32, 1), h.remote.write_calls.load(.acquire));

    // Any other server error is still a failure.
    h.remote.write_error = error.FileNotFound;
    var again: Io.Reader = .fixed(data);
    try testing.expectError(error.UpstreamStatus, up.writeBlob(io, testing.allocator, options, digest, &again));
    try testing.expectEqual(@as(?reapi.StatusCode, .not_found), status.code);
    try testing.expect(up.isOnline(io));
}

test "cancellation mid-stream stops the read and the server sees it" {
    const h = try Harness.create(.{});
    defer h.destroy();
    const io = testing.io;
    const up = h.grpc.interface();
    h.remote.read_delay_ms = 5;

    const data = try testBlob(testing.allocator, 4 * 1024 * 1024, 9);
    defer testing.allocator.free(data);
    try h.remote.store(io, data);
    var hex: [64]u8 = undefined;

    var cancel: std.atomic.Value(bool) = .init(false);
    var collected: Collected = .{ .cancel = &cancel };
    defer collected.list.deinit(testing.allocator);
    try testing.expectError(error.ExecutionCancelled, up.readBlob(io, testing.allocator, .{ .ctx = &empty_ctx, .cancellation = &cancel }, digestOf(data, &hex), collected.sink()));
    try testing.expect(collected.list.items.len < data.len);
    try testing.expect(up.isOnline(io));

    var waited: usize = 0;
    while (h.remote.read_cancellations.load(.acquire) == 0) : (waited += 1) {
        if (waited > 2000) return error.ServerNeverSawCancellation;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
}

test "Execute relays raw Operations; a stream that ends early is UNAVAILABLE and goes offline" {
    const h = try Harness.create(.{});
    defer h.destroy();
    const io = testing.io;
    const up = h.grpc.interface();
    var status: grpc_call.ResponseStatus = .{};
    defer status.deinit(testing.allocator);
    const options: CallOptions = .{ .ctx = &empty_ctx, .instance_name = "main", .status = &status };

    var ops: Operations = .{};
    defer ops.deinit();
    try up.execute(io, testing.allocator, options, .{ .action_digest = .{ .hash = "ab" ** 32, .size_bytes = 140 }, .skip_cache_lookup = true, .priority = 5 }, ops.sink());
    try testing.expectEqual(@as(usize, 2), ops.list.items.len);
    const first = try upstream_api.decodeOperationHeader(ops.list.items[0]);
    const last = try upstream_api.decodeOperationHeader(ops.list.items[1]);
    try testing.expectEqualStrings("operations/7", first.name);
    try testing.expect(!first.done and last.done);
    const raw_done = try protobuf.encodeAlloc(testing.allocator, reapi.Operation{ .name = "operations/7", .done = true });
    defer testing.allocator.free(raw_done);
    try testing.expectEqualSlices(u8, raw_done, ops.list.items[1]);

    // instance_name, skip_cache_lookup, action_digest and the priority policy.
    var reader = protobuf.Reader.init(h.remote.last_execute.?);
    var fields: [3]bool = .{ false, false, false };
    while (try reader.next()) |tag| switch (tag.field_number) {
        1 => fields[0] = std.mem.eql(u8, try reader.readString(), "main"),
        7 => {
            var policy = try reader.readMessage();
            const policy_tag = (try policy.next()).?;
            fields[1] = policy_tag.field_number == 1 and try policy.readInt64() == 5;
        },
        3 => fields[2] = try reader.readBool(),
        else => try reader.skipField(tag.wire_type),
    };
    try testing.expectEqualSlices(bool, &.{ true, true, true }, &fields);

    var early: Operations = .{};
    defer early.deinit();
    try testing.expectError(error.UpstreamUnavailable, up.execute(io, testing.allocator, options, .{ .action_digest = .{ .hash = "00" ** 32, .size_bytes = 1 } }, early.sink()));
    try testing.expectEqual(@as(usize, 1), early.list.items.len);
    try testing.expectEqual(reapi.StatusCode.unavailable, status.code.?);
    try testing.expect(!up.isOnline(io));
    try testing.expectError(error.UpstreamOffline, up.execute(io, testing.allocator, options, .{ .action_digest = .{ .hash = "ab" ** 32, .size_bytes = 1 } }, early.sink()));
}

test "WaitExecution sends the operation name and relays the stream" {
    const Script = struct {
        fn run(peer: *http2.PeerConn, _: usize, _: ?*anyopaque) anyerror!void {
            try peer.handshake(&.{});
            var request = try peer.readRequest();
            defer request.deinit(peer.allocator);
            if (!std.mem.eql(u8, request.header(":path").?, methods.wait_execution)) return error.WrongPath;
            var it = grpc_record.Iterator.init(request.body.items);
            var reader = protobuf.Reader.init((try it.next()).?.payload);
            const tag = (try reader.next()).?;
            if (tag.field_number != 1 or !std.mem.eql(u8, try reader.readString(), "operations/42")) return error.WrongRequest;

            try peer.writeHeaders(request.stream_id, &.{
                .{ .name = ":status", .value = "200" },
                .{ .name = "content-type", .value = "application/grpc" },
            }, false);
            inline for (.{ false, true }) |done| {
                const message = try protobuf.encodeAlloc(peer.allocator, reapi.Operation{ .name = "operations/42", .done = done });
                defer peer.allocator.free(message);
                const record_bytes = try grpc_record.encodeAlloc(peer.allocator, .{ .payload = message });
                defer peer.allocator.free(record_bytes);
                try peer.writeFrame(.data, 0, request.stream_id, record_bytes);
            }
            try peer.writeHeaders(request.stream_id, &.{.{ .name = "grpc-status", .value = "0" }}, true);
            while (true) {
                const f = peer.next() catch break;
                if (f.type == .goaway) break;
            }
        }
    };
    const io = testing.io;
    const peer = try http2.TestPeer.start(io, testing.allocator, 1, Script.run, null);
    var dialer: http2.TcpDialer = .{ .host = "127.0.0.1", .port = peer.port };
    var plain: http2.PlainConnector = .{ .dialer = dialer.dialer() };
    var grpc: GrpcUpstream = .init(testing.allocator, io, plain.connector(), .{ .authority = "localhost", .scheme = "http" }, .{});
    {
        var ops: Operations = .{};
        defer ops.deinit();
        try grpc.interface().waitExecution(io, testing.allocator, .{ .ctx = &empty_ctx }, "operations/42", ops.sink());
        try testing.expectEqual(@as(usize, 2), ops.list.items.len);
        try testing.expect((try upstream_api.decodeOperationHeader(ops.list.items[1])).done);
    }
    grpc.deinit();
    try peer.finish();
}

test "an unreachable upstream is UNAVAILABLE, then offline until the backoff passes" {
    const io = testing.io;
    // A port with no listener.
    const address = try Io.net.IpAddress.parse("127.0.0.1", 0);
    var server = try address.listen(io, .{});
    const port = server.socket.address.getPort();
    server.deinit(io);

    var dialer: http2.TcpDialer = .{ .host = "127.0.0.1", .port = port };
    var plain: http2.PlainConnector = .{ .dialer = dialer.dialer() };
    var grpc: GrpcUpstream = .init(testing.allocator, io, plain.connector(), .{ .authority = "localhost", .scheme = "http" }, .{ .backoff = .{ .initial_ns = 60 * std.time.ns_per_s } });
    defer grpc.deinit();
    const up = grpc.interface();
    var status: grpc_call.ResponseStatus = .{};
    defer status.deinit(testing.allocator);
    const options: CallOptions = .{ .ctx = &empty_ctx, .status = &status };

    try testing.expectError(error.UpstreamUnavailable, up.getActionResult(io, testing.allocator, options, .{ .action_digest = .{ .hash = "ab" ** 32, .size_bytes = 1 } }));
    try testing.expectEqual(reapi.StatusCode.unavailable, status.code.?);
    try testing.expect(std.mem.indexOf(u8, status.message, "ConnectionRefused") != null);
    try testing.expectError(error.UpstreamOffline, up.getActionResult(io, testing.allocator, options, .{ .action_digest = .{ .hash = "ab" ** 32, .size_bytes = 1 } }));
    switch (up.state(io)) {
        .online => return error.TestUnexpectedResult,
        .offline => |offline| try testing.expectEqual(@as(u32, 1), offline.consecutive_failures),
    }
}

test "this client never writes to the upstream ActionCache" {
    const source = @embedFile("upstream_grpc.zig");
    try testing.expect(std.mem.indexOf(u8, source, "Update" ++ "ActionResult") == null);
    try testing.expect(std.mem.indexOf(u8, source, "ac_update" ++ "_action_result") == null);
}

test "grpc-timeout values become millisecond deadlines" {
    try testing.expectEqual(@as(?u64, 30_000), parseGrpcTimeoutMs("30S"));
    try testing.expectEqual(@as(?u64, 7_200_000), parseGrpcTimeoutMs("2H"));
    try testing.expectEqual(@as(?u64, 60_000), parseGrpcTimeoutMs("1M"));
    try testing.expectEqual(@as(?u64, 5), parseGrpcTimeoutMs("5m"));
    try testing.expectEqual(@as(?u64, 2), parseGrpcTimeoutMs("1500u"));
    try testing.expectEqual(@as(?u64, 1), parseGrpcTimeoutMs("1n"));
    try testing.expectEqual(@as(?u64, null), parseGrpcTimeoutMs("5"));
    try testing.expectEqual(@as(?u64, null), parseGrpcTimeoutMs("123456789S"));
    try testing.expectEqual(@as(?u64, null), parseGrpcTimeoutMs("5x"));
}
