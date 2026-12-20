//! gRPC client over `http2_client`: unary, server-streaming and
//! client-streaming calls.
//!
//! - Messages use gRPC length-prefixed framing, uncompressed
//!   (`grpc-accept-encoding: identity`).
//! - Per-call metadata is sent as given, so a handler can forward the
//!   `authorization`, `x-buildbuddy-api-key` and
//!   `build.bazel.remote.execution.v2.requestmetadata-bin` values it
//!   received (`-bin` values stay base64, as received).
//! - Every outcome is a gRPC `Status`: grpc-status, grpc-message
//!   (percent-decoded) and grpc-status-details-bin (base64-decoded, an encoded
//!   `google.rpc.Status`) from the trailers, or a status synthesized from a
//!   transport failure (UNAVAILABLE), the deadline (DEADLINE_EXCEEDED) or
//!   cancellation (CANCELLED). Zig errors are only allocation failures and
//!   caller mistakes.
//! - Deadlines are sent as `grpc-timeout` and enforced locally;
//!   cancellation polls a caller-owned atomic flag. Both reset the stream.
//! - The `Client` keeps a small pool of connections: one until it carries
//!   `Options.streams_per_connection` streams, then more, up to
//!   `Options.max_connections` (see `Client.acquire`). Connections are
//!   replaced after GOAWAY or loss. Consecutive connect failures back off
//!   exponentially; while backing off with no connection up the client is
//!   offline (`Client.isOffline`) and calls fail fast with UNAVAILABLE, also
//!   while the one reconnect attempt after a failure is still dialing (only
//!   the first connect is waited for). A call whose stream the server
//!   refused before processing it (GOAWAY, REFUSED_STREAM) is retried once.
//! - Plaintext h2c with prior knowledge (`http2_client.PlainConnector`,
//!   scheme "http") for tests and e2e; TLS via `tls_stream.Connector`.
//!
//! Calls block the calling thread, in line with the rest of actiond.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const http2 = @import("http2_client.zig");
const reapi = @import("reapi.zig");

pub const Code = reapi.StatusCode;

/// The outcome of a call. `message` and `details_bin` are owned by the
/// allocator passed to the call.
pub const Status = struct {
    code: Code = .ok,
    /// Percent-decoded `grpc-message`.
    message: []u8 = &.{},
    /// Base64-decoded `grpc-status-details-bin`: an encoded
    /// `google.rpc.Status` including `details`. Empty when absent.
    details_bin: []u8 = &.{},
    /// True when the server sent this status in grpc-status; false when the
    /// client produced it (connection loss, reset, deadline, cancellation,
    /// malformed or non-gRPC response).
    from_server: bool = false,

    pub fn isOk(self: Status) bool {
        return self.code == .ok;
    }

    pub fn deinit(self: *Status, allocator: Allocator) void {
        allocator.free(self.message);
        allocator.free(self.details_bin);
        self.* = .{};
    }
};

pub const UnaryResult = struct {
    status: Status,
    /// The response message when `status` is OK, otherwise empty. Owned.
    response: []u8 = &.{},

    pub fn deinit(self: *UnaryResult, allocator: Allocator) void {
        self.status.deinit(allocator);
        allocator.free(self.response);
        self.* = .{ .status = .{} };
    }
};

pub const CallOptions = struct {
    /// Extra request metadata. Names must be lowercase, must not start with
    /// ':' and must not be one the client sets itself (content-type, te,
    /// grpc-timeout, grpc-encoding, grpc-accept-encoding, user-agent).
    metadata: []const http2.HeaderView = &.{},
    /// Relative deadline, sent as `grpc-timeout` and enforced locally.
    timeout_ms: ?u64 = null,
    /// Polled; when set the call is reset and ends with CANCELLED.
    cancel: ?*const std.atomic.Value(bool) = null,
};

pub const Options = struct {
    /// `:authority`, normally the upstream host name.
    authority: []const u8,
    /// "https" over TLS, "http" for plaintext h2c.
    scheme: []const u8 = "https",
    user_agent: []const u8 = "actiond-grpc/0.1",
    http2: http2.Options = .{},
    /// Backoff after the first failed connect; doubles per consecutive
    /// failure (with +-20% jitter) up to `backoff_max_ms`.
    backoff_initial_ms: u32 = 250,
    backoff_max_ms: u32 = 30_000,
    /// Larger response messages fail the call with RESOURCE_EXHAUSTED.
    max_receive_message_bytes: usize = 64 * 1024 * 1024,
    /// Most connections to the server (capped at `Client.max_pool_size`).
    /// A new one is dialed only when every open one carries
    /// `streams_per_connection` streams (or the server's
    /// SETTINGS_MAX_CONCURRENT_STREAMS, if lower).
    max_connections: u32 = 16,
    /// Streams per connection before another connection is opened. gRPC
    /// servers commonly allow 100 concurrent streams; staying at or below
    /// that also spreads bulk transfers over several TCP (and TLS) streams.
    streams_per_connection: u32 = 100,
};

pub const Connectivity = struct {
    pub const State = enum {
        /// No connection yet, or the last one ended cleanly.
        idle,
        connecting,
        ready,
        /// The last connect attempt failed; calls fail fast until
        /// `retry_in_ms` has passed.
        offline,
    };
    state: State,
    consecutive_failures: u32,
    /// Error of the last failed connect attempt.
    last_error: ?anyerror,
    retry_in_ms: i64,
};

pub const Error = error{InvalidMetadata} || Allocator.Error;

fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

pub const Client = struct {
    allocator: Allocator,
    io: Io,
    connector: http2.Connector,
    options: Options,

    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    /// Open connections, each with one reference held by the pool.
    pool: [max_pool_size]Pooled = undefined,
    pool_len: usize = 0,
    connecting: bool = false,
    consecutive_failures: u32 = 0,
    last_error: ?anyerror = null,
    retry_at_ms: i64 = 0,
    connect_attempts: u64 = 0,
    prng: std.Random.DefaultPrng,

    /// `allocator` is used for connections (it must be thread-safe); each
    /// call takes its own allocator for results. `options` slices must
    /// outlive the client. The client must not move once used.
    pub fn init(allocator: Allocator, io: Io, connector: http2.Connector, options: Options) Client {
        var seed: [8]u8 = undefined;
        io.random(&seed);
        return .{
            .allocator = allocator,
            .io = io,
            .connector = connector,
            .options = options,
            .prng = .init(std.mem.readInt(u64, &seed, .little)),
        };
    }

    pub const max_pool_size = 32;

    const Pooled = struct {
        conn: *http2.Connection,
        /// Callers that chose this connection and have not finished
        /// `openStream` yet, so they count towards its load before the
        /// stream exists.
        opening: u32 = 0,
    };

    /// Closes the connections (GOAWAY). All calls must have finished.
    pub fn deinit(self: *Client) void {
        for (self.pool[0..self.pool_len]) |entry| entry.conn.release();
        self.pool_len = 0;
    }

    /// Number of pooled connections (usable or draining).
    pub fn connectionCount(self: *Client) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.pool_len;
    }

    fn anyUsableLocked(self: *Client) bool {
        for (self.pool[0..self.pool_len]) |entry| {
            if (entry.conn.isUsable()) return true;
        }
        return false;
    }

    pub fn connectivity(self: *Client) Connectivity {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const now = nowMs(self.io);
        const state: Connectivity.State = if (self.anyUsableLocked())
            .ready
        else if (self.connecting)
            .connecting
        else if (self.consecutive_failures > 0)
            .offline
        else
            .idle;
        return .{
            .state = state,
            .consecutive_failures = self.consecutive_failures,
            .last_error = self.last_error,
            .retry_in_ms = if (state == .offline) @max(self.retry_at_ms - now, 0) else 0,
        };
    }

    /// True when the last connect attempt failed and no connection is up.
    pub fn isOffline(self: *Client) bool {
        return self.connectivity().state == .offline;
    }

    /// Number of connections dialed so far.
    pub fn connectAttempts(self: *Client) u64 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.connect_attempts;
    }

    const Acquired = union(enum) {
        conn: *http2.Connection,
        offline: struct { err: anyerror, retry_in_ms: i64 },
    };

    /// Returns a usable connection with a reference held for the caller and
    /// one `opening` count, which the caller drops with `opened` once its
    /// `openStream` returned; connects if needed.
    ///
    /// The least loaded pooled connection is used while its streams (open
    /// plus opening) are below `Options.streams_per_connection` and the
    /// peer's SETTINGS_MAX_CONCURRENT_STREAMS. When every connection is that
    /// busy, another one is dialed, up to `Options.max_connections`; past
    /// that, or while a dial is in progress or backing off, the least loaded
    /// one is shared anyway (`openStream` then waits for a stream slot if the
    /// peer's limit is reached).
    fn acquire(self: *Client) Acquired {
        const io = self.io;
        self.mutex.lockUncancelable(io);
        while (true) {
            if (self.retireOneLocked()) continue;
            if (self.leastLoadedLocked()) |best| {
                const limit = @min(self.options.streams_per_connection, best.load.peer_max);
                const busy = best.load.active + self.pool[best.index].opening >= limit;
                const full = self.pool_len >= @min(@max(self.options.max_connections, 1), max_pool_size);
                const backing_off = self.consecutive_failures > 0 and nowMs(io) < self.retry_at_ms;
                if (!busy or full or self.connecting or backing_off) {
                    const entry = &self.pool[best.index];
                    entry.opening += 1;
                    entry.conn.retain();
                    self.mutex.unlock(io);
                    return .{ .conn = entry.conn };
                }
            } else if (self.connecting) {
                if (self.consecutive_failures > 0) {
                    // Reconnecting after a failure: the upstream is probably
                    // down, and a dial to a dead host can hang until its
                    // timeout. Fail fast instead of queueing every call
                    // behind that one probe.
                    const result: Acquired = .{ .offline = .{ .err = self.last_error.?, .retry_in_ms = 0 } };
                    self.mutex.unlock(io);
                    return result;
                }
                self.cond.waitUncancelable(io, &self.mutex);
                continue;
            }
            const now = nowMs(io);
            if (self.consecutive_failures > 0 and now < self.retry_at_ms) {
                const result: Acquired = .{ .offline = .{ .err = self.last_error.?, .retry_in_ms = self.retry_at_ms - now } };
                self.mutex.unlock(io);
                return result;
            }
            self.connecting = true;
            self.connect_attempts += 1;
            self.mutex.unlock(io);

            const result = self.connectNow();

            self.mutex.lockUncancelable(io);
            self.connecting = false;
            self.cond.broadcast(io);
            if (result) |conn| {
                self.consecutive_failures = 0;
                self.last_error = null;
                if (self.pool_len == max_pool_size) {
                    self.mutex.unlock(io);
                    conn.release();
                    self.mutex.lockUncancelable(io);
                    continue;
                }
                self.pool[self.pool_len] = .{ .conn = conn };
                self.pool_len += 1;
                continue;
            } else |err| {
                self.consecutive_failures +|= 1;
                self.last_error = err;
                const backoff = self.backoffMsLocked();
                self.retry_at_ms = nowMs(io) + backoff;
                // Another connection may still be up: use it.
                if (self.anyUsableLocked()) continue;
                self.mutex.unlock(io);
                return .{ .offline = .{ .err = err, .retry_in_ms = backoff } };
            }
        }
    }

    /// Drops one connection that can open no more streams from the pool
    /// (its open streams keep it alive until they finish). Returns false
    /// when there is none; true after releasing it, with the lock held
    /// again.
    fn retireOneLocked(self: *Client) bool {
        for (self.pool[0..self.pool_len], 0..) |entry, index| {
            if (entry.conn.isUsable()) continue;
            self.pool[index] = self.pool[self.pool_len - 1];
            self.pool_len -= 1;
            self.mutex.unlock(self.io);
            entry.conn.release();
            self.mutex.lockUncancelable(self.io);
            return true;
        }
        return false;
    }

    const LeastLoaded = struct { index: usize, load: http2.Connection.StreamLoad };

    fn leastLoadedLocked(self: *Client) ?LeastLoaded {
        var best: ?LeastLoaded = null;
        var best_total: u64 = std.math.maxInt(u64);
        for (self.pool[0..self.pool_len], 0..) |entry, index| {
            const load = entry.conn.streamLoad();
            const total = @as(u64, load.active) + entry.opening;
            if (total < best_total) {
                best_total = total;
                best = .{ .index = index, .load = load };
            }
        }
        return best;
    }

    /// Drops the `opening` count `acquire` added for `conn`.
    fn opened(self: *Client, conn: *http2.Connection) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.pool[0..self.pool_len]) |*entry| {
            if (entry.conn == conn) {
                entry.opening -|= 1;
                return;
            }
        }
    }

    fn connectNow(self: *Client) !*http2.Connection {
        const transport = try self.connector.connect(self.io, self.allocator);
        return http2.Connection.start(self.allocator, self.io, transport, self.options.http2);
    }

    fn backoffMsLocked(self: *Client) i64 {
        const shift: u6 = @intCast(@min(self.consecutive_failures - 1, 30));
        const base = @min(@as(u64, self.options.backoff_initial_ms) << shift, self.options.backoff_max_ms);
        const jitter = self.prng.random().float(f64) * 0.4 + 0.8;
        return @intFromFloat(@as(f64, @floatFromInt(base)) * jitter);
    }

    /// A unary call. `request` is the encoded request message.
    pub fn unary(self: *Client, allocator: Allocator, method: []const u8, request: []const u8, options: CallOptions) Error!UnaryResult {
        const wait = self.waitFor(options);
        var attempt: usize = 0;
        while (true) : (attempt += 1) {
            var call = try self.start(allocator, method, options, wait, request);
            defer call.deinit();
            const response = try call.recv(allocator);
            errdefer if (response) |r| allocator.free(r);
            var status = try call.finishStatus();
            if (status.isOk() and response == null) {
                status.deinit(allocator);
                status = try makeStatus(allocator, .internal, "upstream sent no response message", .{});
            }
            if (!status.isOk()) {
                if (response) |r| allocator.free(r);
                if (call.not_processed and attempt == 0) {
                    status.deinit(allocator);
                    continue;
                }
                return .{ .status = status };
            }
            return .{ .status = status, .response = response.? };
        }
    }

    /// Starts a server-streaming call: sends `request`, then read messages
    /// with `Call.recv` and the status with `Call.finish`.
    pub fn serverStreaming(self: *Client, allocator: Allocator, method: []const u8, request: []const u8, options: CallOptions) Error!Call {
        return self.start(allocator, method, options, self.waitFor(options), request);
    }

    /// Starts a client-streaming call: send messages with `Call.send`, then
    /// `Call.closeSend` and read the response with `Call.recv` and
    /// `Call.finish`.
    pub fn clientStreaming(self: *Client, allocator: Allocator, method: []const u8, options: CallOptions) Error!Call {
        return self.start(allocator, method, options, self.waitFor(options), null);
    }

    fn waitFor(self: *Client, options: CallOptions) http2.Wait {
        return .{
            .cancel = options.cancel,
            .deadline = if (options.timeout_ms) |ms|
                Io.Clock.Timestamp.fromNow(self.io, .{ .raw = .fromMilliseconds(@intCast(@min(ms, std.math.maxInt(i64)))), .clock = .awake })
            else
                null,
        };
    }

    /// Opens the stream and, if `request` is set, sends it with END_STREAM.
    /// Transport failures end up in the returned call's status.
    fn start(self: *Client, allocator: Allocator, method: []const u8, options: CallOptions, wait: http2.Wait, request: ?[]const u8) Error!Call {
        try validateMetadata(options.metadata);
        var call: Call = .{
            .allocator = allocator,
            .wait = wait,
            .max_receive = self.options.max_receive_message_bytes,
        };
        errdefer call.deinit();

        var timeout_buf: [16]u8 = undefined;
        const headers = try allocator.alloc(http2.HeaderView, 9 + options.metadata.len);
        defer allocator.free(headers);
        var n: usize = 0;
        for ([_]http2.HeaderView{
            .{ .name = ":method", .value = "POST" },
            .{ .name = ":scheme", .value = self.options.scheme },
            .{ .name = ":path", .value = method },
            .{ .name = ":authority", .value = self.options.authority },
            .{ .name = "content-type", .value = "application/grpc" },
            .{ .name = "te", .value = "trailers" },
            .{ .name = "user-agent", .value = self.options.user_agent },
            .{ .name = "grpc-accept-encoding", .value = "identity" },
        }) |h| {
            headers[n] = h;
            n += 1;
        }
        if (wait.deadline) |deadline| {
            headers[n] = .{ .name = "grpc-timeout", .value = formatTimeout(&timeout_buf, deadline.durationFromNow(self.io).raw.toMilliseconds()) };
            n += 1;
        }
        for (options.metadata) |m| {
            headers[n] = m;
            n += 1;
        }

        // A connection that turns out unusable between acquire and open
        // (GOAWAY or loss in between) is retired and the open retried:
        // nothing was sent on it.
        var tries: usize = 0;
        while (true) : (tries += 1) {
            const conn = switch (self.acquire()) {
                .conn => |conn| conn,
                .offline => |offline| {
                    call.not_processed = true;
                    call.status = try makeStatus(allocator, .unavailable, "upstream unavailable: {s} (next connect attempt in {d} ms)", .{ @errorName(offline.err), offline.retry_in_ms });
                    return call;
                },
            };
            defer conn.release();
            const opened_stream = conn.openStream(headers[0..n], false, wait);
            self.opened(conn);
            const stream = opened_stream catch |err| switch (err) {
                error.ConnectionDraining, error.ConnectionLost => if (tries < 2) continue else {
                    call.not_processed = true;
                    call.status = try call.statusFromError(err, conn);
                    return call;
                },
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    call.status = try call.statusFromError(err, conn);
                    return call;
                },
            };
            call.stream = stream;
            break;
        }
        if (request) |message| call.sendMessage(message, true) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // The status is set, or the server ended the call early and
            // `recv`/`finish` read its trailers.
            error.CallFailed => {},
        };
        return call;
    }
};

fn validateMetadata(metadata: []const http2.HeaderView) error{InvalidMetadata}!void {
    const reserved = [_][]const u8{ "content-type", "te", "grpc-timeout", "grpc-encoding", "grpc-accept-encoding", "user-agent" };
    for (metadata) |m| {
        if (m.name.len == 0 or m.name[0] == ':') return error.InvalidMetadata;
        for (m.name) |c| if (std.ascii.isUpper(c)) return error.InvalidMetadata;
        for (reserved) |r| if (std.mem.eql(u8, m.name, r)) return error.InvalidMetadata;
    }
}

/// gRPC timeouts have at most 8 digits.
fn formatTimeout(buf: *[16]u8, ms: i64) []const u8 {
    const clamped: u64 = @intCast(@max(ms, 1));
    if (clamped <= 99_999_999) return std.fmt.bufPrint(buf, "{d}m", .{clamped}) catch unreachable;
    return std.fmt.bufPrint(buf, "{d}S", .{@min(clamped / 1000, 99_999_999)}) catch unreachable;
}

fn makeStatus(allocator: Allocator, code: Code, comptime fmt: []const u8, args: anytype) Allocator.Error!Status {
    return .{ .code = code, .message = try std.fmt.allocPrint(allocator, fmt, args) };
}

/// One RPC. Not thread-safe; use from one thread.
pub const Call = struct {
    allocator: Allocator,
    stream: ?*http2.Stream = null,
    wait: http2.Wait,
    max_receive: usize,
    /// Set once the outcome is known.
    status: ?Status = null,
    /// True when the server never saw the call (no connection, or the
    /// stream was refused before processing), so a retry cannot duplicate
    /// work.
    not_processed: bool = false,
    send_closed: bool = false,
    headers_checked: bool = false,

    /// Sends one message. On `error.CallFailed` the call is over: get the
    /// status from `finish`.
    pub fn send(self: *Call, message: []const u8) error{ CallFailed, OutOfMemory }!void {
        return self.sendMessage(message, false);
    }

    /// Sends the last message and END_STREAM.
    pub fn sendLast(self: *Call, message: []const u8) error{ CallFailed, OutOfMemory }!void {
        return self.sendMessage(message, true);
    }

    /// Ends the request stream.
    pub fn closeSend(self: *Call) error{ CallFailed, OutOfMemory }!void {
        if (self.send_closed) return;
        const stream = self.stream orelse return error.CallFailed;
        if (self.status != null) return error.CallFailed;
        self.send_closed = true;
        stream.writeData("", true, self.wait) catch |err| {
            try self.failSend(err);
            return error.CallFailed;
        };
    }

    fn sendMessage(self: *Call, message: []const u8, last: bool) error{ CallFailed, OutOfMemory }!void {
        const stream = self.stream orelse return error.CallFailed;
        if (self.status != null or self.send_closed) return error.CallFailed;
        if (message.len > std.math.maxInt(u32)) return error.CallFailed;
        const framed = try self.allocator.alloc(u8, 5 + message.len);
        defer self.allocator.free(framed);
        framed[0] = 0;
        std.mem.writeInt(u32, framed[1..5], @intCast(message.len), .big);
        @memcpy(framed[5..], message);
        if (last) self.send_closed = true;
        stream.writeData(framed, last, self.wait) catch |err| {
            try self.failSend(err);
            return error.CallFailed;
        };
    }

    /// A failed write: the server may already have ended the call with a
    /// status (then the reset that follows is not the outcome).
    fn failSend(self: *Call, err: http2.Error) Allocator.Error!void {
        switch (err) {
            error.StreamReset, error.StreamClosed => {
                self.send_closed = true;
                return;
            },
            else => {},
        }
        try self.end(err);
    }

    /// Receives the next message, or null when there are no more (or the
    /// call failed); then call `finish` for the status. The message is owned
    /// by `allocator`.
    pub fn recv(self: *Call, allocator: Allocator) Allocator.Error!?[]u8 {
        if (self.status != null or self.stream == null) return null;
        if (!try self.checkHeaders()) return null;

        var prefix: [5]u8 = undefined;
        switch (try self.readExact(&prefix)) {
            .ok => {},
            .eof => {
                try self.finishFromTrailers();
                return null;
            },
            .failed => return null,
            .truncated => {
                try self.fail(.internal, "upstream response ended inside a gRPC message header", .{});
                return null;
            },
        }
        if (prefix[0] != 0) {
            try self.fail(.internal, "upstream sent a compressed gRPC message (flag {d}) without negotiation", .{prefix[0]});
            return null;
        }
        const len = std.mem.readInt(u32, prefix[1..5], .big);
        if (len > self.max_receive) {
            try self.fail(.resource_exhausted, "upstream message of {d} bytes exceeds the {d} byte limit", .{ len, self.max_receive });
            return null;
        }
        const message = try allocator.alloc(u8, len);
        errdefer allocator.free(message);
        if (len != 0) switch (try self.readExact(message)) {
            .ok => {},
            .failed => {
                allocator.free(message);
                return null;
            },
            .eof, .truncated => {
                allocator.free(message);
                try self.fail(.internal, "upstream response ended inside a gRPC message", .{});
                return null;
            },
        };
        return message;
    }

    /// Finishes the call: ends the request stream if still open, discards
    /// unread messages, reads the trailers and frees the stream. The caller
    /// owns the returned status (free with `Status.deinit` and the call's
    /// allocator).
    pub fn finish(self: *Call) Allocator.Error!Status {
        return self.finishStatus();
    }

    fn finishStatus(self: *Call) Allocator.Error!Status {
        if (self.status == null and self.stream != null) {
            if (!self.send_closed) self.closeSend() catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.CallFailed => {},
            };
            while (self.status == null) {
                const message = try self.recv(self.allocator) orelse break;
                self.allocator.free(message);
            }
        }
        const status = self.status orelse try makeStatus(self.allocator, .internal, "call ended without a status", .{});
        self.status = null;
        self.release();
        return status;
    }

    /// Cancels the call (RST_STREAM CANCEL) if it has not finished.
    pub fn cancel(self: *Call) Allocator.Error!void {
        if (self.status != null) return;
        try self.fail(.cancelled, "call cancelled by the client", .{});
    }

    /// Frees the call; resets the stream if it is still open.
    pub fn deinit(self: *Call) void {
        if (self.status) |*s| s.deinit(self.allocator);
        self.status = null;
        self.release();
    }

    fn release(self: *Call) void {
        if (self.stream) |stream| stream.deinit();
        self.stream = null;
    }

    fn fail(self: *Call, code: Code, comptime fmt: []const u8, args: anytype) Allocator.Error!void {
        if (self.stream) |stream| stream.cancel(.cancel);
        self.status = try makeStatus(self.allocator, code, fmt, args);
    }

    /// Ends the call with a status derived from a stream error.
    fn end(self: *Call, err: http2.Error) Allocator.Error!void {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        const stream = self.stream.?;
        switch (err) {
            error.Cancelled, error.DeadlineExceeded, error.Canceled => stream.cancel(.cancel),
            else => {},
        }
        self.status = try self.statusFromError(err, stream.conn);
    }

    fn statusFromError(self: *Call, err: http2.Error, conn: *http2.Connection) Allocator.Error!Status {
        const a = self.allocator;
        return switch (err) {
            error.Cancelled => makeStatus(a, .cancelled, "call cancelled by the client", .{}),
            error.Canceled => makeStatus(a, .cancelled, "calling task was canceled", .{}),
            error.DeadlineExceeded => makeStatus(a, .deadline_exceeded, "deadline exceeded", .{}),
            error.StreamRefused, error.ConnectionDraining => blk: {
                self.not_processed = true;
                break :blk makeStatus(a, .unavailable, "upstream refused the stream before processing it", .{});
            },
            error.StreamReset => blk: {
                const code = if (self.stream) |s| s.resetCode() orelse 0 else 0;
                break :blk makeStatus(a, codeForReset(code), "upstream reset the stream (HTTP/2 error code {d})", .{code});
            },
            error.ConnectionLost => blk: {
                const why = conn.failure() orelse error.ConnectionLost;
                if (conn.receivedGoAway()) |goaway| {
                    break :blk makeStatus(a, .unavailable, "connection to upstream lost: {s} (after GOAWAY code {d} \"{s}\")", .{ @errorName(why), goaway.error_code, goaway.debugData() });
                }
                break :blk makeStatus(a, .unavailable, "connection to upstream lost: {s}", .{@errorName(why)});
            },
            error.MalformedResponse => makeStatus(a, .internal, "malformed HTTP/2 response from upstream", .{}),
            error.StreamClosed => makeStatus(a, .internal, "stream already closed", .{}),
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    const ReadResult = enum { ok, eof, truncated, failed };

    fn readExact(self: *Call, buffer: []u8) Allocator.Error!ReadResult {
        const stream = self.stream.?;
        var filled: usize = 0;
        while (filled < buffer.len) {
            const n = stream.read(buffer[filled..], self.wait) catch |err| {
                try self.end(err);
                return .failed;
            };
            if (n == 0) return if (filled == 0) .eof else .truncated;
            filled += n;
        }
        return .ok;
    }

    /// Validates the response headers once. Returns false when the call is
    /// over (status set).
    fn checkHeaders(self: *Call) Allocator.Error!bool {
        if (self.headers_checked) return true;
        const stream = self.stream.?;
        const headers = stream.awaitHeaders(self.wait) catch |err| {
            try self.end(err);
            return false;
        };
        self.headers_checked = true;
        const http_status = findHeader(headers, ":status") orelse "";
        if (!std.mem.eql(u8, http_status, "200")) {
            // A grpc-status in the same block (trailers-only) wins.
            if (findHeader(headers, "grpc-status") == null) {
                try self.fail(codeForHttpStatus(http_status), "upstream answered HTTP status {s}", .{http_status});
                return false;
            }
        }
        return true;
    }

    fn finishFromTrailers(self: *Call) Allocator.Error!void {
        const stream = self.stream.?;
        const trailers = stream.trailerFields() orelse {
            try self.fail(.internal, "upstream ended the stream without trailers", .{});
            return;
        };
        self.status = try statusFromTrailers(self.allocator, trailers);
    }
};

fn findHeader(headers: []const http2.Header, name: []const u8) ?[]const u8 {
    for (headers) |h| if (std.mem.eql(u8, h.name, name)) return h.value;
    return null;
}

/// Builds the status from trailer fields (or a trailers-only header block).
pub fn statusFromTrailers(allocator: Allocator, fields: []const http2.Header) Allocator.Error!Status {
    const raw_code = findHeader(fields, "grpc-status") orelse
        return makeStatus(allocator, .internal, "upstream trailers have no grpc-status", .{});
    const number = std.fmt.parseInt(i32, raw_code, 10) catch
        return makeStatus(allocator, .internal, "upstream sent an invalid grpc-status \"{s}\"", .{raw_code});
    var status: Status = .{ .code = codeFromInt(number), .from_server = true };
    errdefer status.deinit(allocator);
    if (findHeader(fields, "grpc-message")) |message| status.message = try percentDecode(allocator, message);
    if (findHeader(fields, "grpc-status-details-bin")) |details| {
        status.details_bin = decodeBase64(allocator, details) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => &.{},
        };
    }
    return status;
}

fn codeFromInt(value: i32) Code {
    inline for (@typeInfo(Code).@"enum".fields) |field| {
        if (field.value == value) return @enumFromInt(value);
    }
    return .unknown;
}

/// gRPC's mapping for HTTP/2 RST_STREAM codes.
fn codeForReset(code: u32) Code {
    return switch (code) {
        @intFromEnum(http2.ErrorCode.refused_stream) => .unavailable,
        @intFromEnum(http2.ErrorCode.cancel) => .cancelled,
        @intFromEnum(http2.ErrorCode.enhance_your_calm) => .resource_exhausted,
        @intFromEnum(http2.ErrorCode.inadequate_security) => .permission_denied,
        else => .internal,
    };
}

/// gRPC's mapping for non-200 HTTP statuses without grpc-status.
fn codeForHttpStatus(status: []const u8) Code {
    const value = std.fmt.parseInt(u16, status, 10) catch return .unknown;
    return switch (value) {
        400 => .internal,
        401 => .unauthenticated,
        403 => .permission_denied,
        404 => .unimplemented,
        429, 502, 503, 504 => .unavailable,
        else => .unknown,
    };
}

fn percentDecode(allocator: Allocator, text: []const u8) Allocator.Error![]u8 {
    var out = try allocator.alloc(u8, text.len);
    var n: usize = 0;
    var i: usize = 0;
    while (i < text.len) : (n += 1) {
        if (text[i] == '%' and i + 2 < text.len) {
            if (std.fmt.parseInt(u8, text[i + 1 .. i + 3], 16)) |byte| {
                out[n] = byte;
                i += 3;
                continue;
            } else |_| {}
        }
        out[n] = text[i];
        i += 1;
    }
    return allocator.realloc(out, n) catch out[0..n];
}

/// Decodes padded or unpadded standard base64.
fn decodeBase64(allocator: Allocator, text: []const u8) ![]u8 {
    const trimmed = std.mem.trimEnd(u8, text, "=");
    const decoder = std.base64.standard_no_pad.Decoder;
    const out = try allocator.alloc(u8, try decoder.calcSizeForSlice(trimmed));
    errdefer allocator.free(out);
    try decoder.decode(out, trimmed);
    return out;
}

// -------------------------------------------------------------------------
// Tests

const testing = std.testing;
const grpc_http2_server = @import("grpc_http2_server.zig");
const grpc_record = @import("grpc_record.zig");
const grpc_call = @import("grpc_call.zig");
const reapi_dispatch = @import("reapi_dispatch.zig");
const protobuf = @import("protobuf_wire.zig");

/// The in-repo HTTP/2 server on a loopback port, as the test peer. Tests only.
pub const TestServer = struct {
    io: Io,
    server: Io.net.Server,
    port: u16,
    dispatcher: grpc_http2_server.Dispatcher,
    stopping: std.atomic.Value(bool) = .init(false),
    accept_future: Io.Future(void) = undefined,
    connections: Io.Group = .init,

    pub fn start(self: *TestServer, io: Io, dispatcher: grpc_http2_server.Dispatcher) !void {
        grpc_http2_server.ignoreSigpipe();
        const address = try Io.net.IpAddress.parse("127.0.0.1", 0);
        self.* = .{
            .io = io,
            .server = try address.listen(io, .{ .reuse_address = true }),
            .port = undefined,
            .dispatcher = dispatcher,
        };
        self.port = self.server.socket.address.getPort();
        self.accept_future = try io.concurrent(acceptLoop, .{self});
    }

    fn acceptLoop(self: *TestServer) void {
        while (true) {
            const stream = self.server.accept(self.io) catch return;
            if (self.stopping.load(.acquire)) {
                stream.close(self.io);
                return;
            }
            self.connections.concurrent(self.io, serveOne, .{ self, stream }) catch stream.close(self.io);
        }
    }

    fn serveOne(self: *TestServer, stream: Io.net.Stream) void {
        defer stream.close(self.io);
        grpc_http2_server.handleConnection(self.io, std.heap.smp_allocator, self.dispatcher, stream) catch {};
    }

    /// Clients must be closed first: connection handlers end when their
    /// client goes away.
    pub fn stop(self: *TestServer) void {
        self.stopping.store(true, .release);
        // Wake the blocked accept.
        if (Io.net.IpAddress.parse("127.0.0.1", self.port)) |address| {
            if (address.connect(self.io, .{ .mode = .stream })) |s| s.close(self.io) else |_| {}
        } else |_| {}
        self.accept_future.await(self.io);
        self.connections.await(self.io) catch {};
        self.server.deinit(self.io);
    }
};

/// Dials the given ports in order, repeating the last one.
const ListDialer = struct {
    ports: []const u16,
    dials: std.atomic.Value(usize) = .init(0),

    fn dialer(self: *ListDialer) http2.Dialer {
        return .{ .ctx = self, .dial_fn = dial };
    }

    fn dial(ctx: *anyopaque, io: Io) anyerror!Io.net.Socket.Handle {
        const self: *ListDialer = @ptrCast(@alignCast(ctx));
        const i = self.dials.fetchAdd(1, .monotonic);
        var tcp: http2.TcpDialer = .{ .host = "127.0.0.1", .port = self.ports[@min(i, self.ports.len - 1)] };
        return tcp.dialer().dial(io);
    }
};

/// Dispatcher for the in-repo server. The server only routes known REAPI
/// paths, so unary tests use GetCapabilities, server streaming
/// ByteStream.Read and client streaming ByteStream.Write, with commands in
/// the request payload.
const Probe = struct {
    cancellations: std.atomic.Value(u32) = .init(0),
    /// "hold" calls answer "held" once this is set.
    release_holds: std.atomic.Value(bool) = .init(false),
    last_timeout: [32]u8 = undefined,
    last_timeout_len: std.atomic.Value(usize) = .init(0),

    const unary_method = reapi_dispatch.capabilities_get;
    const stream_method = reapi_dispatch.bytestream_read;
    const upload_method = reapi_dispatch.bytestream_write;

    fn dispatcher(self: *Probe) grpc_http2_server.Dispatcher {
        return .{
            .ctx = self,
            .handle_unary = unary,
            .handle_server_streaming_response = serverStreaming,
            .start_client_streaming = startClientStreaming,
        };
    }

    fn payloadOf(body: []const u8) ![]const u8 {
        var it = grpc_record.Iterator.init(body);
        const message = (try it.next()) orelse return error.MissingGrpcMessage;
        return message.payload;
    }

    fn framed(allocator: Allocator, payload: []const u8) ![]u8 {
        return grpc_record.encodeAlloc(allocator, .{ .payload = payload });
    }

    fn waitForCancel(self: *Probe, io: Io, call: grpc_call.Call) !void {
        const flag = call.cancellation orelse return error.NoCancellation;
        var waited: usize = 0;
        while (!flag.load(.acquire)) : (waited += 1) {
            if (waited > 10_000) return error.NeverCancelled;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        _ = self.cancellations.fetchAdd(1, .monotonic);
        return error.ExecutionCancelled;
    }

    fn unary(ctx: *anyopaque, io: Io, allocator: Allocator, call: grpc_call.Call) anyerror![]u8 {
        const self: *Probe = @ptrCast(@alignCast(ctx));
        const payload = try payloadOf(call.body);
        if (call.ctx.grpc_timeout) |t| {
            const n = @min(t.len, self.last_timeout.len);
            @memcpy(self.last_timeout[0..n], t[0..n]);
            self.last_timeout_len.store(n, .release);
        }
        if (std.mem.startsWith(u8, payload, "echo:")) return framed(allocator, payload[5..]);
        if (std.mem.eql(u8, payload, "meta")) {
            const text = try std.fmt.allocPrint(allocator, "{s}|{s}|{s}", .{
                call.ctx.authorization orelse "-",
                call.ctx.buildbuddy_api_key orelse "-",
                call.ctx.request_metadata_bin orelse "-",
            });
            defer allocator.free(text);
            return framed(allocator, text);
        }
        if (std.mem.startsWith(u8, payload, "big:")) {
            const n = try std.fmt.parseInt(usize, payload[4..], 10);
            const data = try allocator.alloc(u8, n);
            defer allocator.free(data);
            fillPattern(data, 7);
            return framed(allocator, data);
        }
        if (std.mem.eql(u8, payload, "fail")) {
            const failure = try (reapi.PreconditionFailure{
                .violations = &.{.{ .type = reapi.PreconditionFailure.missing, .subject = "blobs/abc/1" }},
            }).toAny(allocator);
            defer allocator.free(failure.value);
            return call.fail(allocator, .{ .code = .failed_precondition, .message = "missing 1 blob: 100%", .details = &.{failure} });
        }
        if (std.mem.eql(u8, payload, "hang")) {
            try self.waitForCancel(io, call);
            unreachable;
        }
        if (std.mem.eql(u8, payload, "hold")) {
            var waited: usize = 0;
            while (!self.release_holds.load(.acquire)) : (waited += 1) {
                if (waited > 20_000) return error.NeverReleased;
                try io.sleep(.fromMilliseconds(1), .awake);
            }
            return framed(allocator, "held");
        }
        return error.UnknownCommand;
    }

    fn serverStreaming(ctx: *anyopaque, io: Io, allocator: Allocator, call: grpc_call.Call) anyerror!void {
        const self: *Probe = @ptrCast(@alignCast(ctx));
        const payload = try payloadOf(call.body);
        const writer = call.writer.?;
        if (std.mem.startsWith(u8, payload, "count:")) {
            var it = std.mem.splitScalar(u8, payload[6..], ':');
            const count = try std.fmt.parseInt(usize, it.next().?, 10);
            const size = try std.fmt.parseInt(usize, it.next().?, 10);
            const data = try allocator.alloc(u8, size);
            defer allocator.free(data);
            for (0..count) |i| {
                fillPattern(data, @truncate(i));
                const record = try framed(allocator, data);
                defer allocator.free(record);
                try writer.writeAll(io, allocator, record);
            }
            return;
        }
        if (std.mem.eql(u8, payload, "forever")) {
            const flag = call.cancellation.?;
            var i: usize = 0;
            while (!flag.load(.acquire)) : (i += 1) {
                const record = try framed(allocator, "tick");
                defer allocator.free(record);
                writer.writeAll(io, allocator, record) catch break;
                try io.sleep(.fromMilliseconds(2), .awake);
                if (i > 50_000) return error.NeverCancelled;
            }
            // Wait for the flag if the write failed first.
            try self.waitForCancel(io, call);
        }
        return error.UnknownCommand;
    }

    const Upload = struct {
        bytes: std.ArrayListUnmanaged(u8) = .empty,

        fn append(ctx: *anyopaque, _: Io, allocator: Allocator, bytes: []const u8) anyerror!void {
            const self: *Upload = @ptrCast(@alignCast(ctx));
            try self.bytes.appendSlice(allocator, bytes);
        }

        /// Responds with the message count and the SHA-256 of all payloads.
        fn finish(ctx: *anyopaque, _: Io, allocator: Allocator) anyerror![]u8 {
            const self: *Upload = @ptrCast(@alignCast(ctx));
            var hasher = std.crypto.hash.sha2.Sha256.init(.{});
            var it = grpc_record.Iterator.init(self.bytes.items);
            var count: u64 = 0;
            while (try it.next()) |message| : (count += 1) hasher.update(message.payload);
            var response: [40]u8 = undefined;
            std.mem.writeInt(u64, response[0..8], count, .big);
            hasher.final(response[8..40]);
            return framed(allocator, &response);
        }

        fn deinit(ctx: *anyopaque, _: Io, allocator: Allocator) void {
            const self: *Upload = @ptrCast(@alignCast(ctx));
            self.bytes.deinit(allocator);
            allocator.destroy(self);
        }
    };

    fn startClientStreaming(_: *anyopaque, _: Io, allocator: Allocator, _: grpc_call.Call) anyerror!grpc_http2_server.ClientStream {
        const upload = try allocator.create(Upload);
        upload.* = .{};
        return .{ .ctx = upload, .append_fn = Upload.append, .finish_fn = Upload.finish, .deinit_fn = Upload.deinit };
    }
};

fn fillPattern(data: []u8, seed: u8) void {
    for (data, 0..) |*b, i| b.* = @truncate(i *% 31 +% seed);
}

const Harness = struct {
    probe: Probe = .{},
    server: TestServer = undefined,
    dialer: ListDialer = undefined,
    ports: [1]u16 = undefined,
    plain: http2.PlainConnector = undefined,
    client: Client = undefined,

    fn start(self: *Harness, options: Options) !void {
        self.* = .{};
        try self.server.start(testing.io, self.probe.dispatcher());
        self.ports = .{self.server.port};
        self.dialer = .{ .ports = &self.ports };
        self.plain = .{ .dialer = self.dialer.dialer() };
        self.client = Client.init(testing.allocator, testing.io, self.plain.connector(), options);
    }

    fn stop(self: *Harness) void {
        self.client.deinit();
        self.server.stop();
    }
};

fn plainOptions() Options {
    return .{ .authority = "localhost", .scheme = "http" };
}

fn expectOkUnary(client: *Client, request: []const u8, expected: []const u8) !void {
    var result = try client.unary(testing.allocator, Probe.unary_method, request, .{ .timeout_ms = 20_000 });
    defer result.deinit(testing.allocator);
    if (!result.status.isOk()) {
        std.debug.print("unexpected status {t}: {s}\n", .{ result.status.code, result.status.message });
        return error.UnexpectedStatus;
    }
    try testing.expectEqualStrings(expected, result.response);
}

test "unary calls forward metadata and surface error details" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    try harness.start(plainOptions());
    defer harness.stop();
    const client = &harness.client;

    try expectOkUnary(client, "echo:hello", "hello");

    var meta = try client.unary(testing.allocator, Probe.unary_method, "meta", .{
        .timeout_ms = 30_000,
        .metadata = &.{
            .{ .name = "authorization", .value = "Bearer t0ken" },
            .{ .name = "x-buildbuddy-api-key", .value = "k3y" },
            .{ .name = "build.bazel.remote.execution.v2.requestmetadata-bin", .value = "CgQKAmJ6" },
        },
    });
    defer meta.deinit(testing.allocator);
    try testing.expect(meta.status.isOk());
    try testing.expectEqualStrings("Bearer t0ken|k3y|CgQKAmJ6", meta.response);
    const timeout = harness.probe.last_timeout[0..harness.probe.last_timeout_len.load(.acquire)];
    try testing.expect(std.mem.endsWith(u8, timeout, "m"));
    try testing.expect(try std.fmt.parseInt(u64, timeout[0 .. timeout.len - 1], 10) <= 30_000);

    var failed = try client.unary(testing.allocator, Probe.unary_method, "fail", .{});
    defer failed.deinit(testing.allocator);
    try testing.expectEqual(Code.failed_precondition, failed.status.code);
    try testing.expect(failed.status.from_server);
    try testing.expectEqualStrings("missing 1 blob: 100%", failed.status.message);
    try testing.expectEqual(@as(usize, 0), failed.response.len);
    // details_bin is the encoded google.rpc.Status with the PreconditionFailure.
    var reader = protobuf.Reader.init(failed.status.details_bin);
    var saw_detail = false;
    while (try reader.next()) |tag| switch (tag.field_number) {
        3 => {
            var any_reader = try reader.readMessage();
            const any = try reapi.Any.decode(&any_reader);
            try testing.expectEqualStrings(reapi.precondition_failure_type_url, any.type_url);
            try testing.expect(std.mem.indexOf(u8, any.value, "blobs/abc/1") != null);
            saw_detail = true;
        },
        else => try reader.skipField(tag.wire_type),
    };
    try testing.expect(saw_detail);

    try testing.expectError(error.InvalidMetadata, client.unary(testing.allocator, Probe.unary_method, "meta", .{
        .metadata = &.{.{ .name = "Authorization", .value = "x" }},
    }));
    try testing.expectEqual(@as(u64, 1), client.connectAttempts());
}

const ConcurrencyCtx = struct {
    client: *Client,
    failures: std.atomic.Value(u32) = .init(0),

    fn unaryWorker(self: *ConcurrencyCtx, index: usize) void {
        for (0..20) |round| {
            var buf: [64]u8 = undefined;
            const request = std.fmt.bufPrint(&buf, "echo:worker {d} round {d}", .{ index, round }) catch unreachable;
            expectOkUnary(self.client, request, request[5..]) catch {
                _ = self.failures.fetchAdd(1, .monotonic);
                return;
            };
        }
    }

    fn streamWorker(self: *ConcurrencyCtx, index: usize) void {
        self.streamOnce(index) catch {
            _ = self.failures.fetchAdd(1, .monotonic);
        };
    }

    fn streamOnce(self: *ConcurrencyCtx, index: usize) !void {
        var call = try self.client.serverStreaming(testing.allocator, Probe.stream_method, "count:40:3000", .{ .timeout_ms = 30_000 });
        defer call.deinit();
        var expected: [3000]u8 = undefined;
        var count: usize = 0;
        while (try call.recv(testing.allocator)) |message| : (count += 1) {
            defer testing.allocator.free(message);
            fillPattern(&expected, @truncate(count));
            try testing.expectEqualSlices(u8, &expected, message);
        }
        var status = try call.finish();
        defer status.deinit(testing.allocator);
        try testing.expect(status.isOk());
        try testing.expectEqual(@as(usize, 40), count);
        _ = index;
    }

    fn uploadWorker(self: *ConcurrencyCtx, index: usize) void {
        uploadAndCheck(self.client, 30, 10_000 + index) catch {
            _ = self.failures.fetchAdd(1, .monotonic);
        };
    }
};

fn uploadAndCheck(client: *Client, messages: usize, size: usize) !void {
    var call = try client.clientStreaming(testing.allocator, Probe.upload_method, .{ .timeout_ms = 60_000 });
    defer call.deinit();
    const data = try testing.allocator.alloc(u8, size);
    defer testing.allocator.free(data);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (0..messages) |i| {
        fillPattern(data, @truncate(i));
        hasher.update(data);
        try call.send(data);
    }
    try call.closeSend();
    const response = (try call.recv(testing.allocator)) orelse return error.NoResponse;
    defer testing.allocator.free(response);
    var status = try call.finish();
    defer status.deinit(testing.allocator);
    try testing.expect(status.isOk());
    try testing.expectEqual(@as(u64, messages), std.mem.readInt(u64, response[0..8], .big));
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    try testing.expectEqualSlices(u8, &digest, response[8..40]);
}

test "many concurrent unary, server-streaming and client-streaming calls share one connection" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    try harness.start(plainOptions());
    defer harness.stop();

    var ctx: ConcurrencyCtx = .{ .client = &harness.client };
    var group: Io.Group = .init;
    for (0..24) |i| try group.concurrent(testing.io, ConcurrencyCtx.unaryWorker, .{ &ctx, i });
    for (0..8) |i| try group.concurrent(testing.io, ConcurrencyCtx.streamWorker, .{ &ctx, i });
    for (0..4) |i| try group.concurrent(testing.io, ConcurrencyCtx.uploadWorker, .{ &ctx, i });
    try group.await(testing.io);
    try testing.expectEqual(@as(u32, 0), ctx.failures.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), harness.client.connectAttempts());
}

test "large messages flow through small windows in both directions" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    var options = plainOptions();
    options.http2 = .{ .stream_window = 16 * 1024, .connection_window = 64 * 1024, .max_frame_size = 16 * 1024 };
    try harness.start(options);
    defer harness.stop();
    const client = &harness.client;

    // 6 MiB response through a 16 KiB stream window.
    {
        var result = try client.unary(testing.allocator, Probe.unary_method, "big:6291456", .{ .timeout_ms = 60_000 });
        defer result.deinit(testing.allocator);
        try testing.expect(result.status.isOk());
        const expected = try testing.allocator.alloc(u8, 6291456);
        defer testing.allocator.free(expected);
        fillPattern(expected, 7);
        try testing.expectEqualSlices(u8, expected, result.response);
    }
    // 5 MiB request, echoed.
    {
        const request = try testing.allocator.alloc(u8, 5 * 1024 * 1024);
        defer testing.allocator.free(request);
        @memcpy(request[0..5], "echo:");
        fillPattern(request[5..], 3);
        var result = try client.unary(testing.allocator, Probe.unary_method, request, .{ .timeout_ms = 60_000 });
        defer result.deinit(testing.allocator);
        try testing.expect(result.status.isOk());
        try testing.expectEqualSlices(u8, request[5..], result.response);
    }
    // Two concurrent server streams of 50 x 256 KiB while uploading 8 MiB.
    var ctx: ConcurrencyCtx = .{ .client = client };
    var group: Io.Group = .init;
    try group.concurrent(testing.io, bigStream, .{ &ctx, client });
    try group.concurrent(testing.io, bigStream, .{ &ctx, client });
    try uploadAndCheck(client, 8, 1024 * 1024);
    try group.await(testing.io);
    try testing.expectEqual(@as(u32, 0), ctx.failures.load(.monotonic));
}

fn bigStream(ctx: *ConcurrencyCtx, client: *Client) void {
    bigStreamOnce(client) catch {
        _ = ctx.failures.fetchAdd(1, .monotonic);
    };
}

fn bigStreamOnce(client: *Client) !void {
    var call = try client.serverStreaming(testing.allocator, Probe.stream_method, "count:50:262144", .{ .timeout_ms = 60_000 });
    defer call.deinit();
    const expected = try testing.allocator.alloc(u8, 262144);
    defer testing.allocator.free(expected);
    var count: usize = 0;
    while (try call.recv(testing.allocator)) |message| : (count += 1) {
        defer testing.allocator.free(message);
        fillPattern(expected, @truncate(count));
        try testing.expectEqualSlices(u8, expected, message);
    }
    var status = try call.finish();
    defer status.deinit(testing.allocator);
    try testing.expect(status.isOk());
    try testing.expectEqual(@as(usize, 50), count);
}

fn awaitCancellations(probe: *Probe, expected: u32) !void {
    var waited: usize = 0;
    while (probe.cancellations.load(.acquire) < expected) : (waited += 1) {
        if (waited > 5000) return error.ServerNeverSawCancellation;
        try testing.io.sleep(.fromMilliseconds(1), .awake);
    }
}

test "cancellation mid-stream resets the stream and the server sees it" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    try harness.start(plainOptions());
    defer harness.stop();

    var cancel = std.atomic.Value(bool).init(false);
    var call = try harness.client.serverStreaming(testing.allocator, Probe.stream_method, "forever", .{ .cancel = &cancel });
    defer call.deinit();
    for (0..3) |_| {
        const message = (try call.recv(testing.allocator)).?;
        defer testing.allocator.free(message);
        try testing.expectEqualStrings("tick", message);
    }
    cancel.store(true, .release);
    // Buffered messages may still arrive; the call must end promptly.
    var extra: usize = 0;
    while (try call.recv(testing.allocator)) |message| : (extra += 1) testing.allocator.free(message);
    var status = try call.finish();
    defer status.deinit(testing.allocator);
    try testing.expectEqual(Code.cancelled, status.code);
    try awaitCancellations(&harness.probe, 1);

    // The connection stays usable.
    try expectOkUnary(&harness.client, "echo:after", "after");
}

test "deadline expiry ends the call with DEADLINE_EXCEEDED and cancels the server" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    try harness.start(plainOptions());
    defer harness.stop();

    const started = Io.Clock.awake.now(testing.io);
    var result = try harness.client.unary(testing.allocator, Probe.unary_method, "hang", .{ .timeout_ms = 150 });
    defer result.deinit(testing.allocator);
    const elapsed = started.durationTo(Io.Clock.awake.now(testing.io)).toMilliseconds();
    try testing.expectEqual(Code.deadline_exceeded, result.status.code);
    try testing.expect(!result.status.from_server);
    try testing.expect(elapsed >= 150 and elapsed < 3000);
    try awaitCancellations(&harness.probe, 1);
    const timeout = harness.probe.last_timeout[0..harness.probe.last_timeout_len.load(.acquire)];
    try testing.expect(std.mem.endsWith(u8, timeout, "m"));
}

test "trailers-only error responses carry grpc-message and padded status details" {
    const Script = struct {
        fn run(peer: *http2.PeerConn, _: usize, _: ?*anyopaque) anyerror!void {
            try peer.handshake(&.{});
            var request = try peer.readRequest();
            defer request.deinit(peer.allocator);
            if (!std.mem.eql(u8, request.header("te").?, "trailers")) return error.MissingTe;
            if (!std.mem.eql(u8, request.header("content-type").?, "application/grpc")) return error.MissingContentType;
            if (!std.mem.eql(u8, request.header(":scheme").?, "http")) return error.WrongScheme;
            // Padded base64 of the bytes "\x08\x09\x12\x01x" (code 9, message "x").
            try peer.writeHeaders(request.stream_id, &.{
                .{ .name = ":status", .value = "200" },
                .{ .name = "content-type", .value = "application/grpc" },
                .{ .name = "grpc-status", .value = "9" },
                .{ .name = "grpc-message", .value = "missing%20blob%3A%20%E2%9C%93" },
                .{ .name = "grpc-status-details-bin", .value = "CAkSAXg=" },
            }, true);
            while (true) {
                const f = peer.next() catch break;
                if (f.type == .goaway) break;
            }
        }
    };
    const peer = try http2.TestPeer.start(testing.io, testing.allocator, 1, Script.run, null);
    var dialer: http2.TcpDialer = .{ .host = "127.0.0.1", .port = peer.port };
    var plain: http2.PlainConnector = .{ .dialer = dialer.dialer() };
    var client = Client.init(testing.allocator, testing.io, plain.connector(), plainOptions());
    {
        var result = try client.unary(testing.allocator, "/svc/M", "req", .{ .timeout_ms = 10_000 });
        defer result.deinit(testing.allocator);
        try testing.expectEqual(Code.failed_precondition, result.status.code);
        try testing.expectEqualStrings("missing blob: \u{2713}", result.status.message);
        try testing.expectEqualSlices(u8, "\x08\x09\x12\x01x", result.status.details_bin);
    }
    client.deinit();
    try peer.finish();
}

test "a complete response followed by RST_STREAM(NO_ERROR) ends a client-streaming call with OK" {
    // What a Go gRPC server (BuildBuddy) does when a ByteStream Write finds
    // the blob already present: answer OK mid-upload, then reset the request
    // side with NO_ERROR (RFC 9113 section 8.1). The response must survive.
    const Script = struct {
        fn run(peer: *http2.PeerConn, _: usize, _: ?*anyopaque) anyerror!void {
            try peer.handshake(&.{});
            var f = try peer.next();
            if (f.type != .headers) return error.ExpectedHeaders;
            const id = f.stream_id;
            f = try peer.next();
            if (f.type != .data or f.stream_id != id) return error.ExpectedData;
            try peer.writeHeaders(id, &.{
                .{ .name = ":status", .value = "200" },
                .{ .name = "content-type", .value = "application/grpc" },
            }, false);
            try peer.writeFrame(.data, 0, id, "\x00\x00\x00\x00\x02ok");
            try peer.writeHeaders(id, &.{.{ .name = "grpc-status", .value = "0" }}, true);
            var code: [4]u8 = undefined;
            std.mem.writeInt(u32, &code, @intFromEnum(http2.ErrorCode.no_error), .big);
            try peer.writeFrame(.rst_stream, 0, id, &code);
            while (true) {
                const g = peer.next() catch break;
                if (g.type == .goaway) break;
            }
        }
    };
    const peer = try http2.TestPeer.start(testing.io, testing.allocator, 1, Script.run, null);
    var dialer: http2.TcpDialer = .{ .host = "127.0.0.1", .port = peer.port };
    var plain: http2.PlainConnector = .{ .dialer = dialer.dialer() };
    var client = Client.init(testing.allocator, testing.io, plain.connector(), plainOptions());
    {
        var call = try client.clientStreaming(testing.allocator, "/google.bytestream.ByteStream/Write", .{ .timeout_ms = 10_000 });
        defer call.deinit();
        // Keep sending until the reset arrives, like a large upload would.
        var sends: usize = 0;
        while (sends < 10_000) : (sends += 1) {
            call.send("chunk") catch break;
            testing.io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
        try testing.expect(sends < 10_000);
        const response = (try call.recv(testing.allocator)).?;
        defer testing.allocator.free(response);
        try testing.expectEqualStrings("ok", response);
        var status = try call.finish();
        defer status.deinit(testing.allocator);
        try testing.expectEqual(Code.ok, status.code);
    }
    client.deinit();
    try peer.finish();
}

test "a refused stream is retried on a new connection and a lost connection reconnects" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    try harness.start(plainOptions());
    defer harness.stop();

    const Script = struct {
        fn run(peer: *http2.PeerConn, index: usize, _: ?*anyopaque) anyerror!void {
            try peer.handshake(&.{});
            var request = try peer.readRequest();
            defer request.deinit(peer.allocator);
            if (index == 0) {
                // Refuse everything: the request was never processed.
                try peer.writeGoAway(0, .no_error, "shutting down");
                while (true) {
                    const f = peer.next() catch break;
                    if (f.type == .goaway) break;
                }
            }
            // index 1: drop the connection with the request in flight.
        }
    };
    const peer = try http2.TestPeer.start(testing.io, testing.allocator, 2, Script.run, null);

    // Connection 1 refuses (GOAWAY last_stream_id=0), connection 2 is the
    // real server: the unary call is retried transparently.
    {
        var dialer: ListDialer = .{ .ports = &.{ peer.port, harness.server.port } };
        var plain: http2.PlainConnector = .{ .dialer = dialer.dialer() };
        var client = Client.init(testing.allocator, testing.io, plain.connector(), plainOptions());
        defer client.deinit();
        try expectOkUnary(&client, "echo:retried", "retried");
        try testing.expectEqual(@as(u64, 2), client.connectAttempts());
    }
    // Connection 1 dies mid-call: UNAVAILABLE (the request may have been
    // processed, so no retry); the next call reconnects.
    {
        var dialer: ListDialer = .{ .ports = &.{ peer.port, harness.server.port } };
        var plain: http2.PlainConnector = .{ .dialer = dialer.dialer() };
        var client = Client.init(testing.allocator, testing.io, plain.connector(), plainOptions());
        defer client.deinit();
        var lost = try client.unary(testing.allocator, Probe.unary_method, "echo:lost", .{ .timeout_ms = 10_000 });
        defer lost.deinit(testing.allocator);
        try testing.expectEqual(Code.unavailable, lost.status.code);
        try testing.expect(!lost.status.from_server);
        try testing.expect(std.mem.startsWith(u8, lost.status.message, "connection to upstream lost"));
        try expectOkUnary(&client, "echo:again", "again");
        try testing.expectEqual(@as(u64, 2), client.connectAttempts());
        try testing.expect(!client.isOffline());
    }
    try peer.finish();
}

test "connect failures put the client offline with backoff until the upstream returns" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    try harness.start(plainOptions());
    defer harness.stop();

    // A port with nothing listening.
    const closed_port = blk: {
        const address = try Io.net.IpAddress.parse("127.0.0.1", 0);
        var server = try address.listen(testing.io, .{});
        defer server.deinit(testing.io);
        break :blk server.socket.address.getPort();
    };
    var dialer: ListDialer = .{ .ports = &.{ closed_port, harness.server.port } };
    var plain: http2.PlainConnector = .{ .dialer = dialer.dialer() };
    var options = plainOptions();
    options.backoff_initial_ms = 100;
    var client = Client.init(testing.allocator, testing.io, plain.connector(), options);
    defer client.deinit();

    try testing.expectEqual(Connectivity.State.idle, client.connectivity().state);
    var first = try client.unary(testing.allocator, Probe.unary_method, "echo:x", .{});
    defer first.deinit(testing.allocator);
    try testing.expectEqual(Code.unavailable, first.status.code);
    try testing.expect(std.mem.indexOf(u8, first.status.message, "ConnectionRefused") != null);
    const state = client.connectivity();
    try testing.expectEqual(Connectivity.State.offline, state.state);
    try testing.expectEqual(@as(u32, 1), state.consecutive_failures);
    try testing.expectEqual(error.ConnectionRefused, state.last_error.?);
    try testing.expect(client.isOffline());

    // Within the backoff: fail fast without dialing.
    var second = try client.unary(testing.allocator, Probe.unary_method, "echo:x", .{});
    defer second.deinit(testing.allocator);
    try testing.expectEqual(Code.unavailable, second.status.code);
    try testing.expectEqual(@as(u64, 1), client.connectAttempts());

    try testing.io.sleep(.fromMilliseconds(state.retry_in_ms + 20), .awake);
    try expectOkUnary(&client, "echo:back", "back");
    try testing.expect(!client.isOffline());
    try testing.expectEqual(Connectivity.State.ready, client.connectivity().state);
}

/// A call the server holds open until `Probe.release_holds` is set.
const HangCall = struct {
    code: std.atomic.Value(i32) = .init(-1),

    fn run(self: *HangCall, client: *Client) void {
        var result = client.unary(testing.allocator, Probe.unary_method, "hold", .{ .timeout_ms = 30_000 }) catch return;
        defer result.deinit(testing.allocator);
        self.code.store(@intFromEnum(result.status.code), .release);
    }
};

test "busy connections make the client open more, up to max_connections, then share" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    var options = plainOptions();
    options.streams_per_connection = 2;
    options.max_connections = 3;
    try harness.start(options);
    defer harness.stop();

    var calls: [8]HangCall = @splat(.{});
    var group: Io.Group = .init;
    defer group.cancel(testing.io);
    for (&calls, 0..) |*call, index| {
        try group.concurrent(testing.io, HangCall.run, .{ call, &harness.client });
        // Two streams per connection: the third call opens the second one.
        if (index < 6) try waitUntil("connection count", ConnCount{ .client = &harness.client, .want = index / 2 + 1 }, ConnCount.reached);
    }
    // Past max_connections the calls share the least loaded connection.
    try waitUntil("8 streams open", &harness.client, struct {
        fn f(client: *Client) bool {
            return totalActiveStreams(client) == 8;
        }
    }.f);
    try testing.expectEqual(@as(usize, 3), harness.client.connectionCount());
    try testing.expectEqual(@as(u64, 3), harness.client.connectAttempts());
    harness.probe.release_holds.store(true, .release);
    try group.await(testing.io);
    for (&calls) |*call| try testing.expectEqual(@as(i32, @intFromEnum(Code.ok)), call.code.load(.acquire));

    // Idle again: the next call reuses a pooled connection.
    try expectOkUnary(&harness.client, "echo:after", "after");
    try testing.expectEqual(@as(u64, 3), harness.client.connectAttempts());
}

fn totalActiveStreams(client: *Client) u32 {
    client.mutex.lockUncancelable(testing.io);
    defer client.mutex.unlock(testing.io);
    var total: u32 = 0;
    for (client.pool[0..client.pool_len]) |entry| total += entry.conn.streamLoad().active;
    return total;
}

const ConnCount = struct {
    client: *Client,
    want: usize,

    fn reached(self: ConnCount) bool {
        return self.client.connectionCount() >= self.want;
    }
};

test "one connection with the default options while streams stay under the per-connection target" {
    const harness = try testing.allocator.create(Harness);
    defer testing.allocator.destroy(harness);
    try harness.start(plainOptions());
    defer harness.stop();
    var calls: [40]HangCall = @splat(.{});
    var group: Io.Group = .init;
    defer group.cancel(testing.io);
    for (&calls) |*call| try group.concurrent(testing.io, HangCall.run, .{ call, &harness.client });
    try waitUntil("40 streams open", &harness.client, struct {
        fn f(client: *Client) bool {
            return totalActiveStreams(client) == 40;
        }
    }.f);
    try testing.expectEqual(@as(usize, 1), harness.client.connectionCount());
    harness.probe.release_holds.store(true, .release);
    try group.await(testing.io);
    for (&calls) |*call| try testing.expectEqual(@as(i32, @intFromEnum(Code.ok)), call.code.load(.acquire));
}

/// Fails the first connect at once; later connects block until `release` is
/// set, then fail too (a dial to a host that went away).
const HangingConnector = struct {
    release: Io.Event = .unset,
    connects: std.atomic.Value(u32) = .init(0),
    hanging: std.atomic.Value(bool) = .init(false),

    fn connector(self: *HangingConnector) http2.Connector {
        return .{ .ctx = self, .connect_fn = connect };
    }

    fn connect(ctx: *anyopaque, io: Io, _: Allocator) anyerror!http2.Transport {
        const self: *HangingConnector = @ptrCast(@alignCast(ctx));
        if (self.connects.fetchAdd(1, .acq_rel) == 0) return error.ConnectionRefused;
        self.hanging.store(true, .release);
        defer self.hanging.store(false, .release);
        try self.release.wait(io);
        return error.ConnectionTimedOut;
    }
};

test "while a reconnect after a failure hangs, other calls fail fast instead of queueing" {
    var hanging: HangingConnector = .{};
    var options = plainOptions();
    // Long enough that the first call's own retry stays within the backoff.
    options.backoff_initial_ms = 50;
    options.backoff_max_ms = 50;
    var client = Client.init(testing.allocator, testing.io, hanging.connector(), options);
    defer client.deinit();

    var first = try client.unary(testing.allocator, Probe.unary_method, "echo:x", .{});
    defer first.deinit(testing.allocator);
    try testing.expectEqual(Code.unavailable, first.status.code);
    try testing.expectEqual(@as(u32, 1), hanging.connects.load(.acquire));
    try testing.io.sleep(.fromMilliseconds(80), .awake);

    // The probe: dials and hangs.
    const Probe2 = struct {
        fn run(c: *Client, out: *Code) void {
            var result = c.unary(testing.allocator, Probe.unary_method, "echo:probe", .{}) catch {
                out.* = .internal;
                return;
            };
            defer result.deinit(testing.allocator);
            out.* = result.status.code;
        }
    };
    var probe_code: Code = .ok;
    var probe = try testing.io.concurrent(Probe2.run, .{ &client, &probe_code });
    try waitUntil("probe dialing", &hanging, struct {
        fn f(h: *HangingConnector) bool {
            return h.hanging.load(.acquire);
        }
    }.f);

    // Everyone else gets UNAVAILABLE at once, without dialing.
    for (0..5) |_| {
        var other = try client.unary(testing.allocator, Probe.unary_method, "echo:y", .{});
        defer other.deinit(testing.allocator);
        try testing.expectEqual(Code.unavailable, other.status.code);
        try testing.expect(hanging.hanging.load(.acquire));
    }
    try testing.expectEqual(@as(u32, 2), hanging.connects.load(.acquire));

    hanging.release.set(testing.io);
    probe.await(testing.io);
    try testing.expectEqual(Code.unavailable, probe_code);
}

fn waitUntil(comptime what: []const u8, context: anytype, comptime predicate: fn (@TypeOf(context)) bool) !void {
    var attempts: usize = 0;
    while (!predicate(context)) : (attempts += 1) {
        if (attempts > 10_000) {
            std.debug.print("timed out waiting for {s}\n", .{what});
            return error.TestTimedOut;
        }
        try testing.io.sleep(.fromMilliseconds(1), .awake);
    }
}

test "timeout and metadata helpers" {
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("1m", formatTimeout(&buf, 0));
    try testing.expectEqualStrings("1500m", formatTimeout(&buf, 1500));
    try testing.expectEqualStrings("100000S", formatTimeout(&buf, 100_000_000));
    try testing.expectError(error.InvalidMetadata, validateMetadata(&.{.{ .name = ":path", .value = "/x" }}));
    try testing.expectError(error.InvalidMetadata, validateMetadata(&.{.{ .name = "te", .value = "x" }}));
    try validateMetadata(&.{.{ .name = "authorization", .value = "Bearer x" }});

    const decoded = try percentDecode(testing.allocator, "a%20b%zz%");
    defer testing.allocator.free(decoded);
    try testing.expectEqualStrings("a b%zz%", decoded);
    const padded = try decodeBase64(testing.allocator, "CAkSAXg=");
    defer testing.allocator.free(padded);
    const unpadded = try decodeBase64(testing.allocator, "CAkSAXg");
    defer testing.allocator.free(unpadded);
    try testing.expectEqualSlices(u8, padded, unpadded);
    try testing.expectEqual(Code.unknown, codeFromInt(99));
    try testing.expectEqual(Code.unavailable, codeForHttpStatus("503"));
}
