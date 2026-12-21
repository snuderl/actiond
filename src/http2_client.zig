//! HTTP/2 client connection (RFC 9113) over an arbitrary byte stream.
//!
//! A `Connection` multiplexes many concurrent `Stream`s over one `Transport`.
//! It runs two tasks of its own:
//!
//! - the reader task reads every frame and updates per-stream state (headers,
//!   buffered DATA, trailers, resets, flow-control credit). It never writes to
//!   the transport, so a peer that stops reading cannot stall it; control
//!   frames it must send (SETTINGS and PING acks, WINDOW_UPDATE, RST_STREAM)
//!   are queued;
//! - the background task writes queued control frames, sends keepalive PINGs
//!   and wakes waiters every `Options.tick_ms` so they can poll cancellation
//!   flags and deadlines.
//!
//! Callers use blocking calls on their own threads (`Stream.writeData` waits
//! for send window, `Stream.read` waits for data), in line with the rest of
//! actiond. Cancellation is polled from a caller-owned atomic flag.
//!
//! Locking: `Connection.mutex` guards connection and stream state and is
//! never held across I/O. `Connection.write_mutex` serialises frame writes
//! and is never taken by the reader task.
//!
//! Flow control: connection-level receive credit is returned as frames
//! arrive, stream-level credit as the caller reads, so buffering is bounded by
//! `Options.stream_window` per stream and one slow reader never stalls the
//! other streams. Sending waits for WINDOW_UPDATE instead of failing.
//!
//! Server push is disabled. Unknown frame types and PRIORITY are ignored.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const frame = @import("http2_frame.zig");
const hpack = @import("http2_hpack.zig");

pub const Header = hpack.Header;
pub const HeaderView = hpack.HeaderView;
pub const HeaderList = hpack.HeaderList;
pub const ErrorCode = frame.ErrorCode;

pub const Error = error{
    /// The connection failed or was closed; see `Connection.failure`.
    ConnectionLost,
    /// GOAWAY was sent or received, or stream ids ran out: open a new
    /// connection. No stream was created and nothing was sent.
    ConnectionDraining,
    /// The peer did not process the stream (REFUSED_STREAM, or the stream id
    /// is above a GOAWAY's last stream id). Safe to retry elsewhere.
    StreamRefused,
    /// The peer reset the stream; see `Stream.resetCode`.
    StreamReset,
    /// The stream was already closed for this operation (END_STREAM sent, or
    /// reset locally).
    StreamClosed,
    /// The peer violated the protocol on this stream.
    MalformedResponse,
    /// `Wait.cancel` was set.
    Cancelled,
    /// `Wait.deadline` passed.
    DeadlineExceeded,
    /// The calling task was canceled through `std.Io`.
    Canceled,
    OutOfMemory,
};

/// A connected, bidirectional byte stream (plain socket or TLS), owned by
/// the `Connection` it is passed to.
///
/// `reader` is used only by the connection's reader task; `writer` and
/// `flush` only under the connection's write lock. `flush` must push buffered
/// bytes all the way to the peer (for TLS: records and socket). `shutdown`
/// may be called from any thread, any number of times, and must make a
/// blocked read return. `destroy` is called once, after both connection
/// tasks have exited.
pub const Transport = struct {
    reader: *Io.Reader,
    writer: *Io.Writer,
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        flush: *const fn (ctx: *anyopaque) anyerror!void,
        shutdown: *const fn (ctx: *anyopaque) void,
        destroy: *const fn (ctx: *anyopaque) void,
    };

    pub fn flush(self: Transport) !void {
        return self.vtable.flush(self.ctx);
    }

    pub fn shutdown(self: Transport) void {
        self.vtable.shutdown(self.ctx);
    }

    pub fn destroy(self: Transport) void {
        self.vtable.destroy(self.ctx);
    }
};

/// Opens a connected stream socket towards the upstream, for example over
/// the guest egress tunnel or with `TcpDialer`. The caller owns the returned
/// socket.
pub const Dialer = struct {
    ctx: *anyopaque,
    dial_fn: *const fn (ctx: *anyopaque, io: Io) anyerror!Io.net.Socket.Handle,

    pub fn dial(self: Dialer, io: Io) !Io.net.Socket.Handle {
        return self.dial_fn(self.ctx, io);
    }
};

/// Produces a ready `Transport`: dial, plus the handshake for TLS
/// (`tls_stream.Connector`). The caller owns the returned transport.
pub const Connector = struct {
    ctx: *anyopaque,
    connect_fn: *const fn (ctx: *anyopaque, io: Io, allocator: Allocator) anyerror!Transport,

    pub fn connect(self: Connector, io: Io, allocator: Allocator) !Transport {
        return self.connect_fn(self.ctx, io, allocator);
    }
};

/// Dials `host:port` directly over TCP. `host` is an IP literal or a DNS
/// name. For tests and for running on the macOS host; the guest has no
/// network device and dials through the egress tunnel instead.
pub const TcpDialer = struct {
    host: []const u8,
    port: u16,

    pub fn dialer(self: *TcpDialer) Dialer {
        return .{ .ctx = self, .dial_fn = dial };
    }

    fn dial(ctx: *anyopaque, io: Io) anyerror!Io.net.Socket.Handle {
        const self: *TcpDialer = @ptrCast(@alignCast(ctx));
        const stream = if (Io.net.IpAddress.parse(self.host, self.port)) |address|
            try address.connect(io, .{ .mode = .stream })
        else |_| blk: {
            const host_name = try Io.net.HostName.init(self.host);
            break :blk try host_name.connect(io, self.port, .{ .mode = .stream });
        };
        configureTcpSocket(stream.socket.handle);
        return stream.socket.handle;
    }
};

/// Dials a Unix domain socket at `path` (the local daemon's socket).
pub const UnixDialer = struct {
    path: []const u8,

    pub fn dialer(self: *UnixDialer) Dialer {
        return .{ .ctx = self, .dial_fn = dial };
    }

    fn dial(ctx: *anyopaque, io: Io) anyerror!Io.net.Socket.Handle {
        const self: *UnixDialer = @ptrCast(@alignCast(ctx));
        const address = try Io.net.UnixAddress.init(self.path);
        const stream = try address.connect(io);
        if (comptime builtin.os.tag != .windows and @hasDecl(std.posix.SO, "NOSIGPIPE")) {
            const enabled: c_int = 1;
            std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.NOSIGPIPE, std.mem.asBytes(&enabled)) catch {};
        }
        return stream.socket.handle;
    }
};

/// Sets TCP_NODELAY and, where available, SO_NOSIGPIPE. Best effort.
pub fn configureTcpSocket(handle: Io.net.Socket.Handle) void {
    if (builtin.os.tag == .windows) return;
    const enabled: c_int = 1;
    std.posix.setsockopt(handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&enabled)) catch {};
    if (comptime @hasDecl(std.posix.SO, "NOSIGPIPE")) {
        std.posix.setsockopt(handle, std.posix.SOL.SOCKET, std.posix.SO.NOSIGPIPE, std.mem.asBytes(&enabled)) catch {};
    }
}

fn closeSocket(io: Io, handle: Io.net.Socket.Handle) void {
    const stream: Io.net.Stream = .{ .socket = .{ .handle = handle, .address = .{ .ip4 = .unspecified(0) } } };
    stream.close(io);
}

/// Plaintext transport over a connected socket (h2c with prior knowledge).
pub const SocketTransport = struct {
    allocator: Allocator,
    io: Io,
    stream: Io.net.Stream,
    stream_reader: Io.net.Stream.Reader,
    stream_writer: Io.net.Stream.Writer,
    read_buffer: [64 * 1024]u8,
    write_buffer: [64 * 1024]u8,

    const vtable: Transport.VTable = .{ .flush = flush, .shutdown = shutdown, .destroy = destroy };

    /// Takes ownership of `handle`, also when it fails.
    pub fn create(allocator: Allocator, io: Io, handle: Io.net.Socket.Handle) !Transport {
        const self = allocator.create(SocketTransport) catch |err| {
            closeSocket(io, handle);
            return err;
        };
        self.allocator = allocator;
        self.io = io;
        self.stream = .{ .socket = .{ .handle = handle, .address = .{ .ip4 = .unspecified(0) } } };
        self.stream_reader = self.stream.reader(io, &self.read_buffer);
        self.stream_writer = self.stream.writer(io, &self.write_buffer);
        return .{
            .reader = &self.stream_reader.interface,
            .writer = &self.stream_writer.interface,
            .ctx = self,
            .vtable = &vtable,
        };
    }

    fn flush(ctx: *anyopaque) anyerror!void {
        const self: *SocketTransport = @ptrCast(@alignCast(ctx));
        try self.stream_writer.interface.flush();
    }

    fn shutdown(ctx: *anyopaque) void {
        const self: *SocketTransport = @ptrCast(@alignCast(ctx));
        self.stream.shutdown(self.io, .both) catch {};
    }

    fn destroy(ctx: *anyopaque) void {
        const self: *SocketTransport = @ptrCast(@alignCast(ctx));
        self.stream.close(self.io);
        self.allocator.destroy(self);
    }
};

/// h2c with prior knowledge: dial, then speak HTTP/2 in plaintext. For
/// tests and e2e against a local actiond.
pub const PlainConnector = struct {
    dialer: Dialer,

    pub fn connector(self: *PlainConnector) Connector {
        return .{ .ctx = self, .connect_fn = connect };
    }

    fn connect(ctx: *anyopaque, io: Io, allocator: Allocator) anyerror!Transport {
        const self: *PlainConnector = @ptrCast(@alignCast(ctx));
        const handle = try self.dialer.dial(io);
        return SocketTransport.create(allocator, io, handle);
    }
};

/// What a blocking call may wait for. Checked at least every
/// `Options.tick_ms` while waiting.
pub const Wait = struct {
    cancel: ?*const std.atomic.Value(bool) = null,
    deadline: ?Io.Clock.Timestamp = null,

    pub fn check(self: Wait, io: Io) error{ Cancelled, DeadlineExceeded }!void {
        if (self.cancel) |flag| {
            if (flag.load(.acquire)) return error.Cancelled;
        }
        if (self.deadline) |deadline| {
            if (Io.Clock.Timestamp.now(io, deadline.clock).compare(.gte, deadline)) return error.DeadlineExceeded;
        }
    }
};

pub const Options = struct {
    /// SETTINGS_INITIAL_WINDOW_SIZE we advertise: how much the peer may send
    /// on one stream before the caller reads it. Bounds per-stream buffering.
    stream_window: u31 = 4 * 1024 * 1024,
    /// Connection receive window. Credit is returned as frames arrive.
    connection_window: u31 = 32 * 1024 * 1024,
    /// SETTINGS_MAX_FRAME_SIZE we advertise; 16 KiB to 16 MiB - 1.
    max_frame_size: u32 = 1024 * 1024,
    /// Largest response header or trailer block accepted.
    max_header_block_bytes: usize = 8 * 1024 * 1024,
    /// Send a PING when nothing was read for this long while a stream is
    /// open; 0 disables keepalive. gRPC servers answer pings more frequent
    /// than every 5 minutes with GOAWAY ENHANCE_YOUR_CALM by default.
    keepalive_interval_ms: u32 = 5 * 60 * 1000,
    /// Fail the connection when a keepalive PING is not acknowledged in time.
    keepalive_timeout_ms: u32 = 20 * 1000,
    /// How often waiters re-check cancellation flags and deadlines.
    tick_ms: u32 = 20,
};

pub const GoAway = struct {
    last_stream_id: u31,
    error_code: u32,
    debug_data: [128]u8 = undefined,
    debug_len: u8 = 0,

    pub fn debugData(self: *const GoAway) []const u8 {
        return self.debug_data[0..self.debug_len];
    }
};

fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

pub const Connection = struct {
    allocator: Allocator,
    io: Io,
    transport: Transport,
    options: Options,
    refs: std.atomic.Value(u32) = .init(1),

    // Guarded by `mutex`.
    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    streams: std.AutoHashMapUnmanaged(u31, *Stream) = .empty,
    next_stream_id: u32 = 1,
    active_streams: u32 = 0,
    send_window: i64 = frame.default_initial_window_size,
    peer_initial_window: i64 = frame.default_initial_window_size,
    peer_max_frame_size: usize = frame.default_max_frame_size,
    peer_max_concurrent_streams: u32 = std.math.maxInt(u32),
    goaway: ?GoAway = null,
    sent_goaway: bool = false,
    failure_err: ?anyerror = null,
    closing: bool = false,
    pending_control: std.ArrayListUnmanaged(u8) = .empty,
    conn_recv_pending: usize = 0,
    ping_sent_ms: ?i64 = null,
    pings_sent: u64 = 0,
    peer_settings_received: bool = false,

    // Written by the reader task, read by the background task.
    last_read_ms: std.atomic.Value(i64) = .init(0),
    control_event: Io.Event = .unset,

    // Guarded by `write_mutex`.
    write_mutex: Io.Mutex = .init,
    control_scratch: std.ArrayListUnmanaged(u8) = .empty,

    // Reader task only.
    decoder: hpack.Decoder,
    frame_buf: std.ArrayListUnmanaged(u8) = .empty,
    header_block: std.ArrayListUnmanaged(u8) = .empty,
    continuation_stream: ?u31 = null,
    continuation_end_stream: bool = false,

    reader_future: Io.Future(void) = undefined,
    background_future: Io.Future(void) = undefined,

    /// Takes ownership of `transport` (destroyed on error too). Sends the
    /// client preface and SETTINGS, then starts the reader and background
    /// tasks. The caller holds one reference; drop it with `release`.
    pub fn start(allocator: Allocator, io: Io, transport: Transport, options: Options) !*Connection {
        errdefer transport.destroy();
        std.debug.assert(options.max_frame_size >= frame.default_max_frame_size and
            options.max_frame_size <= frame.max_frame_size_limit);
        std.debug.assert(options.tick_ms > 0);

        const self = try allocator.create(Connection);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .transport = transport,
            .options = options,
            .decoder = hpack.Decoder.init(allocator),
        };
        errdefer self.freeState();
        self.last_read_ms.store(nowMs(io), .monotonic);

        try self.writePreface();
        self.reader_future = try io.concurrent(readerTask, .{self});
        self.background_future = io.concurrent(backgroundTask, .{self}) catch |err| {
            transport.shutdown();
            self.reader_future.await(io);
            return err;
        };
        return self;
    }

    pub fn retain(self: *Connection) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    /// Drops one reference. The last one sends GOAWAY (if the connection is
    /// still up), shuts the transport down, joins the tasks and frees
    /// everything. Every `Stream` holds a reference until `Stream.deinit`.
    pub fn release(self: *Connection) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) self.teardown();
    }

    /// True while new streams can be opened.
    pub fn isUsable(self: *Connection) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.usableLocked();
    }

    fn usableLocked(self: *Connection) bool {
        return self.failure_err == null and !self.closing and self.goaway == null and
            !self.sent_goaway and self.next_stream_id <= std.math.maxInt(u31);
    }

    pub const StreamLoad = struct {
        /// Streams open now (or reserved by `openStream`).
        active: u32,
        /// The peer's SETTINGS_MAX_CONCURRENT_STREAMS (unlimited until it
        /// says otherwise).
        peer_max: u32,
    };

    pub fn streamLoad(self: *Connection) StreamLoad {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return .{ .active = self.active_streams, .peer_max = self.peer_max_concurrent_streams };
    }

    /// Why the connection failed, or null while it is up.
    pub fn failure(self: *Connection) ?anyerror {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.failure_err;
    }

    /// The GOAWAY received from the peer, if any.
    pub fn receivedGoAway(self: *Connection) ?GoAway {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.goaway;
    }

    /// Graceful close: sends GOAWAY(NO_ERROR) and stops opening streams.
    /// Streams already open run to completion.
    pub fn drain(self: *Connection) void {
        self.mutex.lockUncancelable(self.io);
        const send = !self.sent_goaway and self.failure_err == null;
        self.sent_goaway = true;
        if (send) self.queueGoAwayLocked(.no_error);
        self.cond.broadcast(self.io);
        self.mutex.unlock(self.io);
        self.control_event.set(self.io);
    }

    /// Number of keepalive PINGs sent.
    pub fn keepalivePingsSent(self: *Connection) u64 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.pings_sent;
    }

    /// Opens a stream by sending HEADERS (and CONTINUATION). `headers` must
    /// hold the request pseudo-headers first. Waits while the peer's
    /// SETTINGS_MAX_CONCURRENT_STREAMS is reached. The returned stream holds
    /// a connection reference; free it with `Stream.deinit`.
    pub fn openStream(self: *Connection, headers: []const HeaderView, end_stream: bool, wait: Wait) Error!*Stream {
        const block = hpack.encodeHeaderBlockAlloc(self.allocator, headers) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // The block is sized exactly before encoding.
            else => unreachable,
        };
        defer self.allocator.free(block);

        const stream = try self.allocator.create(Stream);

        // Reserve a concurrency slot.
        self.mutex.lockUncancelable(self.io);
        while (true) {
            if (self.failure_err != null) {
                self.mutex.unlock(self.io);
                self.allocator.destroy(stream);
                return error.ConnectionLost;
            }
            if (!self.usableLocked()) {
                self.mutex.unlock(self.io);
                self.allocator.destroy(stream);
                return error.ConnectionDraining;
            }
            if (self.active_streams < self.peer_max_concurrent_streams) break;
            self.waitLocked(wait) catch |err| {
                self.mutex.unlock(self.io);
                self.allocator.destroy(stream);
                return err;
            };
        }
        self.active_streams += 1;
        self.mutex.unlock(self.io);

        // Allocate the id and send HEADERS under the write lock so ids reach
        // the peer in increasing order.
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);

        self.mutex.lockUncancelable(self.io);
        if (!self.usableLocked()) {
            const lost = self.failure_err != null;
            self.active_streams -= 1;
            self.cond.broadcast(self.io);
            self.mutex.unlock(self.io);
            self.allocator.destroy(stream);
            return if (lost) error.ConnectionLost else error.ConnectionDraining;
        }
        const id: u31 = @intCast(self.next_stream_id);
        stream.* = .{
            .conn = self,
            .id = id,
            .send_window = self.peer_initial_window,
            .local_closed = end_stream,
        };
        self.streams.put(self.allocator, id, stream) catch {
            self.active_streams -= 1;
            self.cond.broadcast(self.io);
            self.mutex.unlock(self.io);
            self.allocator.destroy(stream);
            return error.OutOfMemory;
        };
        self.next_stream_id += 2;
        const max_frame = self.peer_max_frame_size;
        self.mutex.unlock(self.io);
        self.retain();

        self.writeHeaderBlockLocked(id, block, end_stream, max_frame) catch |err| {
            // The stream is registered; the caller never sees it, so undo.
            self.fail(err);
            stream.release(false);
            return error.ConnectionLost;
        };
        return stream;
    }

    /// Waits until the peer's first SETTINGS frame was applied.
    pub fn awaitPeerSettings(self: *Connection, wait: Wait) Error!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (!self.peer_settings_received) {
            if (self.failure_err != null) return error.ConnectionLost;
            try self.waitLocked(wait);
        }
    }

    fn writeHeaderBlockLocked(self: *Connection, id: u31, block: []const u8, end_stream: bool, max_frame: usize) !void {
        var rest = block;
        var first = true;
        while (true) {
            const n = @min(rest.len, max_frame);
            const last = n == rest.len;
            var flags: u8 = if (last) frame.flag_end_headers else 0;
            if (first and end_stream) flags |= frame.flag_end_stream;
            try self.writeFrameLocked(if (first) .headers else .continuation, flags, id, rest[0..n]);
            rest = rest[n..];
            first = false;
            if (last) break;
        }
        try self.flushLocked();
    }

    // ---------------------------------------------------------------------
    // Writing

    fn writePreface(self: *Connection) !void {
        const w = self.transport.writer;
        try w.writeAll(frame.client_connection_preface);
        const settings = [_]frame.Setting{
            .{ .id = .enable_push, .value = 0 },
            .{ .id = .initial_window_size, .value = self.options.stream_window },
            .{ .id = .max_frame_size, .value = self.options.max_frame_size },
            .{ .id = .max_header_list_size, .value = @intCast(@min(self.options.max_header_block_bytes, std.math.maxInt(u32))) },
        };
        var payload: [settings.len * 6]u8 = undefined;
        for (settings, 0..) |setting, i| {
            std.mem.writeInt(u16, payload[i * 6 ..][0..2], @intFromEnum(setting.id), .big);
            std.mem.writeInt(u32, payload[i * 6 + 2 ..][0..4], setting.value, .big);
        }
        try self.writeFrameLocked(.settings, 0, 0, &payload);
        const extra = @as(i64, self.options.connection_window) - frame.default_initial_window_size;
        if (extra > 0) {
            var increment: [4]u8 = undefined;
            std.mem.writeInt(u32, &increment, @intCast(extra), .big);
            try self.writeFrameLocked(.window_update, 0, 0, &increment);
        }
        try self.transport.flush();
    }

    /// Requires `write_mutex`.
    fn writeFrameLocked(self: *Connection, ty: frame.Type, flags: u8, stream_id: u31, payload: []const u8) !void {
        var header: [frame.header_len]u8 = undefined;
        try frame.encodeHeader(&header, .{ .length = payload.len, .type = ty, .flags = flags, .stream_id = stream_id });
        try self.transport.writer.writeAll(&header);
        try self.transport.writer.writeAll(payload);
    }

    /// Requires `write_mutex`. Writes queued control frames, then flushes.
    fn flushLocked(self: *Connection) !void {
        self.mutex.lockUncancelable(self.io);
        std.mem.swap(std.ArrayListUnmanaged(u8), &self.pending_control, &self.control_scratch);
        self.mutex.unlock(self.io);
        defer self.control_scratch.clearRetainingCapacity();
        if (self.control_scratch.items.len != 0) try self.transport.writer.writeAll(self.control_scratch.items);
        try self.transport.flush();
    }

    /// Requires `mutex`. Queues a control frame for the background task.
    fn queueFrameLocked(self: *Connection, ty: frame.Type, flags: u8, stream_id: u31, payload: []const u8) void {
        var header: [frame.header_len]u8 = undefined;
        frame.encodeHeader(&header, .{ .length = payload.len, .type = ty, .flags = flags, .stream_id = stream_id }) catch unreachable;
        self.pending_control.ensureUnusedCapacity(self.allocator, header.len + payload.len) catch {
            if (self.failure_err == null) self.failure_err = error.OutOfMemory;
            return;
        };
        self.pending_control.appendSliceAssumeCapacity(&header);
        self.pending_control.appendSliceAssumeCapacity(payload);
    }

    fn queueWindowUpdateLocked(self: *Connection, stream_id: u31, increment: usize) void {
        var remaining = increment;
        while (remaining != 0) {
            const n: u31 = @intCast(@min(remaining, std.math.maxInt(u31)));
            var payload: [4]u8 = undefined;
            std.mem.writeInt(u32, &payload, n, .big);
            self.queueFrameLocked(.window_update, 0, stream_id, &payload);
            remaining -= n;
        }
    }

    fn queueRstLocked(self: *Connection, stream_id: u31, code: ErrorCode) void {
        var payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &payload, @intFromEnum(code), .big);
        self.queueFrameLocked(.rst_stream, 0, stream_id, &payload);
    }

    fn queueGoAwayLocked(self: *Connection, code: ErrorCode) void {
        // We accept no pushed streams, so the last peer-initiated id is 0.
        var payload: [8]u8 = undefined;
        std.mem.writeInt(u32, payload[0..4], 0, .big);
        std.mem.writeInt(u32, payload[4..8], @intFromEnum(code), .big);
        self.queueFrameLocked(.goaway, 0, 0, &payload);
    }

    /// Marks the connection failed, wakes every waiter and shuts the
    /// transport down. The first error wins.
    fn fail(self: *Connection, err: anyerror) void {
        self.mutex.lockUncancelable(self.io);
        if (self.failure_err == null) self.failure_err = err;
        self.cond.broadcast(self.io);
        self.mutex.unlock(self.io);
        self.transport.shutdown();
        self.control_event.set(self.io);
    }

    /// Requires `mutex`. Waits for a state change or the next tick.
    fn waitLocked(self: *Connection, wait: Wait) error{ Cancelled, DeadlineExceeded, Canceled }!void {
        try wait.check(self.io);
        try self.cond.wait(self.io, &self.mutex);
    }

    // ---------------------------------------------------------------------
    // Tasks

    fn readerTask(self: *Connection) void {
        self.readLoop() catch |err| self.fail(err);
    }

    fn readLoop(self: *Connection) !void {
        const reader = self.transport.reader;
        while (true) {
            var header_bytes: [frame.header_len]u8 = undefined;
            reader.readSliceAll(&header_bytes) catch |err| return mapReadError(err);
            const header = frame.decodeHeader(&header_bytes);
            if (header.length > self.options.max_frame_size) {
                return self.connectionError(.frame_size_error, error.FrameTooLarge);
            }
            try self.frame_buf.resize(self.allocator, header.length);
            reader.readSliceAll(self.frame_buf.items) catch |err| return mapReadError(err);
            self.last_read_ms.store(nowMs(self.io), .monotonic);
            try self.handleFrame(header, self.frame_buf.items);
        }
    }

    fn mapReadError(err: anyerror) anyerror {
        return switch (err) {
            error.EndOfStream => error.ConnectionClosed,
            else => error.ConnectionLost,
        };
    }

    /// Sends GOAWAY with `code` if the write lock is free (the reader must
    /// not block on it), then fails the connection with `err`.
    fn connectionError(self: *Connection, code: ErrorCode, err: anyerror) anyerror {
        if (self.write_mutex.tryLock()) {
            defer self.write_mutex.unlock(self.io);
            var payload: [8]u8 = undefined;
            std.mem.writeInt(u32, payload[0..4], 0, .big);
            std.mem.writeInt(u32, payload[4..8], @intFromEnum(code), .big);
            self.writeFrameLocked(.goaway, 0, 0, &payload) catch {};
            self.transport.flush() catch {};
        }
        return err;
    }

    fn backgroundTask(self: *Connection) void {
        const io = self.io;
        const tick: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(self.options.tick_ms), .clock = .awake } };
        while (true) {
            self.control_event.waitTimeout(io, tick) catch {};
            self.control_event.reset();

            self.mutex.lockUncancelable(io);
            const stop = self.closing or self.failure_err != null;
            var keepalive_failed = false;
            if (!stop) keepalive_failed = self.keepaliveLocked();
            const have_control = self.pending_control.items.len != 0;
            self.cond.broadcast(io);
            self.mutex.unlock(io);

            if (keepalive_failed) {
                self.fail(error.KeepaliveTimeout);
                return;
            }
            if (have_control) {
                self.write_mutex.lockUncancelable(io);
                const result = self.flushLocked();
                self.write_mutex.unlock(io);
                result catch |err| {
                    self.fail(err);
                    return;
                };
            }
            if (stop) return;
        }
    }

    /// Requires `mutex`. Returns true when an outstanding PING timed out.
    fn keepaliveLocked(self: *Connection) bool {
        const interval = self.options.keepalive_interval_ms;
        if (interval == 0) return false;
        const now = nowMs(self.io);
        if (self.ping_sent_ms) |sent| return now - sent >= self.options.keepalive_timeout_ms;
        if (self.active_streams == 0) return false;
        if (now - self.last_read_ms.load(.monotonic) < interval) return false;
        var payload: [8]u8 = undefined;
        std.mem.writeInt(u64, &payload, keepalive_ping_tag ^ self.pings_sent, .big);
        self.queueFrameLocked(.ping, 0, 0, &payload);
        self.ping_sent_ms = now;
        self.pings_sent += 1;
        return false;
    }

    const keepalive_ping_tag: u64 = 0x6163_7469_6f6e_6400; // "actiond\x00"

    fn teardown(self: *Connection) void {
        const io = self.io;
        self.mutex.lockUncancelable(io);
        const send_goaway = self.failure_err == null and !self.sent_goaway;
        self.closing = true;
        self.sent_goaway = true;
        self.cond.broadcast(io);
        self.mutex.unlock(io);

        if (send_goaway) {
            self.write_mutex.lockUncancelable(io);
            self.mutex.lockUncancelable(io);
            self.queueGoAwayLocked(.no_error);
            self.mutex.unlock(io);
            self.flushLocked() catch {};
            self.write_mutex.unlock(io);
        }
        self.transport.shutdown();
        self.control_event.set(io);
        self.reader_future.await(io);
        self.background_future.await(io);
        self.transport.destroy();
        std.debug.assert(self.streams.count() == 0);
        self.freeState();
        self.allocator.destroy(self);
    }

    fn freeState(self: *Connection) void {
        self.streams.deinit(self.allocator);
        self.pending_control.deinit(self.allocator);
        self.control_scratch.deinit(self.allocator);
        self.decoder.deinit();
        self.frame_buf.deinit(self.allocator);
        self.header_block.deinit(self.allocator);
    }

    // ---------------------------------------------------------------------
    // Frame handling (reader task)

    fn handleFrame(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (self.continuation_stream) |id| {
            if (header.type != .continuation or header.stream_id != id) {
                return self.connectionError(.protocol_error, error.ExpectedContinuation);
            }
        }
        switch (header.type) {
            .data => try self.onData(header, payload),
            .headers => try self.onHeaders(header, payload),
            .continuation => try self.onContinuation(header, payload),
            .rst_stream => try self.onRstStream(header, payload),
            .settings => try self.onSettings(header, payload),
            .ping => try self.onPing(header, payload),
            .goaway => try self.onGoAway(header, payload),
            .window_update => try self.onWindowUpdate(header, payload),
            .push_promise => return self.connectionError(.protocol_error, error.UnexpectedPushPromise),
            .priority => {},
            // RFC 9113 section 4.1: frames of unknown type are ignored.
            _ => {},
        }
    }

    fn onData(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (header.stream_id == 0) return self.connectionError(.protocol_error, error.DataOnStreamZero);
        const data = stripPadding(header.flags, payload, false) catch
            return self.connectionError(.protocol_error, error.InvalidPadding);
        const end_stream = frame.hasFlag(header.flags, frame.flag_end_stream);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var signal = false;
        defer if (signal) self.control_event.set(self.io);

        // Connection credit goes back as soon as the frame is read.
        self.conn_recv_pending += payload.len;
        if (self.conn_recv_pending >= self.options.connection_window / 2) {
            self.queueWindowUpdateLocked(0, self.conn_recv_pending);
            self.conn_recv_pending = 0;
            signal = true;
        }

        const stream = self.streams.get(header.stream_id) orelse return;
        if (stream.remote_closed or stream.rst_sent) return;
        if (stream.response_headers == null) {
            stream.malformed = true;
            stream.rst_sent = true;
            self.queueRstLocked(stream.id, .protocol_error);
            signal = true;
            self.cond.broadcast(self.io);
            return;
        }
        if (stream.bufferedLen() + data.len > @as(usize, self.options.stream_window) + frame.max_frame_size_limit) {
            stream.malformed = true;
            stream.rst_sent = true;
            self.queueRstLocked(stream.id, .flow_control_error);
            signal = true;
            self.cond.broadcast(self.io);
            return;
        }
        try stream.recv.appendSlice(self.allocator, data);
        // Padding is never read by the caller; credit it with the next read.
        stream.recv_credit_pending += payload.len - data.len;
        if (end_stream) stream.remote_closed = true;
        self.cond.broadcast(self.io);
    }

    fn onHeaders(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (header.stream_id == 0) return self.connectionError(.protocol_error, error.HeadersOnStreamZero);
        const fragment = stripPadding(header.flags, payload, true) catch
            return self.connectionError(.protocol_error, error.InvalidPadding);
        self.header_block.clearRetainingCapacity();
        try self.appendHeaderFragment(fragment);
        const end_stream = frame.hasFlag(header.flags, frame.flag_end_stream);
        if (frame.hasFlag(header.flags, frame.flag_end_headers)) {
            try self.finishHeaderBlock(header.stream_id, end_stream);
        } else {
            self.continuation_stream = header.stream_id;
            self.continuation_end_stream = end_stream;
        }
    }

    fn onContinuation(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (self.continuation_stream == null) return self.connectionError(.protocol_error, error.UnexpectedContinuation);
        try self.appendHeaderFragment(payload);
        if (frame.hasFlag(header.flags, frame.flag_end_headers)) {
            self.continuation_stream = null;
            try self.finishHeaderBlock(header.stream_id, self.continuation_end_stream);
        }
    }

    fn appendHeaderFragment(self: *Connection, fragment: []const u8) !void {
        if (self.header_block.items.len + fragment.len > self.options.max_header_block_bytes) {
            return self.connectionError(.enhance_your_calm, error.HeaderBlockTooLarge);
        }
        try self.header_block.appendSlice(self.allocator, fragment);
    }

    fn finishHeaderBlock(self: *Connection, stream_id: u31, end_stream: bool) !void {
        // Decode every block, even for streams we no longer track: HPACK
        // state is shared by the whole connection.
        var list = self.decoder.decodeHeaderBlockAlloc(self.allocator, self.header_block.items) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return self.connectionError(.compression_error, error.HpackDecodeFailed),
        };
        var keep = false;
        defer if (!keep) list.deinit(self.allocator);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const stream = self.streams.get(stream_id) orelse return;
        if (stream.remote_closed or stream.rst_sent) return;
        defer self.cond.broadcast(self.io);

        if (stream.response_headers == null) {
            if (!end_stream and isInformational(list.items)) return;
            stream.response_headers = list;
            keep = true;
        } else if (stream.trailers == null and end_stream) {
            stream.trailers = list;
            keep = true;
        } else {
            // A second non-final header block: malformed (RFC 9113 8.1).
            stream.malformed = true;
            stream.rst_sent = true;
            self.queueRstLocked(stream.id, .protocol_error);
            self.control_event.set(self.io);
            return;
        }
        if (end_stream) stream.remote_closed = true;
    }

    fn onRstStream(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (header.stream_id == 0 or payload.len != 4) return self.connectionError(.protocol_error, error.InvalidRstStream);
        const code = std.mem.readInt(u32, payload[0..4], .big);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const stream = self.streams.get(header.stream_id) orelse return;
        if (stream.reset_code == null) stream.reset_code = code;
        if (code == @intFromEnum(ErrorCode.refused_stream)) stream.refused = true;
        self.cond.broadcast(self.io);
    }

    fn onSettings(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (header.stream_id != 0) return self.connectionError(.protocol_error, error.SettingsOnStream);
        if (frame.hasFlag(header.flags, frame.flag_ack)) {
            if (payload.len != 0) return self.connectionError(.frame_size_error, error.InvalidSettingsAck);
            return;
        }
        if (payload.len % 6 != 0) return self.connectionError(.frame_size_error, error.InvalidSettingsLength);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var offset: usize = 0;
        while (offset < payload.len) : (offset += 6) {
            const id = std.mem.readInt(u16, payload[offset..][0..2], .big);
            const value = std.mem.readInt(u32, payload[offset + 2 ..][0..4], .big);
            switch (id) {
                @intFromEnum(frame.SettingId.max_concurrent_streams) => self.peer_max_concurrent_streams = value,
                @intFromEnum(frame.SettingId.initial_window_size) => {
                    if (value > std.math.maxInt(i32)) {
                        self.mutex.unlock(self.io);
                        defer self.mutex.lockUncancelable(self.io);
                        return self.connectionError(.flow_control_error, error.InvalidInitialWindowSize);
                    }
                    const delta = @as(i64, value) - self.peer_initial_window;
                    self.peer_initial_window = value;
                    var it = self.streams.valueIterator();
                    while (it.next()) |stream| stream.*.send_window += delta;
                },
                @intFromEnum(frame.SettingId.max_frame_size) => {
                    if (value < frame.default_max_frame_size or value > frame.max_frame_size_limit) {
                        self.mutex.unlock(self.io);
                        defer self.mutex.lockUncancelable(self.io);
                        return self.connectionError(.protocol_error, error.InvalidMaxFrameSize);
                    }
                    self.peer_max_frame_size = value;
                },
                // Our encoder never uses the dynamic table; push is ours to
                // disable; other settings do not constrain a client.
                else => {},
            }
        }
        self.queueFrameLocked(.settings, frame.flag_ack, 0, "");
        self.peer_settings_received = true;
        self.cond.broadcast(self.io);
        self.control_event.set(self.io);
    }

    fn onPing(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (header.stream_id != 0) return self.connectionError(.protocol_error, error.PingOnStream);
        if (payload.len != 8) return self.connectionError(.frame_size_error, error.InvalidPingLength);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (frame.hasFlag(header.flags, frame.flag_ack)) {
            self.ping_sent_ms = null;
            return;
        }
        self.queueFrameLocked(.ping, frame.flag_ack, 0, payload);
        self.control_event.set(self.io);
    }

    fn onGoAway(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (header.stream_id != 0 or payload.len < 8) return self.connectionError(.protocol_error, error.InvalidGoAway);
        var info: GoAway = .{
            .last_stream_id = @intCast(std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff),
            .error_code = std.mem.readInt(u32, payload[4..8], .big),
        };
        const debug = payload[8..];
        info.debug_len = @intCast(@min(debug.len, info.debug_data.len));
        @memcpy(info.debug_data[0..info.debug_len], debug[0..info.debug_len]);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.goaway = info;
        var it = self.streams.valueIterator();
        while (it.next()) |stream| {
            if (stream.*.id > info.last_stream_id) stream.*.refused = true;
        }
        self.cond.broadcast(self.io);
    }

    fn onWindowUpdate(self: *Connection, header: frame.Header, payload: []u8) !void {
        if (payload.len != 4) return self.connectionError(.frame_size_error, error.InvalidWindowUpdate);
        const increment: i64 = std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        defer self.cond.broadcast(self.io);
        if (header.stream_id == 0) {
            if (increment == 0 or self.send_window + increment > std.math.maxInt(i32)) {
                self.mutex.unlock(self.io);
                defer self.mutex.lockUncancelable(self.io);
                return self.connectionError(.flow_control_error, error.InvalidWindowUpdate);
            }
            self.send_window += increment;
            return;
        }
        const stream = self.streams.get(header.stream_id) orelse return;
        if (increment == 0 or stream.send_window + increment > std.math.maxInt(i32)) {
            stream.malformed = true;
            stream.rst_sent = true;
            self.queueRstLocked(stream.id, if (increment == 0) .protocol_error else .flow_control_error);
            self.control_event.set(self.io);
            return;
        }
        stream.send_window += increment;
    }
};

fn isInformational(headers: []const Header) bool {
    for (headers) |h| {
        if (std.mem.eql(u8, h.name, ":status")) return h.value.len == 3 and h.value[0] == '1';
    }
    return false;
}

/// Strips padding (and, for HEADERS, the priority block) from a frame
/// payload.
fn stripPadding(flags: u8, payload: []const u8, is_headers: bool) error{InvalidPadding}![]const u8 {
    var p = payload;
    var pad: usize = 0;
    if (frame.hasFlag(flags, frame.flag_padded)) {
        if (p.len < 1) return error.InvalidPadding;
        pad = p[0];
        p = p[1..];
    }
    if (is_headers and frame.hasFlag(flags, frame.flag_priority)) {
        if (p.len < 5) return error.InvalidPadding;
        p = p[5..];
    }
    if (pad > p.len) return error.InvalidPadding;
    return p[0 .. p.len - pad];
}

/// One request/response exchange. Owned by the caller that opened it;
/// methods may be called from one thread at a time.
pub const Stream = struct {
    conn: *Connection,
    id: u31,

    // Guarded by `conn.mutex`.
    send_window: i64,
    /// END_STREAM sent.
    local_closed: bool,
    /// END_STREAM received.
    remote_closed: bool = false,
    reset_code: ?u32 = null,
    refused: bool = false,
    rst_sent: bool = false,
    malformed: bool = false,
    response_headers: ?HeaderList = null,
    trailers: ?HeaderList = null,
    recv: std.ArrayListUnmanaged(u8) = .empty,
    recv_offset: usize = 0,
    recv_credit_pending: usize = 0,

    fn bufferedLen(self: *const Stream) usize {
        return self.recv.items.len - self.recv_offset;
    }

    /// The RST_STREAM error code the peer sent, if any.
    pub fn resetCode(self: *Stream) ?u32 {
        self.conn.mutex.lockUncancelable(self.conn.io);
        defer self.conn.mutex.unlock(self.conn.io);
        return self.reset_code;
    }

    /// Requires `conn.mutex`. Whether a stream the peer ended (END_STREAM
    /// received) still counts as a complete response: not reset, or reset
    /// with NO_ERROR. RFC 9113 section 8.1 lets a server send its whole
    /// response and then RST_STREAM(NO_ERROR) to stop the request body;
    /// clients must not discard that response. Go gRPC servers do this when
    /// they finish a client-streaming call early (a ByteStream Write of a
    /// blob that already exists).
    fn completeDespiteReset(self: *const Stream) bool {
        const code = self.reset_code orelse return true;
        return code == @intFromEnum(ErrorCode.no_error);
    }

    /// Requires `conn.mutex`. Errors that end the stream for reading.
    fn checkReadableLocked(self: *Stream) Error!void {
        if (self.refused) return error.StreamRefused;
        if (self.malformed) return error.MalformedResponse;
        if (self.reset_code != null) return error.StreamReset;
        if (self.rst_sent) return error.StreamClosed;
        if (self.conn.failure_err != null) return error.ConnectionLost;
    }

    /// Sends `data` as DATA frames, waiting for flow-control credit as
    /// needed. With `end_stream`, the last frame carries END_STREAM (an empty
    /// frame if `data` is empty).
    pub fn writeData(self: *Stream, data: []const u8, end_stream: bool, wait: Wait) Error!void {
        const conn = self.conn;
        const io = conn.io;
        var rest = data;
        if (rest.len == 0 and !end_stream) return;
        while (true) {
            conn.mutex.lockUncancelable(io);
            var n: usize = 0;
            while (true) {
                if (self.local_closed) {
                    conn.mutex.unlock(io);
                    return error.StreamClosed;
                }
                self.checkWritableLocked() catch |err| {
                    conn.mutex.unlock(io);
                    return err;
                };
                if (rest.len == 0) break;
                const available = @min(conn.send_window, self.send_window);
                if (available > 0) {
                    n = @min(rest.len, @as(usize, @intCast(available)), conn.peer_max_frame_size);
                    break;
                }
                conn.waitLocked(wait) catch |err| {
                    conn.mutex.unlock(io);
                    return err;
                };
            }
            conn.send_window -= @intCast(n);
            self.send_window -= @intCast(n);
            const last = end_stream and n == rest.len;
            if (last) self.local_closed = true;
            conn.mutex.unlock(io);

            conn.write_mutex.lockUncancelable(io);
            const result = blk: {
                conn.writeFrameLocked(.data, if (last) frame.flag_end_stream else 0, self.id, rest[0..n]) catch |err| break :blk err;
                conn.flushLocked() catch |err| break :blk err;
            };
            conn.write_mutex.unlock(io);
            result catch |err| {
                conn.fail(err);
                return error.ConnectionLost;
            };
            rest = rest[n..];
            if (rest.len == 0 and (last or !end_stream)) return;
        }
    }

    /// Requires `conn.mutex`.
    fn checkWritableLocked(self: *Stream) Error!void {
        if (self.refused) return error.StreamRefused;
        if (self.malformed) return error.MalformedResponse;
        if (self.reset_code != null) return error.StreamReset;
        if (self.rst_sent) return error.StreamClosed;
        if (self.conn.failure_err != null) return error.ConnectionLost;
    }

    /// Waits for the response header block. For a trailers-only response
    /// these are also the trailers (`trailerFields` returns them too). The
    /// slice stays valid until `deinit`.
    pub fn awaitHeaders(self: *Stream, wait: Wait) Error![]const Header {
        const conn = self.conn;
        conn.mutex.lockUncancelable(conn.io);
        defer conn.mutex.unlock(conn.io);
        while (true) {
            if (self.response_headers) |headers| return headers.items;
            try self.checkReadableLocked();
            if (self.remote_closed) return error.MalformedResponse;
            try conn.waitLocked(wait);
        }
    }

    /// Copies received DATA into `buffer`. Returns 0 once the peer ended the
    /// stream and everything was read.
    pub fn read(self: *Stream, buffer: []u8, wait: Wait) Error!usize {
        std.debug.assert(buffer.len != 0);
        const conn = self.conn;
        const io = conn.io;
        conn.mutex.lockUncancelable(io);
        while (true) {
            const available = self.bufferedLen();
            if (available != 0) {
                const n = @min(available, buffer.len);
                @memcpy(buffer[0..n], self.recv.items[self.recv_offset..][0..n]);
                self.recv_offset += n;
                if (self.recv_offset == self.recv.items.len) {
                    self.recv.clearRetainingCapacity();
                    self.recv_offset = 0;
                } else if (self.recv_offset >= 64 * 1024 and self.recv_offset * 2 >= self.recv.items.len) {
                    const rest = self.recv.items.len - self.recv_offset;
                    std.mem.copyForwards(u8, self.recv.items[0..rest], self.recv.items[self.recv_offset..]);
                    self.recv.shrinkRetainingCapacity(rest);
                    self.recv_offset = 0;
                }
                var signal = false;
                if (!self.remote_closed) {
                    self.recv_credit_pending += n;
                    if (self.recv_credit_pending >= @max(conn.options.stream_window / 2, 1)) {
                        conn.queueWindowUpdateLocked(self.id, self.recv_credit_pending);
                        self.recv_credit_pending = 0;
                        signal = true;
                    }
                }
                conn.mutex.unlock(io);
                if (signal) conn.control_event.set(io);
                return n;
            }
            if (self.remote_closed and !self.malformed and self.completeDespiteReset()) {
                conn.mutex.unlock(io);
                return 0;
            }
            self.checkReadableLocked() catch |err| {
                conn.mutex.unlock(io);
                return err;
            };
            conn.waitLocked(wait) catch |err| {
                conn.mutex.unlock(io);
                return err;
            };
        }
    }

    /// The trailers, once `read` returned 0. For a trailers-only response,
    /// the single header block.
    pub fn trailerFields(self: *Stream) ?[]const Header {
        const conn = self.conn;
        conn.mutex.lockUncancelable(conn.io);
        defer conn.mutex.unlock(conn.io);
        if (self.trailers) |t| return t.items;
        if (self.remote_closed) {
            if (self.response_headers) |h| return h.items;
        }
        return null;
    }

    /// Sends RST_STREAM with `code` unless the stream is already closed in
    /// both directions. Further reads and writes fail with StreamClosed.
    pub fn cancel(self: *Stream, code: ErrorCode) void {
        const conn = self.conn;
        conn.mutex.lockUncancelable(conn.io);
        const send = !self.rst_sent and self.reset_code == null and !self.refused and
            !(self.local_closed and self.remote_closed) and conn.failure_err == null;
        self.rst_sent = true;
        if (send) conn.queueRstLocked(self.id, code);
        conn.cond.broadcast(conn.io);
        conn.mutex.unlock(conn.io);
        if (send) conn.control_event.set(conn.io);
    }

    /// Frees the stream; resets it with CANCEL if it is still open.
    pub fn deinit(self: *Stream) void {
        self.release(true);
    }

    fn release(self: *Stream, reset_if_open: bool) void {
        const conn = self.conn;
        if (reset_if_open) self.cancel(.cancel);
        conn.mutex.lockUncancelable(conn.io);
        _ = conn.streams.remove(self.id);
        conn.active_streams -= 1;
        conn.cond.broadcast(conn.io);
        conn.mutex.unlock(conn.io);
        if (self.response_headers) |*h| h.deinit(conn.allocator);
        if (self.trailers) |*t| t.deinit(conn.allocator);
        self.recv.deinit(conn.allocator);
        conn.allocator.destroy(self);
        conn.release();
    }
};

// -------------------------------------------------------------------------
// Test support: a scripted HTTP/2 server on loopback.

/// Test-only scripted HTTP/2 peer. Accepts `connections` connections one
/// after another and runs `script` on each. Used where the in-repo server
/// cannot produce the frames under test (padding, CONTINUATION, unknown
/// frame types, GOAWAY, small windows).
pub const TestPeer = struct {
    io: Io,
    allocator: Allocator,
    server: Io.net.Server,
    port: u16,
    future: Io.Future(anyerror!void),

    pub const Script = *const fn (conn: *PeerConn, index: usize, ctx: ?*anyopaque) anyerror!void;

    pub fn start(io: Io, allocator: Allocator, connections: usize, script: Script, ctx: ?*anyopaque) !*TestPeer {
        const self = try allocator.create(TestPeer);
        errdefer allocator.destroy(self);
        const address = try Io.net.IpAddress.parse("127.0.0.1", 0);
        self.* = .{
            .io = io,
            .allocator = allocator,
            .server = try address.listen(io, .{ .reuse_address = true }),
            .port = undefined,
            .future = undefined,
        };
        errdefer self.server.deinit(io);
        self.port = self.server.socket.address.getPort();
        self.future = try io.concurrent(run, .{ self, connections, script, ctx });
        return self;
    }

    fn run(self: *TestPeer, connections: usize, script: Script, ctx: ?*anyopaque) anyerror!void {
        for (0..connections) |index| {
            const stream = try self.server.accept(self.io);
            configureTcpSocket(stream.socket.handle);
            const conn = try self.allocator.create(PeerConn);
            defer self.allocator.destroy(conn);
            conn.init(self.io, self.allocator, stream);
            defer conn.deinit();
            try script(conn, index, ctx);
        }
    }

    /// Waits for the script and returns its result.
    pub fn finish(self: *TestPeer) !void {
        defer {
            self.server.deinit(self.io);
            self.allocator.destroy(self);
        }
        return self.future.await(self.io);
    }
};

pub const PeerConn = struct {
    io: Io,
    allocator: Allocator,
    stream: Io.net.Stream,
    stream_reader: Io.net.Stream.Reader,
    stream_writer: Io.net.Stream.Writer,
    read_buffer: [64 * 1024]u8,
    write_buffer: [64 * 1024]u8,
    payload: std.ArrayListUnmanaged(u8) = .empty,
    decoder: hpack.Decoder,
    /// Client SETTINGS frames seen (acked automatically by `next`).
    client_settings: usize = 0,
    settings_acks: usize = 0,
    window_updates: std.ArrayListUnmanaged(struct { stream_id: u31, increment: u31 }) = .empty,

    pub const Frame = struct { type: frame.Type, flags: u8, stream_id: u31, payload: []const u8 };

    pub const Request = struct {
        stream_id: u31,
        headers: HeaderList,
        body: std.ArrayListUnmanaged(u8),

        pub fn header(self: *const Request, name: []const u8) ?[]const u8 {
            for (self.headers.items) |h| if (std.mem.eql(u8, h.name, name)) return h.value;
            return null;
        }

        pub fn deinit(self: *Request, allocator: Allocator) void {
            self.headers.deinit(allocator);
            self.body.deinit(allocator);
        }
    };

    fn init(self: *PeerConn, io: Io, allocator: Allocator, stream: Io.net.Stream) void {
        self.* = .{
            .io = io,
            .allocator = allocator,
            .stream = stream,
            .stream_reader = undefined,
            .stream_writer = undefined,
            .read_buffer = undefined,
            .write_buffer = undefined,
            .decoder = hpack.Decoder.init(allocator),
        };
        self.stream_reader = stream.reader(io, &self.read_buffer);
        self.stream_writer = stream.writer(io, &self.write_buffer);
    }

    fn deinit(self: *PeerConn) void {
        self.payload.deinit(self.allocator);
        self.window_updates.deinit(self.allocator);
        self.decoder.deinit();
        self.stream.close(self.io);
    }

    /// Reads the client preface and sends our SETTINGS.
    pub fn handshake(self: *PeerConn, settings: []const frame.Setting) !void {
        var preface: [frame.client_connection_preface.len]u8 = undefined;
        try self.stream_reader.interface.readSliceAll(&preface);
        if (!std.mem.eql(u8, &preface, frame.client_connection_preface)) return error.BadPreface;
        var payload: std.ArrayListUnmanaged(u8) = .empty;
        defer payload.deinit(self.allocator);
        try frame.appendSettingsPayload(self.allocator, &payload, settings);
        try self.writeFrame(.settings, 0, 0, payload.items);
    }

    pub fn readFrame(self: *PeerConn) !Frame {
        var header_bytes: [frame.header_len]u8 = undefined;
        try self.stream_reader.interface.readSliceAll(&header_bytes);
        const header = frame.decodeHeader(&header_bytes);
        try self.payload.resize(self.allocator, header.length);
        try self.stream_reader.interface.readSliceAll(self.payload.items);
        return .{ .type = header.type, .flags = header.flags, .stream_id = header.stream_id, .payload = self.payload.items };
    }

    /// Next frame other than SETTINGS and WINDOW_UPDATE. Client SETTINGS are
    /// acked; WINDOW_UPDATEs are recorded in `window_updates`.
    pub fn next(self: *PeerConn) !Frame {
        while (true) {
            const f = try self.readFrame();
            switch (f.type) {
                .settings => {
                    if (frame.hasFlag(f.flags, frame.flag_ack)) {
                        self.settings_acks += 1;
                    } else {
                        self.client_settings += 1;
                        try self.writeFrame(.settings, frame.flag_ack, 0, "");
                    }
                },
                .window_update => try self.window_updates.append(self.allocator, .{
                    .stream_id = f.stream_id,
                    .increment = try frame.decodeWindowUpdate(f.payload),
                }),
                else => return f,
            }
        }
    }

    /// Reads one complete request (HEADERS, optional CONTINUATION, DATA up to
    /// END_STREAM). Assumes one request at a time.
    pub fn readRequest(self: *PeerConn) !Request {
        var f = try self.next();
        if (f.type != .headers) return error.ExpectedHeaders;
        const id = f.stream_id;
        var block: std.ArrayListUnmanaged(u8) = .empty;
        defer block.deinit(self.allocator);
        try block.appendSlice(self.allocator, try stripPadding(f.flags, f.payload, true));
        var ended = frame.hasFlag(f.flags, frame.flag_end_stream);
        var end_headers = frame.hasFlag(f.flags, frame.flag_end_headers);
        while (!end_headers) {
            f = try self.next();
            if (f.type != .continuation) return error.ExpectedContinuation;
            try block.appendSlice(self.allocator, f.payload);
            end_headers = frame.hasFlag(f.flags, frame.flag_end_headers);
        }
        var request: Request = .{
            .stream_id = id,
            .headers = try self.decoder.decodeHeaderBlockAlloc(self.allocator, block.items),
            .body = .empty,
        };
        errdefer request.deinit(self.allocator);
        while (!ended) {
            f = try self.next();
            if (f.type != .data or f.stream_id != id) return error.UnexpectedFrame;
            try request.body.appendSlice(self.allocator, try stripPadding(f.flags, f.payload, false));
            ended = frame.hasFlag(f.flags, frame.flag_end_stream);
        }
        return request;
    }

    pub fn writeFrame(self: *PeerConn, ty: frame.Type, flags: u8, stream_id: u31, payload: []const u8) !void {
        var header: [frame.header_len]u8 = undefined;
        try frame.encodeHeader(&header, .{ .length = payload.len, .type = ty, .flags = flags, .stream_id = stream_id });
        try self.stream_writer.interface.writeAll(&header);
        try self.stream_writer.interface.writeAll(payload);
        try self.stream_writer.interface.flush();
    }

    pub fn writeHeaders(self: *PeerConn, stream_id: u31, headers: []const HeaderView, end_stream: bool) !void {
        const block = try hpack.encodeHeaderBlockAlloc(self.allocator, headers);
        defer self.allocator.free(block);
        const flags = frame.flag_end_headers | if (end_stream) frame.flag_end_stream else @as(u8, 0);
        try self.writeFrame(.headers, flags, stream_id, block);
    }

    pub fn writeWindowUpdate(self: *PeerConn, stream_id: u31, increment: u31) !void {
        var payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &payload, increment, .big);
        try self.writeFrame(.window_update, 0, stream_id, &payload);
    }

    pub fn writeGoAway(self: *PeerConn, last_stream_id: u31, code: ErrorCode, debug: []const u8) !void {
        var payload: std.ArrayListUnmanaged(u8) = .empty;
        defer payload.deinit(self.allocator);
        var fixed: [8]u8 = undefined;
        std.mem.writeInt(u32, fixed[0..4], last_stream_id, .big);
        std.mem.writeInt(u32, fixed[4..8], @intFromEnum(code), .big);
        try payload.appendSlice(self.allocator, &fixed);
        try payload.appendSlice(self.allocator, debug);
        try self.writeFrame(.goaway, 0, 0, payload.items);
    }
};

// -------------------------------------------------------------------------
// Tests

const testing = std.testing;

fn testHeaders(path: []const u8) [6]HeaderView {
    return .{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "test" },
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "te", .value = "trailers" },
    };
}

fn connectTo(port: u16, options: Options) !*Connection {
    var dialer = TcpDialer{ .host = "127.0.0.1", .port = port };
    const handle = try dialer.dialer().dial(testing.io);
    const transport = try SocketTransport.create(testing.allocator, testing.io, handle);
    return Connection.start(testing.allocator, testing.io, transport, options);
}

fn testDeadline(ms: i64) Wait {
    return .{ .deadline = Io.Clock.Timestamp.fromNow(testing.io, .{ .raw = .fromMilliseconds(ms), .clock = .awake }) };
}

fn readAllAlloc(stream: *Stream, wait: Wait) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(testing.allocator);
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = try stream.read(&buf, wait);
        if (n == 0) break;
        try out.appendSlice(testing.allocator, buf[0..n]);
    }
    return out.toOwnedSlice(testing.allocator);
}

fn findHeader(headers: []const Header, name: []const u8) ?[]const u8 {
    for (headers) |h| if (std.mem.eql(u8, h.name, name)) return h.value;
    return null;
}

test "client ignores unknown frames and handles padding, CONTINUATION, PING and SETTINGS" {
    const Script = struct {
        fn run(peer: *PeerConn, _: usize, _: ?*anyopaque) anyerror!void {
            try peer.handshake(&.{.{ .id = .max_frame_size, .value = 16384 }});
            var request = try peer.readRequest();
            defer request.deinit(peer.allocator);
            if (!std.mem.eql(u8, request.header(":path").?, "/svc/Method")) return error.WrongPath;
            if (!std.mem.eql(u8, request.body.items, "ping?")) return error.WrongBody;
            const id = request.stream_id;

            // Unknown frame types on the connection and on the stream.
            try peer.writeFrame(@enumFromInt(0xfa), 0xff, 0, "junk");
            try peer.writeFrame(@enumFromInt(0x0b), 0, id, "x");
            try peer.writeFrame(.priority, 0, id, &.{ 0, 0, 0, 0, 16 });

            // PING must come back as an ACK with the same payload.
            try peer.writeFrame(.ping, 0, 0, "12345678");
            const ack = try peer.next();
            if (ack.type != .ping or !frame.hasFlag(ack.flags, frame.flag_ack) or !std.mem.eql(u8, ack.payload, "12345678")) return error.BadPingAck;
            if (peer.client_settings != 1 or peer.settings_acks != 1) return error.SettingsNotAcked;

            // Padded HEADERS with priority, split over two CONTINUATIONs.
            const block = try hpack.encodeHeaderBlockAlloc(peer.allocator, &.{
                .{ .name = ":status", .value = "200" },
                .{ .name = "content-type", .value = "application/grpc" },
                .{ .name = "x-long", .value = "v" ** 64 },
            });
            defer peer.allocator.free(block);
            var first: std.ArrayListUnmanaged(u8) = .empty;
            defer first.deinit(peer.allocator);
            try first.append(peer.allocator, 3); // pad length
            try first.appendSlice(peer.allocator, &.{ 0, 0, 0, 0, 7 }); // priority
            try first.appendSlice(peer.allocator, block[0..10]);
            try first.appendSlice(peer.allocator, "\x00\x00\x00");
            try peer.writeFrame(.headers, frame.flag_padded | frame.flag_priority, id, first.items);
            try peer.writeFrame(.continuation, 0, id, block[10..20]);
            try peer.writeFrame(.continuation, frame.flag_end_headers, id, block[20..]);

            // Padded DATA, then trailers.
            try peer.writeFrame(.data, frame.flag_padded, id, "\x04hello\x00\x00\x00\x00");
            try peer.writeFrame(.data, 0, id, " world");
            try peer.writeFrame(@enumFromInt(0xee), 0, id, "");
            try peer.writeHeaders(id, &.{.{ .name = "grpc-status", .value = "0" }}, true);
            // Wait for the client to close the connection.
            while (true) {
                const f = peer.next() catch break;
                if (f.type == .goaway) break;
            }
        }
    };
    const peer = try TestPeer.start(testing.io, testing.allocator, 1, Script.run, null);
    const conn = try connectTo(peer.port, .{});
    {
        const headers = testHeaders("/svc/Method");
        const stream = try conn.openStream(&headers, false, .{});
        defer stream.deinit();
        try stream.writeData("ping?", true, testDeadline(5000));
        const response = try stream.awaitHeaders(testDeadline(5000));
        try testing.expectEqualStrings("200", findHeader(response, ":status").?);
        try testing.expectEqualStrings("v" ** 64, findHeader(response, "x-long").?);
        const body = try readAllAlloc(stream, testDeadline(5000));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello world", body);
        try testing.expectEqualStrings("0", findHeader(stream.trailerFields().?, "grpc-status").?);
    }
    conn.release();
    try peer.finish();
}

test "send side waits for WINDOW_UPDATE instead of failing" {
    const total = 200 * 1024;
    const Script = struct {
        fn run(peer: *PeerConn, _: usize, _: ?*anyopaque) anyerror!void {
            // Tiny stream window; connection window stays at the 65535 default.
            try peer.handshake(&.{.{ .id = .initial_window_size, .value = 1000 }});
            var headers_seen = false;
            var id: u31 = 0;
            var received: usize = 0;
            var outstanding: i64 = 0; // bytes sent beyond the credit we granted
            var stream_credit: i64 = 1000;
            var conn_credit: i64 = 65535;
            var acked = false;
            while (received < total) {
                const f = try peer.next();
                switch (f.type) {
                    .headers => {
                        headers_seen = true;
                        id = f.stream_id;
                    },
                    .data => {
                        received += f.payload.len;
                        outstanding += @intCast(f.payload.len);
                        stream_credit -= @intCast(f.payload.len);
                        conn_credit -= @intCast(f.payload.len);
                        if (stream_credit < 0 or conn_credit < 0) return error.FlowControlViolated;
                        // Grant credit in small steps, after a short pause.
                        if (stream_credit == 0) {
                            if (!acked) {
                                // Make sure the client really waited.
                                try testing.io.sleep(.fromMilliseconds(50), .awake);
                                acked = true;
                            }
                            try peer.writeWindowUpdate(id, 1000);
                            try peer.writeWindowUpdate(0, 1000);
                            stream_credit += 1000;
                            conn_credit += 1000;
                        }
                    },
                    else => {},
                }
            }
            if (!headers_seen) return error.NoHeaders;
            try peer.writeHeaders(id, &.{
                .{ .name = ":status", .value = "200" },
                .{ .name = "grpc-status", .value = "0" },
            }, true);
            while (true) {
                const f = peer.next() catch break;
                if (f.type == .goaway) break;
            }
        }
    };
    const peer = try TestPeer.start(testing.io, testing.allocator, 1, Script.run, null);
    const conn = try connectTo(peer.port, .{});
    {
        // Apply the peer's 1000-byte stream window before sending; until
        // then the RFC default of 65535 would apply.
        try conn.awaitPeerSettings(testDeadline(5000));
        const headers = testHeaders("/svc/Upload");
        const stream = try conn.openStream(&headers, false, .{});
        defer stream.deinit();
        const body = try testing.allocator.alloc(u8, total);
        defer testing.allocator.free(body);
        for (body, 0..) |*b, i| b.* = @truncate(i);
        try stream.writeData(body, true, testDeadline(20_000));
        const response = try stream.awaitHeaders(testDeadline(5000));
        try testing.expectEqualStrings("0", findHeader(response, "grpc-status").?);
    }
    conn.release();
    try peer.finish();
}

test "GOAWAY refuses streams above last_stream_id and lets lower ones finish" {
    const Script = struct {
        fn run(peer: *PeerConn, _: usize, _: ?*anyopaque) anyerror!void {
            try peer.handshake(&.{});
            var first = try peer.readRequest();
            defer first.deinit(peer.allocator);
            var second = try peer.readRequest();
            defer second.deinit(peer.allocator);
            try peer.writeGoAway(first.stream_id, .no_error, "draining");
            try peer.writeHeaders(first.stream_id, &.{
                .{ .name = ":status", .value = "200" },
                .{ .name = "grpc-status", .value = "0" },
            }, true);
            while (true) {
                const f = peer.next() catch break;
                if (f.type == .goaway) break;
            }
        }
    };
    const peer = try TestPeer.start(testing.io, testing.allocator, 1, Script.run, null);
    const conn = try connectTo(peer.port, .{});
    {
        const headers = testHeaders("/svc/A");
        const a = try conn.openStream(&headers, true, .{});
        defer a.deinit();
        const b = try conn.openStream(&headers, true, .{});
        defer b.deinit();
        try testing.expectError(error.StreamRefused, b.awaitHeaders(testDeadline(5000)));
        const response = try a.awaitHeaders(testDeadline(5000));
        try testing.expectEqualStrings("0", findHeader(response, "grpc-status").?);
        try testing.expect(!conn.isUsable());
        try testing.expectEqualStrings("draining", conn.receivedGoAway().?.debugData());
        try testing.expectError(error.ConnectionDraining, conn.openStream(&headers, true, .{}));
    }
    conn.release();
    try peer.finish();
}

test "keepalive PING is sent while a stream waits and a missing ACK fails the connection" {
    const Script = struct {
        fn run(peer: *PeerConn, _: usize, _: ?*anyopaque) anyerror!void {
            try peer.handshake(&.{});
            var request = try peer.readRequest();
            defer request.deinit(peer.allocator);
            // First PING: acknowledge it.
            var f = try peer.next();
            if (f.type != .ping) return error.ExpectedPing;
            var payload: [8]u8 = undefined;
            @memcpy(&payload, f.payload);
            try peer.writeFrame(.ping, frame.flag_ack, 0, &payload);
            // Second PING: stay silent until the client gives up.
            f = try peer.next();
            if (f.type != .ping) return error.ExpectedPing;
            while (true) _ = peer.next() catch break;
        }
    };
    const peer = try TestPeer.start(testing.io, testing.allocator, 1, Script.run, null);
    const conn = try connectTo(peer.port, .{ .keepalive_interval_ms = 50, .keepalive_timeout_ms = 200, .tick_ms = 5 });
    {
        const headers = testHeaders("/svc/Slow");
        const stream = try conn.openStream(&headers, true, .{});
        defer stream.deinit();
        try testing.expectError(error.ConnectionLost, stream.awaitHeaders(testDeadline(10_000)));
        try testing.expectEqual(error.KeepaliveTimeout, conn.failure().?);
        try testing.expect(conn.keepalivePingsSent() >= 2);
    }
    conn.release();
    try peer.finish();
}

test "cancel sends RST_STREAM and a polled flag interrupts a blocked read" {
    const Script = struct {
        fn run(peer: *PeerConn, _: usize, _: ?*anyopaque) anyerror!void {
            try peer.handshake(&.{});
            var request = try peer.readRequest();
            defer request.deinit(peer.allocator);
            try peer.writeHeaders(request.stream_id, &.{.{ .name = ":status", .value = "200" }}, false);
            const f = try peer.next();
            if (f.type != .rst_stream or f.stream_id != request.stream_id) return error.ExpectedRst;
            if (std.mem.readInt(u32, f.payload[0..4], .big) != @intFromEnum(ErrorCode.cancel)) return error.WrongCode;
            while (true) {
                const g = peer.next() catch break;
                if (g.type == .goaway) break;
            }
        }
    };
    const peer = try TestPeer.start(testing.io, testing.allocator, 1, Script.run, null);
    const conn = try connectTo(peer.port, .{ .tick_ms = 5 });
    {
        const headers = testHeaders("/svc/Stream");
        const stream = try conn.openStream(&headers, true, .{});
        defer stream.deinit();
        _ = try stream.awaitHeaders(testDeadline(5000));
        var cancelled = std.atomic.Value(bool).init(true);
        var buf: [16]u8 = undefined;
        try testing.expectError(error.Cancelled, stream.read(&buf, .{ .cancel = &cancelled }));
        try testing.expectError(error.DeadlineExceeded, stream.read(&buf, testDeadline(30)));
        stream.cancel(.cancel);
        try testing.expectError(error.StreamClosed, stream.read(&buf, .{}));
    }
    conn.release();
    try peer.finish();
}
