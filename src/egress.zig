//! Guest egress listener, fd pool and Dialer interface for upstream connections (hybrid task 1.2).
//!
//! The guest has no network device. The host (`upstream_tunnel.zig`) keeps a few
//! idle connections open into guest vsock port `vsock.egress_port`; the guest
//! pools them here. To reach the upstream, the guest takes a pooled connection
//! and runs the handshake in `wire`: it writes `wire.open`, the host dials the one
//! upstream address it was configured with and replies with one status byte.
//! After `wire.status_ok` the connection is a transparent byte pipe to the
//! upstream, half-close included. The guest never names an address: the host
//! only ever dials its own `--upstream`.
//!
//! `Dialer` hides where the stream comes from, so code above it (TLS, HTTP/2,
//! gRPC) runs the same over the tunnel and over plain TCP (`TcpDialer`), which is
//! what the unit tests on macOS and non-VM use rely on.

const builtin = @import("builtin");
const std = @import("std");
const control_protocol = @import("control_protocol.zig");
const vsock = @import("vsock.zig");

/// One-byte handshake on a pooled tunnel connection.
pub const wire = struct {
    /// Guest to host: dial the upstream on this connection.
    pub const open: u8 = 'O';
    /// Host to guest: the upstream is connected; the pipe starts after this byte.
    pub const status_ok: u8 = 0;
    /// Host to guest: resolving or connecting to the upstream failed. The host
    /// closes the connection after this byte.
    pub const status_dial_failed: u8 = 1;
};

pub const DialError = error{
    /// No upstream is configured: the host was started without `--upstream`,
    /// or has not sent `ConfigureUpstream` yet.
    UpstreamNotConfigured,
    /// The host (or, for `TcpDialer`, this process) could not connect to the upstream.
    UpstreamDialFailed,
    /// The host did not answer the open request in time.
    UpstreamDialTimeout,
    /// No tunnel connection from the host became available in time.
    TunnelUnavailable,
} || std.Io.Cancelable;

/// The configured upstream, by value so callers need not manage its lifetime.
/// `host()` is the TLS SNI name.
pub const Endpoint = struct {
    host_buffer: [control_protocol.max_upstream_host_len]u8 = undefined,
    host_len: u8 = 0,
    port: u16 = 0,

    pub fn init(config: control_protocol.UpstreamConfig) control_protocol.UpstreamConfigError!Endpoint {
        try config.validate();
        var endpoint: Endpoint = .{ .host_len = @intCast(config.host.len), .port = config.port };
        @memcpy(endpoint.host_buffer[0..config.host.len], config.host);
        return endpoint;
    }

    pub fn host(self: *const Endpoint) []const u8 {
        return self.host_buffer[0..self.host_len];
    }
};

/// Source of connected byte streams to the single configured upstream.
pub const Dialer = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        dial: *const fn (ptr: *anyopaque, io: std.Io) DialError!std.Io.net.Stream,
        endpoint: *const fn (ptr: *anyopaque, io: std.Io) ?Endpoint,
    };

    /// Returns a connected stream to the upstream. The caller owns it and must
    /// `close` it; `shutdown(.send)` half-closes towards the upstream.
    pub fn dial(self: Dialer, io: std.Io) DialError!std.Io.net.Stream {
        return self.vtable.dial(self.ptr, io);
    }

    /// The upstream host (for TLS SNI) and port, or null when none is configured.
    pub fn endpoint(self: Dialer, io: std.Io) ?Endpoint {
        return self.vtable.endpoint(self.ptr, io);
    }
};

/// Dials the upstream directly over TCP. For tests and for running the upstream
/// client outside the VM.
pub const TcpDialer = struct {
    target: Endpoint,

    pub fn init(config: control_protocol.UpstreamConfig) control_protocol.UpstreamConfigError!TcpDialer {
        return .{ .target = try Endpoint.init(config) };
    }

    pub fn dialer(self: *TcpDialer) Dialer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: Dialer.VTable = .{ .dial = dial, .endpoint = endpointFn };

    fn dial(ptr: *anyopaque, io: std.Io) DialError!std.Io.net.Stream {
        const self: *TcpDialer = @ptrCast(@alignCast(ptr));
        return connectTcp(io, self.target.host(), self.target.port) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => {
                std.log.warn("upstream dial {s}:{d} failed: {s}", .{ self.target.host(), self.target.port, @errorName(err) });
                return error.UpstreamDialFailed;
            },
        };
    }

    fn endpointFn(ptr: *anyopaque, io: std.Io) ?Endpoint {
        _ = io;
        const self: *TcpDialer = @ptrCast(@alignCast(ptr));
        return self.target;
    }
};

/// Connects to `host:port` over TCP. IP literals are used as is; names are
/// resolved. Shared with the host side of the tunnel.
pub fn connectTcp(io: std.Io, host: []const u8, port: u16) !std.Io.net.Stream {
    if (std.Io.net.IpAddress.parse(host, port)) |address| {
        return address.connect(io, .{ .mode = .stream });
    } else |_| {}
    const host_name = try std.Io.net.HostName.init(host);
    return host_name.connect(io, port, .{ .mode = .stream });
}

/// Pooled connections that hold more than this are closed on arrival; the host
/// keeps far fewer open (`upstream_tunnel.default_pool_size`).
pub const max_idle_connections = 16;
const pool_poll_ms = 5;

/// Guest end of the tunnel: the pool of host-opened connections plus the
/// upstream configuration sent by the host.
pub const Tunnel = struct {
    mutex: std.Io.Mutex = .init,
    idle: [max_idle_connections]std.posix.fd_t = undefined,
    idle_len: usize = 0,
    target: ?Endpoint = null,
    /// How long `dial` waits for the host to put a connection into an empty pool.
    pool_wait_ms: u32 = 5_000,
    /// How long `dial` waits for the host's status byte; covers the host's
    /// resolve and TCP connect. Short, because a dead or unreachable upstream
    /// must be noticed quickly; a healthy one connects in well under this.
    status_timeout_ms: u32 = 10_000,

    pub fn deinit(self: *Tunnel, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        for (self.idle[0..self.idle_len]) |fd| closeFd(fd);
        self.idle_len = 0;
    }

    /// Records the upstream the host dials. Called from the `ConfigureUpstream`
    /// control method; a later call replaces the earlier one.
    pub fn configure(self: *Tunnel, io: std.Io, config: control_protocol.UpstreamConfig) control_protocol.UpstreamConfigError!void {
        const next = try Endpoint.init(config);
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.target = next;
    }

    pub fn endpoint(self: *Tunnel, io: std.Io) ?Endpoint {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.target;
    }

    pub fn idleCount(self: *Tunnel, io: std.Io) usize {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.idle_len;
    }

    /// Takes ownership of a host-opened connection.
    pub fn addConnection(self: *Tunnel, io: std.Io, fd: std.posix.fd_t) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.idle_len == self.idle.len) {
            std.log.warn("egress pool full; closing extra host connection", .{});
            closeFd(fd);
            return;
        }
        self.idle[self.idle_len] = fd;
        self.idle_len += 1;
    }

    pub fn dialer(self: *Tunnel) Dialer {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: Dialer.VTable = .{ .dial = dialOpaque, .endpoint = endpointOpaque };

    fn dialOpaque(ptr: *anyopaque, io: std.Io) DialError!std.Io.net.Stream {
        const self: *Tunnel = @ptrCast(@alignCast(ptr));
        return self.dial(io);
    }

    fn endpointOpaque(ptr: *anyopaque, io: std.Io) ?Endpoint {
        const self: *Tunnel = @ptrCast(@alignCast(ptr));
        return self.endpoint(io);
    }

    /// Takes a pooled connection and runs the open handshake. A connection
    /// that is closed before the host answers (stale) is dropped and the next
    /// one is tried.
    pub fn dial(self: *Tunnel, io: std.Io) DialError!std.Io.net.Stream {
        if (self.endpoint(io) == null) return error.UpstreamNotConfigured;
        for (0..max_idle_connections + 1) |_| {
            const fd = try self.takeIdle(io);
            const result = openOnConnection(fd, self.status_timeout_ms);
            switch (result) {
                .ok => return streamFromFd(fd),
                .stale => {
                    closeFd(fd);
                    continue;
                },
                .dial_failed => {
                    closeFd(fd);
                    return error.UpstreamDialFailed;
                },
                .timeout => {
                    closeFd(fd);
                    return error.UpstreamDialTimeout;
                },
            }
        }
        return error.TunnelUnavailable;
    }

    fn takeIdle(self: *Tunnel, io: std.Io) DialError!std.posix.fd_t {
        const started = std.Io.Clock.awake.now(io);
        while (true) {
            if (self.popIdle(io)) |fd| return fd;
            const elapsed_ms = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
            if (elapsed_ms >= self.pool_wait_ms) return error.TunnelUnavailable;
            try io.sleep(.fromMilliseconds(pool_poll_ms), .awake);
        }
    }

    /// Removes the oldest pooled connection without a handshake; the caller
    /// owns the returned fd.
    pub fn popIdle(self: *Tunnel, io: std.Io) ?std.posix.fd_t {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.idle_len == 0) return null;
        // Oldest first, so a connection that went stale is found and dropped
        // instead of lingering at the bottom of the pool.
        const fd = self.idle[0];
        std.mem.copyForwards(std.posix.fd_t, self.idle[0 .. self.idle_len - 1], self.idle[1..self.idle_len]);
        self.idle_len -= 1;
        return fd;
    }

    /// Accept loop for host-opened connections. Returns when canceled.
    pub fn serve(self: *Tunnel, io: std.Io, server: *std.Io.net.Server) void {
        while (true) {
            const stream = server.accept(io) catch |err| switch (err) {
                error.Canceled => return,
                else => {
                    std.log.err("egress accept failed: {s}", .{@errorName(err)});
                    io.sleep(.fromMilliseconds(10), .awake) catch return;
                    continue;
                },
            };
            self.addConnection(io, stream.socket.handle);
        }
    }
};

const OpenResult = enum { ok, stale, dial_failed, timeout };

fn openOnConnection(fd: std.posix.fd_t, status_timeout_ms: u32) OpenResult {
    writeByte(fd, wire.open) catch return .stale;

    var poll_fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
    const timeout: i32 = @intCast(@min(status_timeout_ms, std.math.maxInt(i32)));
    const ready = std.posix.poll(&poll_fds, timeout) catch return .stale;
    if (ready == 0) return .timeout;

    var status: [1]u8 = undefined;
    const n = readSome(fd, &status) catch return .stale;
    if (n == 0) return .stale;
    return switch (status[0]) {
        wire.status_ok => .ok,
        wire.status_dial_failed => .dial_failed,
        else => blk: {
            std.log.err("egress: unexpected tunnel status byte {d}", .{status[0]});
            break :blk .dial_failed;
        },
    };
}

fn streamFromFd(fd: std.posix.fd_t) std.Io.net.Stream {
    return .{ .socket = .{ .handle = fd, .address = .{ .ip4 = .loopback(0) } } };
}

/// Guest entry point: listens on `vsock.egress_port` and pools what the host opens.
pub fn listenThread(io: std.Io, tunnel: *Tunnel) void {
    if (comptime builtin.os.tag != .linux) return;
    const listener = vsock.listen(vsock.egress_port) catch |err| {
        std.log.err("egress listen on vsock:{d} failed: {s}", .{ vsock.egress_port, @errorName(err) });
        return;
    };
    var server = listener.ioServer();
    defer server.deinit(io);
    tunnel.serve(io, &server);
}

/// Most bytes `echo` returns.
pub const max_echo_bytes = 1024 * 1024;

/// Debug check behind the `EgressEcho` control method: dials, writes
/// `payload`, half-closes, and returns everything read until the upstream
/// closes. Against an echo server the result equals `payload`.
pub fn echo(io: std.Io, allocator: std.mem.Allocator, dialer: Dialer, payload: []const u8) ![]u8 {
    const stream = try dialer.dial(io);
    defer stream.close(io);

    var write_buffer: [4096]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    try writer.interface.writeAll(payload);
    try writer.interface.flush();
    try stream.shutdown(io, .send);

    var read_buffer: [4096]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    return reader.interface.allocRemaining(allocator, .limited(max_echo_bytes));
}

fn writeByte(fd: std.posix.fd_t, byte: u8) !void {
    const bytes = [1]u8{byte};
    while (true) {
        const rc = std.posix.system.write(fd, &bytes, 1);
        switch (std.posix.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.WriteFailed;
                return;
            },
            .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

fn readSome(fd: std.posix.fd_t, buffer: []u8) !usize {
    while (true) {
        const rc = std.posix.system.read(fd, buffer.ptr, buffer.len);
        switch (std.posix.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            else => return error.ReadFailed,
        }
    }
}

fn closeFd(fd: std.posix.fd_t) void {
    while (true) switch (std.posix.errno(std.posix.system.close(fd))) {
        .SUCCESS => return,
        .INTR => continue,
        else => return,
    };
}

// Tests. The fake host below plays the host side of `wire` on socketpairs.

fn socketPair() ![2]std.posix.fd_t {
    var fds: [2]std.posix.fd_t = undefined;
    switch (std.posix.errno(std.posix.system.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds))) {
        .SUCCESS => return fds,
        else => return error.SkipZigTest,
    }
}

fn readByteForTest(fd: std.posix.fd_t) !?u8 {
    var byte: [1]u8 = undefined;
    const n = try readSome(fd, &byte);
    if (n == 0) return null;
    return byte[0];
}

const FakeHostReply = enum { ok_echo, dial_failed, close_without_status };

fn fakeHost(fd: std.posix.fd_t, reply: FakeHostReply) !void {
    defer closeFd(fd);
    const request = (try readByteForTest(fd)) orelse return error.UnexpectedEof;
    try std.testing.expectEqual(wire.open, request);
    switch (reply) {
        .close_without_status => return,
        .dial_failed => try writeByte(fd, wire.status_dial_failed),
        .ok_echo => {
            try writeByte(fd, wire.status_ok);
            try echoUntilEof(fd);
        },
    }
}

fn echoUntilEof(fd: std.posix.fd_t) !void {
    var buffer: [256]u8 = undefined;
    while (true) {
        const n = try readSome(fd, &buffer);
        if (n == 0) return;
        var offset: usize = 0;
        while (offset < n) {
            const rc = std.posix.system.write(fd, buffer[offset..n].ptr, n - offset);
            if (std.posix.errno(rc) != .SUCCESS) return error.WriteFailed;
            offset += @intCast(rc);
        }
    }
}

fn ignoreSigpipeForTest() void {
    @import("grpc_http2_server.zig").ignoreSigpipe();
}

test "Tunnel dial reports no upstream before ConfigureUpstream" {
    var tunnel: Tunnel = .{ .pool_wait_ms = 0 };
    defer tunnel.deinit(std.testing.io);
    try std.testing.expectError(error.UpstreamNotConfigured, tunnel.dialer().dial(std.testing.io));
    try std.testing.expectEqual(@as(?Endpoint, null), tunnel.dialer().endpoint(std.testing.io));
}

test "Tunnel exposes the configured endpoint for TLS SNI" {
    var tunnel: Tunnel = .{};
    defer tunnel.deinit(std.testing.io);
    try tunnel.configure(std.testing.io, .{ .host = "remote.buildbuddy.io", .port = 443 });
    const endpoint = tunnel.dialer().endpoint(std.testing.io).?;
    try std.testing.expectEqualStrings("remote.buildbuddy.io", endpoint.host());
    try std.testing.expectEqual(@as(u16, 443), endpoint.port);
    try std.testing.expectError(error.InvalidUpstreamConfig, tunnel.configure(std.testing.io, .{ .host = "", .port = 443 }));
    try std.testing.expectEqualStrings("remote.buildbuddy.io", tunnel.endpoint(std.testing.io).?.host());
}

test "Tunnel dial without pooled connections times out as unavailable" {
    var tunnel: Tunnel = .{ .pool_wait_ms = 20 };
    defer tunnel.deinit(std.testing.io);
    try tunnel.configure(std.testing.io, .{ .host = "upstream.test", .port = 443 });
    try std.testing.expectError(error.TunnelUnavailable, tunnel.dial(std.testing.io));
}

test "Tunnel dial opens a pooled connection and pipes bytes after status ok" {
    var tunnel: Tunnel = .{ .pool_wait_ms = 1_000 };
    defer tunnel.deinit(std.testing.io);
    try tunnel.configure(std.testing.io, .{ .host = "upstream.test", .port = 443 });

    const fds = try socketPair();
    const host = try std.Thread.spawn(.{}, fakeHost, .{ fds[0], FakeHostReply.ok_echo });
    tunnel.addConnection(std.testing.io, fds[1]);
    try std.testing.expectEqual(@as(usize, 1), tunnel.idleCount(std.testing.io));

    const reply = try echo(std.testing.io, std.testing.allocator, tunnel.dialer(), "hello through the tunnel");
    defer std.testing.allocator.free(reply);
    host.join();
    try std.testing.expectEqualStrings("hello through the tunnel", reply);
    try std.testing.expectEqual(@as(usize, 0), tunnel.idleCount(std.testing.io));
}

test "Tunnel dial surfaces a host dial failure as a clean error" {
    var tunnel: Tunnel = .{ .pool_wait_ms = 1_000 };
    defer tunnel.deinit(std.testing.io);
    try tunnel.configure(std.testing.io, .{ .host = "upstream.test", .port = 443 });

    const fds = try socketPair();
    const host = try std.Thread.spawn(.{}, fakeHost, .{ fds[0], FakeHostReply.dial_failed });
    tunnel.addConnection(std.testing.io, fds[1]);
    try std.testing.expectError(error.UpstreamDialFailed, tunnel.dial(std.testing.io));
    host.join();
}

test "Tunnel dial skips stale pooled connections" {
    var tunnel: Tunnel = .{ .pool_wait_ms = 1_000 };
    defer tunnel.deinit(std.testing.io);
    try tunnel.configure(std.testing.io, .{ .host = "upstream.test", .port = 443 });
    ignoreSigpipeForTest();

    // Host end already gone: the open write or the status read fails.
    const closed = try socketPair();
    closeFd(closed[0]);
    tunnel.addConnection(std.testing.io, closed[1]);
    // Host reads the open request, then disappears without a status byte.
    const dropped = try socketPair();
    const dropping_host = try std.Thread.spawn(.{}, fakeHost, .{ dropped[0], FakeHostReply.close_without_status });
    tunnel.addConnection(std.testing.io, dropped[1]);
    const live = try socketPair();
    const live_host = try std.Thread.spawn(.{}, fakeHost, .{ live[0], FakeHostReply.ok_echo });
    tunnel.addConnection(std.testing.io, live[1]);

    const reply = try echo(std.testing.io, std.testing.allocator, tunnel.dialer(), "third time");
    defer std.testing.allocator.free(reply);
    dropping_host.join();
    live_host.join();
    try std.testing.expectEqualStrings("third time", reply);
    try std.testing.expectEqual(@as(usize, 0), tunnel.idleCount(std.testing.io));
}

test "Tunnel dial times out when the host never answers" {
    var tunnel: Tunnel = .{ .pool_wait_ms = 1_000, .status_timeout_ms = 20 };
    defer tunnel.deinit(std.testing.io);
    try tunnel.configure(std.testing.io, .{ .host = "upstream.test", .port = 443 });

    const fds = try socketPair();
    defer closeFd(fds[0]);
    tunnel.addConnection(std.testing.io, fds[1]);
    try std.testing.expectError(error.UpstreamDialTimeout, tunnel.dial(std.testing.io));
    try std.testing.expectEqual(@as(?u8, wire.open), try readByteForTest(fds[0]));
}

test "Tunnel closes connections beyond the pool capacity" {
    var tunnel: Tunnel = .{};
    defer tunnel.deinit(std.testing.io);
    var host_ends: [max_idle_connections + 1]std.posix.fd_t = undefined;
    for (&host_ends) |*host_end| {
        const fds = try socketPair();
        host_end.* = fds[0];
        tunnel.addConnection(std.testing.io, fds[1]);
    }
    defer for (host_ends) |fd| closeFd(fd);
    try std.testing.expectEqual(@as(usize, max_idle_connections), tunnel.idleCount(std.testing.io));
    // The extra connection was closed: its host end reads EOF.
    try std.testing.expectEqual(@as(?u8, null), try readByteForTest(host_ends[max_idle_connections]));
}

test "Tunnel serve pools accepted connections until canceled" {
    const io = std.testing.io;
    var tunnel: Tunnel = .{};
    defer tunnel.deinit(io);

    const address = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0");
    var server = try address.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    var serve_task = try io.concurrent(Tunnel.serve, .{ &tunnel, io, &server });
    const client = try server.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const started = std.Io.Clock.awake.now(io);
    while (tunnel.idleCount(io) == 0) {
        if (started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > 5_000) return error.TestTimedOut;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    serve_task.cancel(io);
    try std.testing.expectEqual(@as(usize, 1), tunnel.idleCount(io));
}

test "TcpDialer dials the configured address directly" {
    const io = std.testing.io;
    const address = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0");
    var server = try address.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    const echo_server = try std.Thread.spawn(.{}, struct {
        fn run(task_io: std.Io, listener: *std.Io.net.Server) !void {
            const stream = try listener.accept(task_io);
            try fakeEchoStream(stream.socket.handle);
        }
    }.run, .{ io, &server });

    var tcp = try TcpDialer.init(.{ .host = "127.0.0.1", .port = server.socket.address.getPort() });
    const endpoint = tcp.dialer().endpoint(io).?;
    try std.testing.expectEqualStrings("127.0.0.1", endpoint.host());
    const reply = try echo(io, std.testing.allocator, tcp.dialer(), "direct");
    defer std.testing.allocator.free(reply);
    echo_server.join();
    try std.testing.expectEqualStrings("direct", reply);
}

test "TcpDialer reports an unreachable upstream as a dial failure" {
    const io = std.testing.io;
    // Bind then close to get a local port with nothing listening.
    const address = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0");
    var server = try address.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();
    server.deinit(io);

    var tcp = try TcpDialer.init(.{ .host = "127.0.0.1", .port = port });
    try std.testing.expectError(error.UpstreamDialFailed, tcp.dialer().dial(io));
}

fn fakeEchoStream(fd: std.posix.fd_t) !void {
    defer closeFd(fd);
    try echoUntilEof(fd);
}
