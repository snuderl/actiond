//! Host pool of connections into the guest egress port and the --upstream flag (hybrid task 1.1).
//!
//! The guest has no network device. With `serve-vm --upstream=host:port` the
//! host keeps `pool_size` idle connections open into guest vsock port
//! `vsock.egress_port` (the guest pools them, see `egress.zig`). When the guest
//! writes `egress.wire.open` on one, the host resolves and dials the configured
//! upstream over TCP, answers with one status byte and then pipes bytes both
//! ways with the gRPC bridge's pump (`grpc_vsock_bridge.pipe`). Every used
//! connection is replaced. The host only ever dials the one configured address;
//! the guest cannot name another.
//!
//! The guest learns that the tunnel exists, and the upstream host name for TLS
//! SNI, from the `ConfigureUpstream` control method, which this module sends
//! through `Control` at startup and again whenever the idle connections reach
//! EOF (the guest worker restarted).

const std = @import("std");
const control_protocol = @import("control_protocol.zig");
const egress = @import("egress.zig");
const grpc_http2_server = @import("grpc_http2_server.zig");
const grpc_vsock_bridge = @import("grpc_vsock_bridge.zig");
const vsock = @import("vsock.zig");

pub const default_pool_size = 3;
/// How long the refill loop sleeps when nothing wakes it.
const idle_recheck_ms = 60_000;

pub const ParseError = error{InvalidUpstreamAddress};

/// Parses `host:port` or `[ipv6]:port`. The returned host borrows from `text`.
pub fn parseAddress(text: []const u8) ParseError!control_protocol.UpstreamConfig {
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.InvalidUpstreamAddress;
    var host = text[0..colon];
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        host = host[1 .. host.len - 1];
    } else if (std.mem.indexOfScalar(u8, host, ':') != null) {
        // A bare IPv6 literal is ambiguous; require brackets.
        return error.InvalidUpstreamAddress;
    }
    const port = std.fmt.parseInt(u16, text[colon + 1 ..], 10) catch return error.InvalidUpstreamAddress;
    const config: control_protocol.UpstreamConfig = .{ .host = host, .port = port };
    config.validate() catch return error.InvalidUpstreamAddress;
    return config;
}

/// Host to guest control calls the tunnel needs.
pub const Control = struct {
    ctx: *anyopaque,
    /// Sends `ConfigureUpstream` to the guest.
    configure: *const fn (ctx: *anyopaque, io: std.Io, upstream: control_protocol.UpstreamConfig) anyerror!void,
};

pub const Tunnel = struct {
    upstream: control_protocol.UpstreamConfig,
    control: Control,
    pool_size: usize = default_pool_size,
    /// Delay before retrying after a failed configure call or guest connect.
    retry_delay_ms: u32 = 1_000,

    /// Connections open into the guest that have not received `open` yet.
    idle: std.atomic.Value(usize) = .init(0),
    /// Connections currently piping to the upstream.
    active: std.atomic.Value(usize) = .init(0),
    /// Upstream connections established since start.
    dialed: std.atomic.Value(u64) = .init(0),
    needs_configure: std.atomic.Value(bool) = .init(true),
    wake: std.Io.Event = .unset,

    /// `run` as a concrete function for `std.Io.Group.concurrent`/`Io.concurrent`.
    pub fn runFn(comptime Machine: type) fn (*Tunnel, std.Io, Machine) std.Io.Cancelable!void {
        return struct {
            fn run(self: *Tunnel, io: std.Io, machine: Machine) std.Io.Cancelable!void {
                return self.run(io, machine);
            }
        }.run;
    }

    /// Keeps the pool full until canceled. Canceling closes every connection
    /// this tunnel opened, idle and active. `machine` provides
    /// `connectControlPort(port) !fd` (darwin_vm/qemu_vm `Machine`).
    pub fn run(self: *Tunnel, io: std.Io, machine: anytype) std.Io.Cancelable!void {
        // A write to an upstream the peer reset must fail with EPIPE, not kill
        // the daemon.
        grpc_http2_server.ignoreSigpipe();

        var connections: std.Io.Group = .init;
        defer connections.cancel(io);

        std.log.info("upstream tunnel to {s}:{d} via guest vsock:{d} pool={d}", .{
            self.upstream.host,
            self.upstream.port,
            vsock.egress_port,
            self.pool_size,
        });
        while (true) {
            self.wake.reset();
            const delay_ms: u32 = if (self.refill(io, machine, &connections)) |_|
                idle_recheck_ms
            else |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => delay: {
                    std.log.warn("upstream tunnel refill failed: {s}", .{@errorName(err)});
                    break :delay self.retry_delay_ms;
                },
            };
            self.wake.waitTimeout(io, .{ .duration = .{
                .raw = .fromMilliseconds(delay_ms),
                .clock = .awake,
            } }) catch |err| switch (err) {
                error.Timeout => {},
                error.Canceled => |e| return e,
            };
        }
    }

    fn refill(self: *Tunnel, io: std.Io, machine: anytype, connections: *std.Io.Group) anyerror!void {
        if (self.needs_configure.load(.acquire)) {
            try self.control.configure(self.control.ctx, io, self.upstream);
            self.needs_configure.store(false, .release);
            std.log.info("upstream tunnel configured guest for {s}:{d}", .{ self.upstream.host, self.upstream.port });
        }
        while (self.idle.load(.acquire) < self.pool_size) {
            const guest_fd = try machine.connectControlPort(vsock.egress_port);
            _ = self.idle.fetchAdd(1, .acq_rel);
            connections.concurrent(io, connectionTask, .{ self, io, guest_fd }) catch |err| {
                _ = self.idle.fetchSub(1, .acq_rel);
                closeFd(guest_fd);
                return err;
            };
        }
    }

    fn connectionTask(self: *Tunnel, io: std.Io, guest_fd: std.posix.fd_t) void {
        defer closeFd(guest_fd);

        const request = readRequest(io, guest_fd);
        _ = self.idle.fetchSub(1, .acq_rel);
        self.wake.set(io);
        const byte = request catch |err| switch (err) {
            error.Canceled => return,
            else => {
                // The guest side went away without asking for anything: the
                // guest worker restarted and lost its configuration.
                self.needs_configure.store(true, .release);
                std.log.info("upstream tunnel idle connection closed by guest: {s}", .{@errorName(err)});
                return;
            },
        };
        if (byte != egress.wire.open) {
            std.log.err("upstream tunnel: unexpected request byte {d} from guest", .{byte});
            return;
        }
        self.serveOpen(io, guest_fd);
    }

    fn serveOpen(self: *Tunnel, io: std.Io, guest_fd: std.posix.fd_t) void {
        const upstream = egress.connectTcp(io, self.upstream.host, self.upstream.port) catch |err| switch (err) {
            error.Canceled => return,
            else => {
                std.log.warn("upstream tunnel dial {s}:{d} failed: {s}", .{ self.upstream.host, self.upstream.port, @errorName(err) });
                writeStatus(io, guest_fd, egress.wire.status_dial_failed) catch {};
                return;
            },
        };
        defer upstream.close(io);
        setTcpNoDelay(upstream.socket.handle) catch {};
        writeStatus(io, guest_fd, egress.wire.status_ok) catch |err| {
            std.log.warn("upstream tunnel status write failed: {s}", .{@errorName(err)});
            return;
        };

        _ = self.dialed.fetchAdd(1, .monotonic);
        _ = self.active.fetchAdd(1, .acq_rel);
        defer _ = self.active.fetchSub(1, .acq_rel);
        var to_upstream: grpc_vsock_bridge.PumpStats = .{};
        var to_guest: grpc_vsock_bridge.PumpStats = .{};
        grpc_vsock_bridge.pipe(io, guest_fd, upstream.socket.handle, &to_upstream, &to_guest) catch |err| {
            if (err != error.Canceled) std.log.warn("upstream tunnel pipe failed: {s}", .{@errorName(err)});
            return;
        };
        std.log.debug("upstream tunnel connection closed to_upstream_bytes={d} to_guest_bytes={d}", .{ to_upstream.bytes, to_guest.bytes });
    }
};

const RequestError = error{ EndOfStream, ReadFailed } || std.Io.Cancelable;

fn readRequest(io: std.Io, fd: std.posix.fd_t) RequestError!u8 {
    const file: std.Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    var byte: [1]u8 = undefined;
    const n = file.readStreaming(io, &.{byte[0..]}) catch |err| switch (err) {
        error.EndOfStream => return error.EndOfStream,
        error.Canceled => |e| return e,
        else => return error.ReadFailed,
    };
    if (n == 0) return error.EndOfStream;
    return byte[0];
}

fn writeStatus(io: std.Io, fd: std.posix.fd_t, status: u8) !void {
    const file: std.Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    try file.writeStreamingAll(io, &.{status});
}

fn setTcpNoDelay(fd: std.posix.fd_t) !void {
    var enabled: i32 = 1;
    try std.posix.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&enabled));
}

fn closeFd(fd: std.posix.fd_t) void {
    while (true) switch (std.posix.errno(std.posix.system.close(fd))) {
        .SUCCESS => return,
        .INTR => continue,
        else => return,
    };
}

test "parseAddress accepts host:port and bracketed IPv6" {
    const named = try parseAddress("remote.buildbuddy.io:443");
    try std.testing.expectEqualStrings("remote.buildbuddy.io", named.host);
    try std.testing.expectEqual(@as(u16, 443), named.port);

    const ip4 = try parseAddress("127.0.0.1:8982");
    try std.testing.expectEqualStrings("127.0.0.1", ip4.host);
    try std.testing.expectEqual(@as(u16, 8982), ip4.port);

    const ip6 = try parseAddress("[::1]:443");
    try std.testing.expectEqualStrings("::1", ip6.host);
}

test "parseAddress rejects malformed addresses" {
    for ([_][]const u8{ "", "host", "host:", ":443", "host:0", "host:65536", "host:https", "::1:443", "[]:443", "bad host:443" }) |text| {
        try std.testing.expectError(error.InvalidUpstreamAddress, parseAddress(text));
    }
}

// Host-side tests. `FakeMachine` stands in for darwin_vm/qemu_vm: connecting to
// the guest egress port makes a socketpair and hands one end to a real guest
// `egress.Tunnel`, so host and guest code run against each other in-process.

const testing_timeout_ms = 5_000;

const FakeMachine = struct {
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    guest: *egress.Tunnel,
    fail_connects: std.atomic.Value(bool) = .init(false),
    connects: std.atomic.Value(usize) = .init(0),
    configures: std.atomic.Value(usize) = .init(0),

    pub fn connectControlPort(self: *FakeMachine, port: u32) !std.posix.fd_t {
        try std.testing.expectEqual(vsock.egress_port, port);
        if (self.fail_connects.load(.acquire)) return error.ConnectTimedOut;
        var fds: [2]std.posix.fd_t = undefined;
        switch (std.posix.errno(std.posix.system.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds))) {
            .SUCCESS => {},
            else => return error.ConnectFailed,
        }
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.guest.addConnection(self.io, fds[1]);
        _ = self.connects.fetchAdd(1, .acq_rel);
        return fds[0];
    }

    /// Simulates a guest worker restart: the old guest's pooled connections
    /// close and the new guest has no upstream configuration.
    fn restartGuest(self: *FakeMachine, new_guest: *egress.Tunnel) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.guest.deinit(self.io);
        self.guest = new_guest;
    }

    fn control(self: *FakeMachine) Control {
        return .{ .ctx = self, .configure = configure };
    }

    fn configure(ctx: *anyopaque, io: std.Io, upstream: control_protocol.UpstreamConfig) anyerror!void {
        const self: *FakeMachine = @ptrCast(@alignCast(ctx));
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        try self.guest.configure(io, upstream);
        _ = self.configures.fetchAdd(1, .acq_rel);
    }
};

/// Local TCP listener standing in for BuildBuddy.
const FakeUpstream = struct {
    server: std.Io.net.Server,

    fn init(io: std.Io) !FakeUpstream {
        const address = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0");
        return .{ .server = try address.listen(io, .{ .reuse_address = true }) };
    }

    fn deinit(self: *FakeUpstream, io: std.Io) void {
        self.server.deinit(io);
    }

    fn port(self: *const FakeUpstream) u16 {
        return self.server.socket.address.getPort();
    }

    fn hostPort(self: *const FakeUpstream, buffer: []u8) ![]const u8 {
        return std.fmt.bufPrint(buffer, "127.0.0.1:{d}", .{self.port()});
    }

    /// Accepts one connection and echoes until the client half-closes.
    fn echoOnce(self: *FakeUpstream, io: std.Io) !void {
        const stream = try self.server.accept(io);
        defer stream.close(io);
        var buffer: [1024]u8 = undefined;
        var reader = stream.reader(io, &buffer);
        var write_buffer: [1024]u8 = undefined;
        var writer = stream.writer(io, &write_buffer);
        _ = try reader.interface.streamRemaining(&writer.interface);
        try writer.interface.flush();
    }
};

fn eventually(io: std.Io, context: anytype, comptime predicate: fn (@TypeOf(context)) bool) !void {
    const started = std.Io.Clock.awake.now(io);
    while (!predicate(context)) {
        if (started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > testing_timeout_ms) return error.TestTimedOut;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
}

const Harness = struct {
    guest: egress.Tunnel = .{ .pool_wait_ms = testing_timeout_ms },
    machine: FakeMachine = undefined,
    tunnel: Tunnel = undefined,
    upstream: FakeUpstream = undefined,

    fn init(self: *Harness, io: std.Io) !void {
        self.upstream = try FakeUpstream.init(io);
        self.machine = .{ .io = io, .guest = &self.guest };
        self.tunnel = .{
            .upstream = .{ .host = "127.0.0.1", .port = self.upstream.port() },
            .control = self.machine.control(),
            .retry_delay_ms = 5,
        };
    }

    fn deinit(self: *Harness, io: std.Io) void {
        self.guest.deinit(io);
        self.upstream.deinit(io);
    }

    fn poolFull(self: *Harness) bool {
        return self.tunnel.idle.load(.acquire) == self.tunnel.pool_size and
            self.machine.guest.idleCount(self.machine.io) == self.tunnel.pool_size;
    }
};

test "Tunnel configures the guest, fills the pool and pipes bytes to the upstream" {
    const io = std.testing.io;
    var harness: Harness = .{};
    try harness.init(io);
    defer harness.deinit(io);

    var host_task = try io.concurrent(Tunnel.runFn(*FakeMachine), .{ &harness.tunnel, io, &harness.machine });
    defer host_task.cancel(io) catch {};
    try eventually(io, &harness, Harness.poolFull);
    try std.testing.expectEqual(@as(usize, 1), harness.machine.configures.load(.acquire));
    const endpoint = harness.guest.endpoint(io).?;
    try std.testing.expectEqualStrings("127.0.0.1", endpoint.host());
    try std.testing.expectEqual(harness.upstream.port(), endpoint.port);

    var upstream_task = try io.concurrent(FakeUpstream.echoOnce, .{ &harness.upstream, io });
    const reply = try egress.echo(io, std.testing.allocator, harness.guest.dialer(), "bytes for the upstream");
    defer std.testing.allocator.free(reply);
    try upstream_task.await(io);
    try std.testing.expectEqualStrings("bytes for the upstream", reply);
    try std.testing.expectEqual(@as(u64, 1), harness.tunnel.dialed.load(.acquire));

    // The used connection is replaced.
    try eventually(io, &harness, Harness.poolFull);
    try std.testing.expectEqual(@as(usize, default_pool_size + 1), harness.machine.connects.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), harness.machine.configures.load(.acquire));
}

test "Tunnel reports an unreachable upstream to the guest and refills" {
    const io = std.testing.io;
    var harness: Harness = .{};
    try harness.init(io);
    defer harness.deinit(io);
    // Point the tunnel at a port nothing listens on.
    var closed = try FakeUpstream.init(io);
    harness.tunnel.upstream.port = closed.port();
    closed.deinit(io);

    var host_task = try io.concurrent(Tunnel.runFn(*FakeMachine), .{ &harness.tunnel, io, &harness.machine });
    defer host_task.cancel(io) catch {};
    try eventually(io, &harness, Harness.poolFull);

    try std.testing.expectError(error.UpstreamDialFailed, harness.guest.dial(io));
    try std.testing.expectEqual(@as(u64, 0), harness.tunnel.dialed.load(.acquire));
    try eventually(io, &harness, Harness.poolFull);
}

test "Tunnel propagates half-close in both directions" {
    const io = std.testing.io;
    var harness: Harness = .{};
    try harness.init(io);
    defer harness.deinit(io);

    var host_task = try io.concurrent(Tunnel.runFn(*FakeMachine), .{ &harness.tunnel, io, &harness.machine });
    defer host_task.cancel(io) catch {};
    try eventually(io, &harness, Harness.poolFull);

    // Upstream half-closes first; the guest still writes afterwards.
    var upstream_task = try io.concurrent(struct {
        fn run(upstream: *FakeUpstream, task_io: std.Io) ![]u8 {
            const stream = try upstream.server.accept(task_io);
            defer stream.close(task_io);
            var write_buffer: [64]u8 = undefined;
            var writer = stream.writer(task_io, &write_buffer);
            try writer.interface.writeAll("server first");
            try writer.interface.flush();
            try stream.shutdown(task_io, .send);
            var read_buffer: [64]u8 = undefined;
            var reader = stream.reader(task_io, &read_buffer);
            return reader.interface.allocRemaining(std.testing.allocator, .limited(1024));
        }
    }.run, .{ &harness.upstream, io });

    const stream = try harness.guest.dial(io);
    defer stream.close(io);
    var read_buffer: [64]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    const from_upstream = try reader.interface.allocRemaining(std.testing.allocator, .limited(1024));
    defer std.testing.allocator.free(from_upstream);
    try std.testing.expectEqualStrings("server first", from_upstream);

    // Upstream's EOF reached the guest; the guest-to-upstream direction is still open.
    var write_buffer: [64]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    try writer.interface.writeAll("guest after eof");
    try writer.interface.flush();
    try stream.shutdown(io, .send);

    const from_guest = try upstream_task.await(io);
    defer std.testing.allocator.free(from_guest);
    try std.testing.expectEqualStrings("guest after eof", from_guest);
}

test "Tunnel reconfigures and refills after a guest restart" {
    const io = std.testing.io;
    var harness: Harness = .{};
    try harness.init(io);
    defer harness.deinit(io);
    var restarted: egress.Tunnel = .{ .pool_wait_ms = testing_timeout_ms };
    defer restarted.deinit(io);

    var host_task = try io.concurrent(Tunnel.runFn(*FakeMachine), .{ &harness.tunnel, io, &harness.machine });
    defer host_task.cancel(io) catch {};
    try eventually(io, &harness, Harness.poolFull);

    harness.machine.restartGuest(&restarted);

    try eventually(io, &harness, struct {
        fn ready(h: *Harness) bool {
            // Each idle connection that sees EOF may trigger a configure; repeats are harmless.
            return h.machine.configures.load(.acquire) >= 2 and h.poolFull();
        }
    }.ready);
    try std.testing.expectEqualStrings("127.0.0.1", restarted.endpoint(io).?.host());

    var upstream_task = try io.concurrent(FakeUpstream.echoOnce, .{ &harness.upstream, io });
    const reply = try egress.echo(io, std.testing.allocator, restarted.dialer(), "after restart");
    defer std.testing.allocator.free(reply);
    try upstream_task.await(io);
    try std.testing.expectEqualStrings("after restart", reply);
}

test "Tunnel retries guest connects until they succeed" {
    const io = std.testing.io;
    var harness: Harness = .{};
    try harness.init(io);
    defer harness.deinit(io);
    harness.machine.fail_connects.store(true, .release);

    var host_task = try io.concurrent(Tunnel.runFn(*FakeMachine), .{ &harness.tunnel, io, &harness.machine });
    defer host_task.cancel(io) catch {};
    try io.sleep(.fromMilliseconds(30), .awake);
    try std.testing.expectEqual(@as(usize, 0), harness.guest.idleCount(io));

    harness.machine.fail_connects.store(false, .release);
    try eventually(io, &harness, Harness.poolFull);
}

test "Tunnel cancel closes idle and active connections" {
    const io = std.testing.io;
    var harness: Harness = .{};
    try harness.init(io);
    defer harness.deinit(io);

    var host_task = try io.concurrent(Tunnel.runFn(*FakeMachine), .{ &harness.tunnel, io, &harness.machine });
    var host_running = true;
    defer if (host_running) host_task.cancel(io) catch {};
    try eventually(io, &harness, Harness.poolFull);

    // One active pipe: the upstream holds it open without writing.
    var upstream_task = try io.concurrent(struct {
        fn run(upstream: *FakeUpstream, task_io: std.Io) !usize {
            const stream = try upstream.server.accept(task_io);
            defer stream.close(task_io);
            var read_buffer: [64]u8 = undefined;
            var reader = stream.reader(task_io, &read_buffer);
            const rest = try reader.interface.allocRemaining(std.testing.allocator, .limited(1024));
            defer std.testing.allocator.free(rest);
            return rest.len;
        }
    }.run, .{ &harness.upstream, io });
    const active = try harness.guest.dial(io);
    defer active.close(io);
    try eventually(io, &harness.tunnel, struct {
        fn piping(t: *Tunnel) bool {
            return t.active.load(.acquire) == 1;
        }
    }.piping);
    try eventually(io, &harness, Harness.poolFull);

    host_running = false;
    host_task.cancel(io) catch |err| try std.testing.expectEqual(error.Canceled, err);
    try std.testing.expectEqual(@as(usize, 0), harness.tunnel.active.load(.acquire));

    // The upstream side of the active pipe was closed by the host.
    try std.testing.expectEqual(@as(usize, 0), try upstream_task.await(io));
    // The guest end of the active pipe reads EOF.
    var read_buffer: [16]u8 = undefined;
    var reader = active.reader(io, &read_buffer);
    const rest = try reader.interface.allocRemaining(std.testing.allocator, .limited(16));
    defer std.testing.allocator.free(rest);
    try std.testing.expectEqual(@as(usize, 0), rest.len);
    // Every pooled guest connection reads EOF: the host closed its ends.
    var pooled: usize = 0;
    while (harness.guest.popIdle(io)) |fd| : (pooled += 1) {
        defer closeFd(fd);
        var byte: [1]u8 = undefined;
        const rc = std.posix.system.read(fd, &byte, 1);
        try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(rc));
        try std.testing.expect(rc == 0);
    }
    try std.testing.expectEqual(@as(usize, default_pool_size), pooled);
}
