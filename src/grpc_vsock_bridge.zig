const std = @import("std");
const unix_socket = @import("unix_socket.zig");
const vsock = @import("vsock.zig");

pub const Error = error{
    InvalidListenAddress,
    UnsupportedHost,
    NoListener,
};

const pump_buffer_len = 64 * 1024;
const bridge_log_min_bytes = 64 * 1024;
const bridge_log_min_ns = 10 * std.time.ns_per_ms;

pub const PumpStats = struct {
    bytes: u64 = 0,
    read_calls: u64 = 0,
    write_calls: u64 = 0,
    read_errors: u64 = 0,
    write_errors: u64 = 0,
};

/// Where the bridge accepts Bazel's connections: a TCP address, a Unix
/// socket endpoint (already claimed, see `unix_socket.Endpoint`), or both.
pub const Listeners = struct {
    tcp: ?[]const u8 = null,
    unix: ?*unix_socket.Endpoint = null,
};

pub fn serve(
    io: std.Io,
    listeners: Listeners,
    machine: anytype,
) !void {
    if (comptime @import("builtin").os.tag != .macos and @import("builtin").os.tag != .linux) return error.UnsupportedHost;
    if (listeners.tcp == null and listeners.unix == null) return error.NoListener;

    var tcp_server: ?std.Io.net.Server = null;
    defer if (tcp_server) |*server| server.deinit(io);
    if (listeners.tcp) |listen| tcp_server = try listenExclusive(io, try parseListenAddress(listen));
    var unix_server: ?std.Io.net.Server = null;
    defer if (unix_server) |*server| server.deinit(io);
    if (listeners.unix) |endpoint| unix_server = try endpoint.listen(io);

    // Both kinds of connection get the same bridge, limits and pump.
    const Loop = AcceptLoop(@TypeOf(machine));
    var loops: std.Io.Group = .init;
    defer loops.cancel(io);
    if (tcp_server) |*server| {
        std.log.info("actiond VM raw gRPC bridge listening on {s} -> vsock:{d}", .{ listeners.tcp.?, vsock.grpc_port });
        try loops.concurrent(io, Loop.run, .{ io, server, machine, true });
    }
    if (unix_server) |*server| {
        std.log.info("actiond VM raw gRPC bridge listening on unix:{s} -> vsock:{d}", .{ listeners.unix.?.path, vsock.grpc_port });
        try loops.concurrent(io, Loop.run, .{ io, server, machine, false });
    }
    try loops.await(io);
}

fn AcceptLoop(comptime Machine: type) type {
    return struct {
        fn run(io: std.Io, listener: *std.Io.net.Server, machine: Machine, tcp: bool) std.Io.Cancelable!void {
            var connections: std.Io.Group = .init;
            defer connections.cancel(io);
            while (true) {
                var accepted = listener.accept(io) catch |err| {
                    if (err == error.Canceled) return error.Canceled;
                    std.log.err("raw gRPC bridge accept failed: {s}", .{@errorName(err)});
                    sleepMilliseconds(io, 10);
                    continue;
                };
                const client_fd = accepted.socket.handle;
                if (tcp) setTcpNoDelay(client_fd) catch |err| {
                    std.log.debug("raw gRPC bridge TCP_NODELAY failed: {s}", .{@errorName(err)});
                };
                connections.concurrent(io, connection, .{ io, machine, client_fd }) catch |err| {
                    accepted.close(io);
                    std.log.err("raw gRPC bridge connection task failed: {s}", .{@errorName(err)});
                    sleepMilliseconds(io, 10);
                    continue;
                };
            }
        }

        fn connection(io: std.Io, machine: Machine, client_fd: std.posix.fd_t) void {
            connectionTask(io, machine, client_fd);
        }
    };
}

fn connectionTask(io: std.Io, machine: anytype, client_fd: std.posix.fd_t) void {
    defer closeFd(client_fd);
    const started = std.Io.Clock.awake.now(io);

    const guest_fd = machine.connectControlPort(vsock.grpc_port) catch |err| {
        std.log.err("raw gRPC bridge vsock connect failed: {s}", .{@errorName(err)});
        return;
    };
    defer closeFd(guest_fd);

    var client_to_guest_stats: PumpStats = .{};
    var guest_to_client_stats: PumpStats = .{};
    pipe(io, client_fd, guest_fd, &client_to_guest_stats, &guest_to_client_stats) catch |err| {
        if (err != error.Canceled) {
            std.log.err("raw gRPC bridge pump failed: {s}", .{@errorName(err)});
        }
        return;
    };
    logConnectionTiming(started, io, client_to_guest_stats, guest_to_client_stats);
}

/// Copies bytes both ways between two connected stream fds until both
/// directions end. EOF (or an error) reading one side half-closes the other
/// side with `shutdown(SHUT_WR)`, so half-close propagates end to end. Does not
/// close either fd. Shared by the gRPC bridge and the upstream tunnel.
pub fn pipe(
    io: std.Io,
    a_fd: std.posix.fd_t,
    b_fd: std.posix.fd_t,
    a_to_b: *PumpStats,
    b_to_a: *PumpStats,
) !void {
    var pumps: std.Io.Group = .init;
    defer pumps.cancel(io);

    try pumps.concurrent(io, pumpAndShutdown, .{ io, a_fd, b_fd, a_to_b });
    pumps.concurrent(io, pumpAndShutdown, .{ io, b_fd, a_fd, b_to_a }) catch |err| {
        shutdownSend(b_fd);
        return err;
    };
    try pumps.await(io);
}

fn pumpAndShutdown(io: std.Io, src_fd: std.posix.fd_t, dst_fd: std.posix.fd_t, stats: *PumpStats) !void {
    const src_file: std.Io.File = .{
        .handle = src_fd,
        .flags = .{ .nonblocking = false },
    };
    const dst_file: std.Io.File = .{
        .handle = dst_fd,
        .flags = .{ .nonblocking = false },
    };
    var buffer: [pump_buffer_len]u8 = undefined;
    while (true) {
        const n = src_file.readStreaming(io, &.{buffer[0..]}) catch |err| switch (err) {
            error.EndOfStream => break,
            error.Canceled => |e| return e,
            else => {
                stats.read_errors += 1;
                break;
            },
        };
        stats.read_calls += 1;
        if (n == 0) break;
        stats.bytes += n;
        writeAll(io, dst_file, buffer[0..n], stats) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => {
                stats.write_errors += 1;
                break;
            },
        };
    }
    shutdownSend(dst_fd);
}

fn writeAll(io: std.Io, file: std.Io.File, bytes: []const u8, stats: *PumpStats) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        stats.write_calls += 1;
        const n = try file.writeStreaming(io, &.{}, &.{bytes[offset..]}, 1);
        if (n == 0) return error.WriteFailed;
        offset += n;
    }
}

fn logConnectionTiming(started: std.Io.Timestamp, io: std.Io, client_to_guest: PumpStats, guest_to_client: PumpStats) void {
    const elapsed_ns = started.durationTo(std.Io.Clock.awake.now(io)).nanoseconds;
    const total_bytes = client_to_guest.bytes + guest_to_client.bytes;
    if (total_bytes < bridge_log_min_bytes and elapsed_ns < bridge_log_min_ns) return;

    std.log.info(
        "vm bridge timing elapsed_ns={d} client_to_guest_bytes={d} guest_to_client_bytes={d} client_to_guest_reads={d} client_to_guest_writes={d} guest_to_client_reads={d} guest_to_client_writes={d} read_errors={d} write_errors={d}",
        .{
            elapsed_ns,
            client_to_guest.bytes,
            guest_to_client.bytes,
            client_to_guest.read_calls,
            client_to_guest.write_calls,
            guest_to_client.read_calls,
            guest_to_client.write_calls,
            client_to_guest.read_errors + guest_to_client.read_errors,
            client_to_guest.write_errors + guest_to_client.write_errors,
        },
    );
}

fn shutdownSend(fd: std.posix.fd_t) void {
    _ = std.c.shutdown(fd, std.c.SHUT.WR);
}

fn closeFd(fd: std.posix.fd_t) void {
    while (true) switch (std.posix.errno(std.posix.system.close(fd))) {
        .SUCCESS => return,
        .INTR => continue,
        else => return,
    };
}

fn setTcpNoDelay(fd: std.posix.fd_t) !void {
    var enabled: i32 = 1;
    try std.posix.setsockopt(
        fd,
        std.posix.IPPROTO.TCP,
        std.posix.TCP.NODELAY,
        std.mem.asBytes(&enabled),
    );
}

/// Listens on `address` unless another process already listens there.
///
/// std's `reuse_address` sets SO_REUSEPORT as well as SO_REUSEADDR, so two
/// daemons started on the same port both bind and split the clients' connections
/// between them without an error. A bind without it fails while the old daemon's
/// connections sit in TIME_WAIT, though, so a refused bind is retried with
/// `reuse_address` only when nothing accepts a connection on the address.
pub fn listenExclusive(io: std.Io, address: std.Io.net.IpAddress) !std.Io.net.Server {
    if (address.listen(io, .{})) |server| {
        return server;
    } else |err| {
        if (err != error.AddressInUse) return err;
    }
    if (acceptsConnections(io, address)) return error.AddressInUse;
    return address.listen(io, .{ .reuse_address = true });
}

fn acceptsConnections(io: std.Io, address: std.Io.net.IpAddress) bool {
    const target: std.Io.net.IpAddress = switch (address) {
        .ip4 => |ip4| if (std.mem.allEqual(u8, &ip4.bytes, 0)) .{ .ip4 = .loopback(ip4.port) } else address,
        .ip6 => |ip6| if (std.mem.allEqual(u8, &ip6.bytes, 0)) .{ .ip6 = .loopback(ip6.port) } else address,
    };
    const stream = target.connect(io, .{ .mode = .stream }) catch return false;
    stream.close(io);
    return true;
}

fn parseListenAddress(listen: []const u8) !std.Io.net.IpAddress {
    return std.Io.net.IpAddress.parseLiteral(listen) catch return error.InvalidListenAddress;
}

fn sleepMilliseconds(io: std.Io, milliseconds: u32) void {
    io.sleep(.fromMilliseconds(milliseconds), .awake) catch {};
}

test "listenExclusive refuses a port another listener holds and rebinds after it closes" {
    const io = std.testing.io;
    var first = try listenExclusive(io, try parseListenAddress("127.0.0.1:0"));
    const port = first.socket.address.getPort();
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(port) };

    const stream = try address.connect(io, .{ .mode = .stream });
    var accepted = try first.accept(io);

    try std.testing.expectError(error.AddressInUse, listenExclusive(io, address));
    try std.testing.expectError(error.AddressInUse, listenExclusive(io, .{ .ip4 = .unspecified(port) }));

    // Closing the accepting side first leaves its end of the connection in
    // TIME_WAIT, which a restarted daemon must still be able to bind past.
    accepted.close(io);
    first.deinit(io);
    stream.close(io);
    var second = try listenExclusive(io, address);
    second.deinit(io);
}

test "parseListenAddress accepts IPv4 host and port" {
    const address = try parseListenAddress("127.0.0.1:8980");
    try std.testing.expectEqual(@as(u16, 8980), address.getPort());
}
