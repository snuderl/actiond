//! TLS client transport for the upstream gRPC connection (hybrid task 1.4).
//!
//! `Connector` dials through an `http2_client.Dialer`, runs a TLS handshake
//! with the vendored, ALPN-patched std client (third_party/zig_tls), and
//! returns an `http2_client.Transport`. It fails closed: the server
//! certificate must chain to a trusted root and match `server_name`, and the
//! server must select ALPN "h2".
//!
//! Trusted roots: Linux guests have no CA files, so on Linux the Mozilla
//! bundle embedded at build time (@mozilla_cacert, see MODULE.bazel) is used.
//! On macOS the system trust store is used.
//!
//! The guest wall clock can be wrong after the host sleeps. Certificate
//! validity is still checked against it; a failure that the clock may explain
//! is returned as `error.CertificateNotValidAtGuestClock` and logged with the
//! guest's current UTC time.

const std = @import("std");
const builtin = @import("builtin");
const TlsClient = @import("zig_tls_client");
const mozilla_ca = @import("actiond_mozilla_ca");
const http2_client = @import("http2_client.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Certificate = std.crypto.Certificate;

const log = std.log.scoped(.tls_stream);

/// Where trusted root certificates come from.
pub const RootSource = union(enum) {
    /// Mozilla's roots embedded in the binary.
    embedded_mozilla,
    /// The operating system's trust store (`Certificate.Bundle.rescan`).
    system,
    /// Roots from PEM text, borrowed for the duration of each load.
    pem: []const u8,

    /// Linux guests have no CA files; everything else uses the system store.
    pub const default: RootSource = if (builtin.os.tag == .linux) .embedded_mozilla else .system;
};

pub const Options = struct {
    /// Host name sent as SNI and matched against the server certificate.
    /// Borrowed for the life of the `Connector`.
    server_name: []const u8,
    roots: RootSource = .default,
    /// Upper bound on the TLS handshake. The dial itself is not bounded here.
    handshake_timeout_ms: u32 = 10_000,
};

pub const Error = error{
    /// No trusted root certificate could be loaded; nothing is trusted.
    NoTrustedRootCertificates,
    /// The certificate chain is outside its validity period at the guest's
    /// wall-clock time. Either the certificate or the guest clock is wrong.
    CertificateNotValidAtGuestClock,
    /// The server did not select ALPN "h2".
    AlpnH2NotNegotiated,
    TlsHandshakeTimeout,
};

/// Dials and performs the TLS handshake for each new upstream connection.
/// Must not move after `connector()` is called.
pub const Connector = struct {
    gpa: Allocator,
    dialer: http2_client.Dialer,
    options: Options,
    /// Guards `roots_loaded` and reloads; the bundle itself is guarded by
    /// `roots_lock`, which the TLS client takes shared while verifying.
    mutex: Io.Mutex = .init,
    roots_lock: Io.RwLock = .init,
    roots: Certificate.Bundle = .empty,
    roots_loaded: bool = false,

    /// `gpa` is used for the root bundle and the transports. Nothing is
    /// loaded or dialed until the first connect.
    pub fn init(gpa: Allocator, dialer: http2_client.Dialer, options: Options) Connector {
        return .{ .gpa = gpa, .dialer = dialer, .options = options };
    }

    pub fn deinit(self: *Connector) void {
        self.roots.deinit(self.gpa);
        self.* = undefined;
    }

    pub fn connector(self: *Connector) http2_client.Connector {
        return .{ .ctx = self, .connect_fn = connectErased };
    }

    /// Dials, handshakes and returns a transport owned by the caller.
    pub fn connect(self: *Connector, io: Io, allocator: Allocator) !http2_client.Transport {
        try self.ensureRoots(io);
        const handle = try self.dialer.dial(io);
        return TlsTransport.create(allocator, io, handle, self) catch |err| {
            if (isCertificateError(err)) {
                // The clock may be fixed by the next attempt; reload roots then,
                // since loading drops roots that look expired.
                self.mutex.lockUncancelable(io);
                self.roots_loaded = false;
                self.mutex.unlock(io);
            }
            return err;
        };
    }

    fn connectErased(ctx: *anyopaque, io: Io, allocator: Allocator) anyerror!http2_client.Transport {
        const self: *Connector = @ptrCast(@alignCast(ctx));
        return self.connect(io, allocator);
    }

    fn ensureRoots(self: *Connector, io: Io) !void {
        try self.mutex.lock(io);
        defer self.mutex.unlock(io);
        if (self.roots_loaded) return;

        var fresh: Certificate.Bundle = .empty;
        defer fresh.deinit(self.gpa);
        const now = Io.Clock.real.now(io);
        switch (self.options.roots) {
            .embedded_mozilla => try addPem(&fresh, self.gpa, mozilla_ca.pem, now.toSeconds()),
            .pem => |pem| try addPem(&fresh, self.gpa, pem, now.toSeconds()),
            .system => try fresh.rescan(self.gpa, io, now),
        }
        if (fresh.map.count() == 0) {
            var clock_buf: [32]u8 = undefined;
            log.warn("no trusted root certificates loaded from {t}; guest wall clock is {s}", .{ self.options.roots, formatUtc(&clock_buf, now.toSeconds()) });
            return error.NoTrustedRootCertificates;
        }

        try self.roots_lock.lock(io);
        std.mem.swap(Certificate.Bundle, &self.roots, &fresh);
        self.roots_lock.unlock(io);
        self.roots_loaded = true;
    }

    /// Number of trusted roots currently loaded.
    pub fn rootCount(self: *Connector) usize {
        return self.roots.map.count();
    }
};

/// Adds every certificate in `pem` to `bundle`, skipping ones expired at
/// `now_sec` like `Certificate.Bundle.addCertsFromFile` does.
pub fn addPem(bundle: *Certificate.Bundle, gpa: Allocator, pem: []const u8, now_sec: i64) !void {
    const base64 = std.base64.standard.decoderWithIgnore(" \t\r\n");
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";

    const decoded_upper_bound = std.math.cast(u32, pem.len / 4 * 3 + 3) orelse return error.CertificateAuthorityBundleTooBig;
    try bundle.bytes.ensureUnusedCapacity(gpa, decoded_upper_bound);

    var start: usize = 0;
    while (std.mem.findPos(u8, pem, start, begin_marker)) |begin| {
        const cert_start = begin + begin_marker.len;
        const cert_end = std.mem.findPos(u8, pem, cert_start, end_marker) orelse return error.MissingEndCertificateMarker;
        start = cert_end + end_marker.len;
        const encoded = std.mem.trim(u8, pem[cert_start..cert_end], " \t\r\n");
        const decoded_start: u32 = @intCast(bundle.bytes.items.len);
        const dest = bundle.bytes.allocatedSlice()[decoded_start..];
        bundle.bytes.items.len += try base64.decode(dest, encoded);
        try bundle.parseCert(gpa, decoded_start, now_sec);
    }
}

const TlsTransport = struct {
    allocator: Allocator,
    io: Io,
    stream: Io.net.Stream,
    stream_reader: Io.net.Stream.Reader,
    stream_writer: Io.net.Stream.Writer,
    client: TlsClient,
    socket_read_buffer: [TlsClient.min_buffer_len]u8,
    socket_write_buffer: [TlsClient.min_buffer_len]u8,
    tls_read_buffer: [TlsClient.min_buffer_len + 16 * 1024]u8,
    tls_write_buffer: [TlsClient.min_buffer_len]u8,

    const vtable: http2_client.Transport.VTable = .{ .flush = flush, .shutdown = shutdown, .destroy = destroy };

    /// Takes ownership of `handle`, also when it fails.
    fn create(allocator: Allocator, io: Io, handle: Io.net.Socket.Handle, connector: *Connector) !http2_client.Transport {
        const stream: Io.net.Stream = .{ .socket = .{ .handle = handle, .address = .{ .ip4 = .unspecified(0) } } };
        const self = allocator.create(TlsTransport) catch |err| {
            stream.close(io);
            return err;
        };
        errdefer {
            stream.close(io);
            allocator.destroy(self);
        }
        self.allocator = allocator;
        self.io = io;
        self.stream = stream;
        self.stream_reader = stream.reader(io, &self.socket_read_buffer);
        self.stream_writer = stream.writer(io, &self.socket_write_buffer);
        try self.handshake(connector);
        return .{
            .reader = &self.client.reader,
            .writer = &self.client.writer,
            .ctx = self,
            .vtable = &vtable,
        };
    }

    fn handshake(self: *TlsTransport, connector: *Connector) !void {
        const io = self.io;
        const options = connector.options;

        var done: Io.Event = .unset;
        var timed_out: std.atomic.Value(bool) = .init(false);
        var watchdog = try io.concurrent(watchdogTask, .{ io, self.stream, &done, &timed_out, options.handshake_timeout_ms });
        defer {
            done.set(io);
            watchdog.await(io);
        }

        var entropy: [TlsClient.Options.entropy_len]u8 = undefined;
        io.random(&entropy);
        const now = Io.Clock.real.now(io);
        var alert: std.crypto.tls.Alert = undefined;
        var alpn_h2 = false;
        self.client = TlsClient.init(&self.stream_reader.interface, &self.stream_writer.interface, .{
            .host = .{ .explicit = options.server_name },
            .ca = .{ .bundle = .{ .gpa = connector.gpa, .io = io, .lock = &connector.roots_lock, .bundle = &connector.roots } },
            .read_buffer = &self.tls_read_buffer,
            .write_buffer = &self.tls_write_buffer,
            .entropy = &entropy,
            .realtime_now = now,
            .alert = &alert,
            .alpn_h2_selected = &alpn_h2,
        }) catch |err| {
            if (timed_out.load(.acquire)) {
                log.warn("TLS handshake with {s} timed out after {d} ms", .{ options.server_name, options.handshake_timeout_ms });
                return error.TlsHandshakeTimeout;
            }
            return describeHandshakeFailure(err, options.server_name, now.toSeconds(), &alert);
        };
        if (!alpn_h2) {
            log.warn("TLS server {s} did not select ALPN h2", .{options.server_name});
            return error.AlpnH2NotNegotiated;
        }
    }

    fn watchdogTask(io: Io, stream: Io.net.Stream, done: *Io.Event, timed_out: *std.atomic.Value(bool), timeout_ms: u32) void {
        const deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake });
        while (!done.isSet()) {
            if (Io.Clock.Timestamp.now(io, .awake).compare(.gte, deadline)) {
                timed_out.store(true, .release);
                // Makes the blocked handshake read fail.
                stream.shutdown(io, .both) catch {};
                return;
            }
            done.waitTimeout(io, .{ .deadline = deadline }) catch {};
        }
    }

    fn flush(ctx: *anyopaque) anyerror!void {
        const self: *TlsTransport = @ptrCast(@alignCast(ctx));
        // The TLS writer only encrypts into the socket writer's buffer.
        try self.client.writer.flush();
        try self.stream_writer.interface.flush();
    }

    fn shutdown(ctx: *anyopaque) void {
        const self: *TlsTransport = @ptrCast(@alignCast(ctx));
        self.stream.shutdown(self.io, .both) catch {};
    }

    fn destroy(ctx: *anyopaque) void {
        const self: *TlsTransport = @ptrCast(@alignCast(ctx));
        self.stream.close(self.io);
        self.allocator.destroy(self);
    }
};

fn isCertificateError(err: anyerror) bool {
    return switch (err) {
        error.CertificateNotValidAtGuestClock,
        error.TlsCertificateNotVerified,
        error.CertificateIssuerMismatch,
        error.CertificateSignatureInvalid,
        error.CertificateHostMismatch,
        => true,
        else => false,
    };
}

fn describeHandshakeFailure(err: anyerror, server_name: []const u8, now_sec: i64, alert: *const std.crypto.tls.Alert) anyerror {
    var clock_buf: [32]u8 = undefined;
    const clock = formatUtc(&clock_buf, now_sec);
    switch (err) {
        error.CertificateExpired, error.CertificateNotYetValid => {
            log.warn("TLS certificate of {s} is not valid at the guest wall-clock time {s} ({t}); " ++
                "if that time is wrong (for example after the host slept), fix the guest clock", .{ server_name, clock, err });
            return error.CertificateNotValidAtGuestClock;
        },
        error.TlsAlert => {
            log.warn("TLS handshake with {s} failed: server sent alert {t}", .{ server_name, alert.description });
            return err;
        },
        else => {
            if (isCertificateError(err)) {
                log.warn("TLS certificate verification for {s} failed: {t} (guest wall clock {s})", .{ server_name, err, clock });
            } else {
                log.warn("TLS handshake with {s} failed: {t}", .{ server_name, err });
            }
            return err;
        },
    }
}

/// Formats Unix seconds as "YYYY-MM-DDTHH:MM:SSZ".
pub fn formatUtc(buf: *[32]u8, unix_seconds: i64) []const u8 {
    if (unix_seconds < 0) return std.fmt.bufPrint(buf, "{d} (before 1970)", .{unix_seconds}) catch unreachable;
    const epoch_seconds: std.time.epoch.EpochSeconds = .{ .secs = @intCast(unix_seconds) };
    const year_day = epoch_seconds.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = epoch_seconds.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        day_seconds.getHoursIntoDay(),
        day_seconds.getMinutesIntoHour(),
        day_seconds.getSecondsIntoMinute(),
    }) catch unreachable;
}

const testing = std.testing;

test "embedded Mozilla roots load" {
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    try addPem(&bundle, testing.allocator, mozilla_ca.pem, Io.Clock.real.now(testing.io).toSeconds());
    try testing.expect(bundle.map.count() >= 100);
}

test "roots expired at load time are dropped and an empty set fails closed before dialing" {
    // Year 2200: every root in the bundle has expired.
    const far_future: i64 = 7_258_118_400;
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    try addPem(&bundle, testing.allocator, mozilla_ca.pem, far_future);
    try testing.expectEqual(@as(usize, 0), bundle.map.count());

    const NoDial = struct {
        dials: usize = 0,
        fn dialer(self: *@This()) http2_client.Dialer {
            return .{ .ctx = self, .dial_fn = dial };
        }
        fn dial(ctx: *anyopaque, io: Io) anyerror!Io.net.Socket.Handle {
            _ = io;
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.dials += 1;
            return error.Unexpected;
        }
    };
    var no_dial: NoDial = .{};
    var connector: Connector = .init(testing.allocator, no_dial.dialer(), .{ .server_name = "example.com", .roots = .{ .pem = "no certificates here" } });
    defer connector.deinit();
    try testing.expectError(error.NoTrustedRootCertificates, connector.connect(testing.io, testing.allocator));
    try testing.expectEqual(@as(usize, 0), no_dial.dials);
}

test "PEM without an end marker is rejected" {
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(testing.allocator);
    try testing.expectError(error.MissingEndCertificateMarker, addPem(&bundle, testing.allocator, "-----BEGIN CERTIFICATE-----\nAAAA\n", 0));
}

/// Accepts one connection and either stays silent or answers with plaintext
/// HTTP/2 SETTINGS instead of a TLS ServerHello.
const FakeServer = struct {
    server: Io.net.Server,
    port: u16,
    reply: []const u8,
    future: Io.Future(void) = undefined,

    fn start(self: *FakeServer, io: Io) !void {
        const address = try Io.net.IpAddress.parse("127.0.0.1", 0);
        self.server = try address.listen(io, .{ .reuse_address = true });
        self.port = self.server.socket.address.getPort();
        self.future = try io.concurrent(run, .{ self, io });
    }

    fn run(self: *FakeServer, io: Io) void {
        const stream = self.server.accept(io) catch return;
        defer stream.close(io);
        var buf: [4096]u8 = undefined;
        var reader = stream.reader(io, &buf);
        _ = reader.interface.peekGreedy(1) catch return;
        var wbuf: [64]u8 = undefined;
        var writer = stream.writer(io, &wbuf);
        writer.interface.writeAll(self.reply) catch return;
        writer.interface.flush() catch return;
        // Hold the connection open until the client gives up.
        while (true) _ = reader.interface.takeByte() catch return;
    }

    fn finish(self: *FakeServer, io: Io) void {
        self.future.await(io);
        self.server.deinit(io);
    }
};

test "a server that never answers the ClientHello fails with TlsHandshakeTimeout" {
    const io = testing.io;
    var server: FakeServer = .{ .server = undefined, .port = 0, .reply = "" };
    try server.start(io);
    defer server.finish(io);

    var tcp: http2_client.TcpDialer = .{ .host = "127.0.0.1", .port = server.port };
    var connector: Connector = .init(testing.allocator, tcp.dialer(), .{ .server_name = "localhost", .roots = .embedded_mozilla, .handshake_timeout_ms = 200 });
    defer connector.deinit();
    const started = Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.TlsHandshakeTimeout, connector.connect(io, testing.allocator));
    const elapsed_ms = started.durationTo(Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds();
    try testing.expect(elapsed_ms >= 150 and elapsed_ms < 5000);
}

test "a plaintext server is rejected instead of downgrading" {
    const io = testing.io;
    // A plaintext response where a TLS record is expected.
    var server: FakeServer = .{ .server = undefined, .port = 0, .reply = "HTTP/1.1 400 Bad Request\r\n\r\n" };
    try server.start(io);
    defer server.finish(io);

    var tcp: http2_client.TcpDialer = .{ .host = "127.0.0.1", .port = server.port };
    var connector: Connector = .init(testing.allocator, tcp.dialer(), .{ .server_name = "localhost", .roots = .embedded_mozilla, .handshake_timeout_ms = 30_000 });
    defer connector.deinit();
    if (connector.connect(io, testing.allocator)) |transport| {
        transport.destroy();
        return error.TestUnexpectedResult;
    } else |err| {
        try testing.expect(err != error.TlsHandshakeTimeout);
    }
}

test "formatUtc renders the guest clock" {
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings("1970-01-01T00:00:00Z", formatUtc(&buf, 0));
    try testing.expectEqualStrings("2026-12-20T13:45:07Z", formatUtc(&buf, 1_797_774_307));
    try testing.expectEqualStrings("-5 (before 1970)", formatUtc(&buf, -5));
}
