//! The daemon's Unix domain socket endpoint (`serve-vm --listen-unix=PATH`).
//!
//! The OS is what authenticates the endpoint: the socket lives in a
//! directory owned by the daemon's user with mode 0700, so no other user can
//! create, replace or connect to anything in it. Bazel's credential headers
//! sent over the socket therefore reach this user's processes only, and a
//! stopped daemon leaves nothing another user could bind in its place (unlike
//! a loopback TCP port, which any local process may take).
//!
//! `claim` validates the path, creates the directory (0700) or checks the
//! existing one (a real directory, owned by the effective user, no group or
//! other permission bits), and takes an exclusive `flock` on `<path>.lock`
//! for the daemon's lifetime. Only the lock holder ever unlinks a socket at
//! the path, so a second daemon can never remove a live daemon's socket; a
//! socket left by a dead daemon (whose lock the kernel dropped) is replaced.
//! `listen` binds (mode 0600) and `release` unlinks the socket again.
const builtin = @import("builtin");
const std = @import("std");
const root_lock = @import("root_lock.zig");

/// macOS and Linux hosts only; the Windows host listens on TCP.
pub const supported = builtin.os.tag == .macos or builtin.os.tag == .linux;

/// The longest socket path in bytes: `sun_path` (104 bytes on macOS, 108 on
/// Linux) less its NUL terminator.
pub const max_path_len: usize = if (supported)
    @typeInfo(@FieldType(std.posix.sockaddr.un, "path")).array.len - 1
else
    0;

pub const lock_suffix = ".lock";

pub const Error = error{
    UnixSocketUnsupported,
    UnixSocketPathNotAbsolute,
    UnixSocketPathTooLong,
    InvalidUnixSocketPath,
    UnixSocketDirNotDirectory,
    UnixSocketDirIsSymlink,
    UnixSocketDirWrongOwner,
    UnixSocketDirTooOpen,
    /// Another live daemon holds `<path>.lock`.
    UnixSocketInUse,
    /// Something other than a socket sits at the path; never removed.
    UnixSocketPathOccupied,
};

/// An absolute path whose last component names the socket, short enough
/// for `sun_path`.
pub fn validatePath(path: []const u8) Error!void {
    if (!supported) return error.UnixSocketUnsupported;
    if (path.len == 0 or path[0] != '/') return error.UnixSocketPathNotAbsolute;
    if (path.len > max_path_len) return error.UnixSocketPathTooLong;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidUnixSocketPath;
    const name = std.fs.path.basename(path);
    if (path[path.len - 1] == '/' or name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) {
        return error.InvalidUnixSocketPath;
    }
    if (std.mem.eql(u8, std.fs.path.dirname(path) orelse "/", "/")) return error.InvalidUnixSocketPath;
}

/// One line for the user, naming the path and what to do.
pub fn describeError(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.UnixSocketUnsupported => "Unix domain sockets are supported on macOS and Linux hosts only",
        error.UnixSocketPathNotAbsolute => "the socket path must be absolute",
        error.UnixSocketPathTooLong => std.fmt.comptimePrint("the socket path is longer than the {d} bytes a Unix socket address holds on this OS; pick a shorter directory", .{max_path_len}),
        error.InvalidUnixSocketPath => "the socket path must name a file inside a directory other than /",
        error.UnixSocketDirNotDirectory => "the socket's parent is not a directory",
        error.UnixSocketDirIsSymlink => "the socket's parent directory is a symlink; point the path at the real directory",
        error.UnixSocketDirWrongOwner => "the socket's parent directory is owned by another user",
        error.UnixSocketDirTooOpen => "the socket's parent directory grants group or other permissions; it must be mode 0700 (chmod 700 it, or pick a directory only you can reach)",
        error.UnixSocketInUse => "another actiond is serving on this socket",
        error.UnixSocketPathOccupied => "something other than a socket exists at the socket path; it is left alone",
        else => null,
    };
}

pub const Endpoint = struct {
    path: []const u8,
    lock: root_lock.Lock,
    lock_dir: std.Io.Dir,
    listening: bool = false,

    /// Validates `path`, secures its directory and takes `<path>.lock`.
    /// Binds nothing yet. On `error.UnixSocketInUse` sets `holder_pid` to
    /// the holder's pid, when recorded. `path` must outlive the endpoint.
    pub fn claim(io: std.Io, path: []const u8, holder_pid: *?u32) !Endpoint {
        holder_pid.* = null;
        try validatePath(path);
        const dir_path = std.fs.path.dirname(path).?;
        try ensurePrivateDir(io, dir_path);

        var dir = try std.Io.Dir.cwd().openDir(io, dir_path, .{});
        errdefer dir.close(io);
        var lock_name_buffer: [std.fs.max_name_bytes + lock_suffix.len]u8 = undefined;
        const lock_name = std.fmt.bufPrint(&lock_name_buffer, "{s}" ++ lock_suffix, .{std.fs.path.basename(path)}) catch return error.UnixSocketPathTooLong;
        const lock = root_lock.acquireNamed(io, dir, lock_name, holder_pid) catch |err| switch (err) {
            error.RootInUse => return error.UnixSocketInUse,
            else => |e| return e,
        };
        return .{ .path = path, .lock = lock, .lock_dir = dir };
    }

    /// Replaces a stale socket at the path, binds and listens. The socket
    /// file gets mode 0600; the 0700 directory is what keeps others out
    /// before (and regardless of) that.
    pub fn listen(self: *Endpoint, io: std.Io) !std.Io.net.Server {
        var z: [max_path_len + 1]u8 = undefined;
        const path_z = toZ(&z, self.path);
        if (try lstat(path_z)) |info| {
            if (info.kind != .socket) return error.UnixSocketPathOccupied;
            // We hold the lock, so no live daemon owns this socket.
            try unlink(path_z);
        }
        const address = std.Io.net.UnixAddress.init(self.path) catch return error.UnixSocketPathTooLong;
        var server = try address.listen(io, .{});
        errdefer server.deinit(io);
        self.listening = true;
        errdefer self.removeSocket();
        try chmod(path_z, 0o600);
        return server;
    }

    /// Unlinks the socket (if this endpoint bound it). The lock stays held,
    /// so this is safe to call while the process is about to exit.
    pub fn removeSocket(self: *Endpoint) void {
        if (!self.listening) return;
        self.listening = false;
        var z: [max_path_len + 1]u8 = undefined;
        unlink(toZ(&z, self.path)) catch {};
    }

    pub fn release(self: *Endpoint, io: std.Io) void {
        self.removeSocket();
        self.lock.release(io);
        self.lock_dir.close(io);
        self.* = undefined;
    }
};

/// Creates `dir_path` with mode 0700 when absent (its parents with default
/// modes), then requires it to be a real directory owned by the effective
/// user without group or other permission bits.
pub fn ensurePrivateDir(io: std.Io, dir_path: []const u8) !void {
    var z: [std.fs.max_path_bytes + 1]u8 = undefined;
    if (dir_path.len >= z.len) return error.NameTooLong;
    const dir_z = toZ(&z, dir_path);
    if (try lstat(dir_z) == null) {
        if (std.fs.path.dirname(dir_path)) |parent| try std.Io.Dir.cwd().createDirPath(io, parent);
        switch (std.posix.errno(std.posix.system.mkdirat(std.posix.AT.FDCWD, dir_z, 0o700))) {
            .SUCCESS, .EXIST => {},
            .ACCES, .PERM => return error.AccessDenied,
            .NOENT => return error.FileNotFound,
            .NOTDIR => return error.UnixSocketDirNotDirectory,
            else => |e| return std.posix.unexpectedErrno(e),
        }
    }
    const info = (try lstat(dir_z)) orelse return error.FileNotFound;
    try checkPrivateDir(info, effectiveUid());
}

pub const Kind = enum { directory, symlink, socket, other };

pub const Info = struct {
    kind: Kind,
    uid: u32,
    /// Permission bits only (no file type).
    mode: u32,
};

/// The policy of `ensurePrivateDir`, apart from the filesystem.
pub fn checkPrivateDir(info: Info, euid: u32) Error!void {
    switch (info.kind) {
        .directory => {},
        .symlink => return error.UnixSocketDirIsSymlink,
        else => return error.UnixSocketDirNotDirectory,
    }
    if (info.uid != euid) return error.UnixSocketDirWrongOwner;
    if (info.mode & 0o077 != 0) return error.UnixSocketDirTooOpen;
}

pub fn effectiveUid() u32 {
    return switch (builtin.os.tag) {
        .linux => std.os.linux.geteuid(),
        .macos => std.c.geteuid(),
        else => 0,
    };
}

fn toZ(buffer: []u8, path: []const u8) [*:0]const u8 {
    @memcpy(buffer[0..path.len], path);
    buffer[path.len] = 0;
    return buffer[0..path.len :0].ptr;
}

/// `lstat`: does not follow a final symlink. Null when nothing is there.
pub fn lstat(path: [*:0]const u8) !?Info {
    const S = std.posix.S;
    var mode: u32 = undefined;
    var uid: u32 = undefined;
    switch (builtin.os.tag) {
        .linux => {
            const linux = std.os.linux;
            var buf: linux.Statx = undefined;
            const rc = linux.statx(linux.AT.FDCWD, path, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .MODE = true, .UID = true }, &buf);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .NOENT => return null,
                .NOTDIR => return error.UnixSocketDirNotDirectory,
                .ACCES => return error.AccessDenied,
                else => |e| return std.posix.unexpectedErrno(e),
            }
            mode = buf.mode;
            uid = buf.uid;
        },
        .macos => {
            var buf: std.c.Stat = undefined;
            switch (std.posix.errno(std.c.fstatat(std.c.AT.FDCWD, path, &buf, std.c.AT.SYMLINK_NOFOLLOW))) {
                .SUCCESS => {},
                .NOENT => return null,
                .NOTDIR => return error.UnixSocketDirNotDirectory,
                .ACCES => return error.AccessDenied,
                else => |e| return std.posix.unexpectedErrno(e),
            }
            mode = buf.mode;
            uid = buf.uid;
        },
        else => return error.UnixSocketUnsupported,
    }
    const kind: Kind = switch (mode & S.IFMT) {
        S.IFDIR => .directory,
        S.IFLNK => .symlink,
        S.IFSOCK => .socket,
        else => .other,
    };
    return .{ .kind = kind, .uid = uid, .mode = mode & 0o7777 };
}

fn unlink(path: [*:0]const u8) !void {
    switch (std.posix.errno(std.posix.system.unlinkat(std.posix.AT.FDCWD, path, 0))) {
        .SUCCESS, .NOENT => {},
        .ACCES, .PERM => return error.AccessDenied,
        else => |e| return std.posix.unexpectedErrno(e),
    }
}

fn chmod(path: [*:0]const u8, mode: u32) !void {
    const rc = switch (builtin.os.tag) {
        .linux => std.os.linux.fchmodat(std.os.linux.AT.FDCWD, path, mode),
        .macos => std.c.fchmodat(std.c.AT.FDCWD, path, @intCast(mode), 0),
        else => return error.UnixSocketUnsupported,
    };
    switch (std.posix.errno(rc)) {
        .SUCCESS => {},
        else => |e| return std.posix.unexpectedErrno(e),
    }
}

// --- Tests ---------------------------------------------------------------

const testing = std.testing;

/// Tests only: a fresh directory under /tmp, because the test runner's own
/// temp directories sit too deep for `sun_path`. `deinit` deletes it.
pub const ShortTmpDir = struct {
    buffer: [64]u8 = undefined,
    len: usize = 0,

    pub fn init(self: *ShortTmpDir) !void {
        var random: [6]u8 = undefined;
        testing.io.random(&random);
        const dir = try std.fmt.bufPrint(&self.buffer, "/tmp/actiond-ut-{s}", .{&std.fmt.bytesToHex(random, .lower)});
        self.len = dir.len;
        std.Io.Dir.cwd().createDir(testing.io, dir, .default_dir) catch return error.SkipZigTest;
    }

    pub fn root(self: *const ShortTmpDir) []const u8 {
        return self.buffer[0..self.len];
    }

    pub fn join(self: *const ShortTmpDir, buffer: []u8, sub: []const u8) []const u8 {
        return std.fmt.bufPrint(buffer, "{s}/{s}", .{ self.root(), sub }) catch unreachable;
    }

    pub fn deinit(self: *ShortTmpDir) void {
        std.Io.Dir.cwd().deleteTree(testing.io, self.root()) catch {};
    }
};

fn statPath(path: []const u8) !?Info {
    var z: [std.fs.max_path_bytes + 1]u8 = undefined;
    return lstat(toZ(&z, path));
}

fn setMode(path: []const u8, mode: u32) !void {
    var z: [std.fs.max_path_bytes + 1]u8 = undefined;
    try chmod(toZ(&z, path), mode);
}

fn connects(path: []const u8) bool {
    const address = std.Io.net.UnixAddress.init(path) catch return false;
    const stream = address.connect(testing.io) catch return false;
    stream.close(testing.io);
    return true;
}

test "validatePath takes absolute paths that fit sun_path and names a file" {
    if (!supported) return error.SkipZigTest;
    try validatePath("/Users/me/.actiond/actiond.sock");
    try testing.expectError(error.UnixSocketPathNotAbsolute, validatePath("actiond.sock"));
    try testing.expectError(error.UnixSocketPathNotAbsolute, validatePath(""));
    try testing.expectError(error.InvalidUnixSocketPath, validatePath("/dir/"));
    try testing.expectError(error.InvalidUnixSocketPath, validatePath("/actiond.sock"));
    try testing.expectError(error.InvalidUnixSocketPath, validatePath("/dir/.."));
    try testing.expectError(error.InvalidUnixSocketPath, validatePath("/dir/a\x00b"));

    var buffer: [max_path_len + 1]u8 = undefined;
    @memset(&buffer, 'a');
    buffer[0] = '/';
    buffer[2] = '/';
    try validatePath(buffer[0..max_path_len]);
    try testing.expectError(error.UnixSocketPathTooLong, validatePath(buffer[0 .. max_path_len + 1]));
    try testing.expectEqual(@as(usize, if (builtin.os.tag == .macos) 103 else 107), max_path_len);
}

test "checkPrivateDir accepts only the user's own directory without group or other bits" {
    try checkPrivateDir(.{ .kind = .directory, .uid = 501, .mode = 0o700 }, 501);
    try checkPrivateDir(.{ .kind = .directory, .uid = 501, .mode = 0o500 }, 501);
    try testing.expectError(error.UnixSocketDirWrongOwner, checkPrivateDir(.{ .kind = .directory, .uid = 0, .mode = 0o700 }, 501));
    try testing.expectError(error.UnixSocketDirTooOpen, checkPrivateDir(.{ .kind = .directory, .uid = 501, .mode = 0o755 }, 501));
    try testing.expectError(error.UnixSocketDirTooOpen, checkPrivateDir(.{ .kind = .directory, .uid = 501, .mode = 0o710 }, 501));
    try testing.expectError(error.UnixSocketDirTooOpen, checkPrivateDir(.{ .kind = .directory, .uid = 501, .mode = 0o701 }, 501));
    try testing.expectError(error.UnixSocketDirIsSymlink, checkPrivateDir(.{ .kind = .symlink, .uid = 501, .mode = 0o777 }, 501));
    try testing.expectError(error.UnixSocketDirNotDirectory, checkPrivateDir(.{ .kind = .other, .uid = 501, .mode = 0o700 }, 501));
}

test "ensurePrivateDir creates a missing directory 0700 and refuses open, symlinked or non-directories" {
    if (!supported) return error.SkipZigTest;
    var tmp: ShortTmpDir = .{};
    try tmp.init();
    defer tmp.deinit();
    const io = testing.io;
    var a: [128]u8 = undefined;
    var b: [128]u8 = undefined;

    // Missing, with a missing parent: created, private.
    const created = tmp.join(&a, "new/sockets");
    try ensurePrivateDir(io, created);
    const info = (try statPath(created)).?;
    try testing.expectEqual(Kind.directory, info.kind);
    try testing.expectEqual(@as(u32, 0o700), info.mode);
    try testing.expectEqual(effectiveUid(), info.uid);
    // Idempotent.
    try ensurePrivateDir(io, created);

    // An existing 0755 directory is refused, not tightened.
    const open = tmp.join(&a, "open");
    try std.Io.Dir.cwd().createDir(io, open, .default_dir);
    try setMode(open, 0o755);
    try testing.expectError(error.UnixSocketDirTooOpen, ensurePrivateDir(io, open));
    try testing.expectEqual(@as(u32, 0o755), (try statPath(open)).?.mode);
    try setMode(open, 0o770);
    try testing.expectError(error.UnixSocketDirTooOpen, ensurePrivateDir(io, open));

    // A symlink to a private directory is refused.
    const private = tmp.join(&a, "private");
    try ensurePrivateDir(io, private);
    const link = tmp.join(&b, "link");
    try std.Io.Dir.cwd().symLink(io, private, link, .{ .is_directory = true });
    try testing.expectError(error.UnixSocketDirIsSymlink, ensurePrivateDir(io, link));

    // A file is refused.
    const file = tmp.join(&a, "file");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = file, .data = "" });
    try testing.expectError(error.UnixSocketDirNotDirectory, ensurePrivateDir(io, file));
}

test "an endpoint binds 0600, refuses a second daemon on a live socket, replaces a stale one and removes its socket" {
    if (!supported) return error.SkipZigTest;
    var tmp: ShortTmpDir = .{};
    try tmp.init();
    defer tmp.deinit();
    const io = testing.io;
    var a: [128]u8 = undefined;
    const path = tmp.join(&a, "run/actiond.sock");

    var holder: ?u32 = null;
    var first = try Endpoint.claim(io, path, &holder);
    var server = try first.listen(io);
    const info = (try statPath(path)).?;
    try testing.expectEqual(Kind.socket, info.kind);
    try testing.expectEqual(@as(u32, 0o600), info.mode);
    try testing.expectEqual(@as(u32, 0o700), (try statPath(std.fs.path.dirname(path).?)).?.mode);
    try testing.expect(connects(path));

    // A second daemon is refused before it touches the live socket.
    try testing.expectError(error.UnixSocketInUse, Endpoint.claim(io, path, &holder));
    try testing.expectEqual(@as(?u32, root_lock.currentPid()), holder);
    try testing.expect(connects(path));

    // Crash: the listener goes away, its socket file and lock file stay
    // behind, and the lock is dropped (the kernel does that on exit).
    server.deinit(io);
    first.listening = false;
    first.release(io);
    try testing.expectEqual(Kind.socket, (try statPath(path)).?.kind);
    try testing.expect(!connects(path));

    var second = try Endpoint.claim(io, path, &holder);
    var second_server = try second.listen(io);
    try testing.expect(connects(path));
    second_server.deinit(io);
    second.release(io);
    // A clean exit removes the socket.
    try testing.expectEqual(@as(?Info, null), try statPath(path));
}

test "an endpoint never removes something that is not a socket" {
    if (!supported) return error.SkipZigTest;
    var tmp: ShortTmpDir = .{};
    try tmp.init();
    defer tmp.deinit();
    const io = testing.io;
    var a: [128]u8 = undefined;
    const dir = tmp.join(&a, "run");
    try ensurePrivateDir(io, dir);
    var b: [128]u8 = undefined;
    const path = tmp.join(&b, "run/actiond.sock");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "keep me" });

    var holder: ?u32 = null;
    var endpoint = try Endpoint.claim(io, path, &holder);
    defer endpoint.release(io);
    try testing.expectError(error.UnixSocketPathOccupied, endpoint.listen(io));
    var buffer: [16]u8 = undefined;
    try testing.expectEqualStrings("keep me", try std.Io.Dir.cwd().readFile(io, path, &buffer));
}

test "claim refuses a socket in a directory others can reach" {
    if (!supported) return error.SkipZigTest;
    var tmp: ShortTmpDir = .{};
    try tmp.init();
    defer tmp.deinit();
    const io = testing.io;
    var a: [128]u8 = undefined;
    const dir = tmp.join(&a, "shared");
    try std.Io.Dir.cwd().createDir(io, dir, .default_dir);
    try setMode(dir, 0o755);
    var b: [128]u8 = undefined;
    var holder: ?u32 = null;
    try testing.expectError(error.UnixSocketDirTooOpen, Endpoint.claim(io, tmp.join(&b, "shared/actiond.sock"), &holder));
    // Nothing was created in it.
    try testing.expectEqual(@as(?Info, null), try statPath(tmp.join(&b, "shared/actiond.sock.lock")));
}
