//! One daemon per `--root`: `serve-vm` holds an exclusive advisory lock
//! (`flock` on POSIX, `LockFileEx` on Windows) on `<root>/actiond.lock` for
//! its whole life, so two daemons can never boot VMs on the same CAS image,
//! even when they listen on different ports. The kernel drops the lock when
//! the process exits in any way, including `kill -9`, so a lock file left
//! behind by a dead daemon is never "stale": the next daemon simply takes it.
//!
//! The holder writes its pid into the file so a refused daemon (and
//! `service status`) can name it. The pid is informational only; the lock is
//! what decides.
const builtin = @import("builtin");
const std = @import("std");

pub const file_name = "actiond.lock";
const acquire_retries = 4;

pub const Error = error{
    /// Another live process holds the lock on this root.
    RootInUse,
};

/// Held for the daemon's lifetime; `release` is optional (exit releases it).
pub const Lock = struct {
    file: std.Io.File,

    pub fn release(self: *Lock, io: std.Io) void {
        self.file.unlock(io);
        self.file.close(io);
        self.* = undefined;
    }
};

/// Takes the lock without waiting. On contention returns `error.RootInUse`
/// and sets `holder_pid` to the pid recorded by the holder, when readable.
pub fn acquire(io: std.Io, root_dir: std.Io.Dir, holder_pid: *?u32) !Lock {
    return acquireNamed(io, root_dir, file_name, holder_pid);
}

/// `acquire` on the lock file `name` in `dir` (the Unix socket's lock).
pub fn acquireNamed(io: std.Io, dir: std.Io.Dir, name: []const u8, holder_pid: *?u32) !Lock {
    holder_pid.* = null;
    var file = try dir.createFile(io, name, .{ .read = true, .truncate = false });
    errdefer file.close(io);
    // A few quick retries: `probe` (from `service status`) holds a shared
    // lock for an instant, which must not refuse a daemon starting then.
    var attempt: u32 = 0;
    while (!try file.tryLock(io, .exclusive)) : (attempt += 1) {
        if (attempt == acquire_retries) {
            holder_pid.* = readPid(io, file);
            return error.RootInUse;
        }
        try io.sleep(.fromMilliseconds(50), .awake);
    }
    errdefer file.unlock(io);
    var buffer: [16]u8 = undefined;
    const text = std.fmt.bufPrint(&buffer, "{d}\n", .{currentPid()}) catch unreachable;
    try file.setLength(io, 0);
    try file.writePositionalAll(io, text, 0);
    return .{ .file = file };
}

pub const Probe = struct {
    /// Some live process holds the lock now.
    held: bool,
    /// The pid last written to the lock file (the holder's when `held`).
    pid: ?u32,
    /// When the pid was written: the holder's start time when `held`.
    since: ?std.Io.Timestamp,
};

/// Whether a daemon holds the lock on `root_dir`, without keeping it. Null
/// when there is no lock file (no daemon has ever run on this root).
pub fn probe(io: std.Io, root_dir: std.Io.Dir) !?Probe {
    var file = root_dir.openFile(io, file_name, .{ .mode = .read_only }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    defer file.close(io);
    const free = try file.tryLock(io, .shared);
    if (free) file.unlock(io);
    const stat = file.stat(io) catch null;
    return .{
        .held = !free,
        .pid = readPid(io, file),
        .since = if (stat) |s| s.mtime else null,
    };
}

fn readPid(io: std.Io, file: std.Io.File) ?u32 {
    var buffer: [32]u8 = undefined;
    const len = file.readPositionalAll(io, &buffer, 0) catch return null;
    return parsePid(buffer[0..len]);
}

pub fn parsePid(text: []const u8) ?u32 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n");
    const pid = std.fmt.parseInt(u32, trimmed, 10) catch return null;
    return if (pid == 0) null else pid;
}

pub fn currentPid() u32 {
    return switch (builtin.os.tag) {
        .linux => @intCast(std.os.linux.getpid()),
        .windows => std.os.windows.GetCurrentProcessId(),
        else => @intCast(std.c.getpid()),
    };
}

const testing = std.testing;

test "acquire records the pid, a second holder is refused with it, release frees the root" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;

    var holder: ?u32 = 1234;
    var lock = try acquire(io, tmp.dir, &holder);
    try testing.expectEqual(@as(?u32, null), holder);
    var buffer: [32]u8 = undefined;
    try testing.expectEqual(@as(?u32, currentPid()), parsePid(try tmp.dir.readFile(io, file_name, &buffer)));

    // flock locks belong to the open file description, so a second open in
    // this process contends exactly like a second daemon would.
    try testing.expectError(error.RootInUse, acquire(io, tmp.dir, &holder));
    try testing.expectEqual(@as(?u32, currentPid()), holder);
    const held = (try probe(io, tmp.dir)).?;
    try testing.expect(held.held);
    try testing.expectEqual(@as(?u32, currentPid()), held.pid);
    try testing.expect(held.since != null);

    lock.release(io);
    try testing.expect(!(try probe(io, tmp.dir)).?.held);
    var again = try acquire(io, tmp.dir, &holder);
    again.release(io);
}

test "a lock file left by a dead daemon does not block the next one" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    // What `kill -9` leaves behind: the file and its pid, but no lock.
    try tmp.dir.writeFile(io, .{ .sub_path = file_name, .data = "4000000000\n" });
    const stale = (try probe(io, tmp.dir)).?;
    try testing.expect(!stale.held);
    try testing.expectEqual(@as(?u32, 4000000000), stale.pid);

    var holder: ?u32 = null;
    var lock = try acquire(io, tmp.dir, &holder);
    defer lock.release(io);
    var buffer: [32]u8 = undefined;
    // The old, longer pid text is fully replaced.
    try testing.expectEqual(@as(?u32, currentPid()), parsePid(try tmp.dir.readFile(io, file_name, &buffer)));
}

test "probe reports a root no daemon has used" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(?Probe, null), try probe(testing.io, tmp.dir));
}

test "parsePid accepts the recorded form only" {
    try testing.expectEqual(@as(?u32, 42), parsePid("42\n"));
    try testing.expectEqual(@as(?u32, null), parsePid(""));
    try testing.expectEqual(@as(?u32, null), parsePid("0\n"));
    try testing.expectEqual(@as(?u32, null), parsePid("pid 42"));
}
