const std = @import("std");
const cas = @import("cas.zig");
const cas_eviction = @import("cas_eviction.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");

pub const max_action_result_bytes: usize = 128 * 1024 * 1024;
const key_prefix = "sha256/";
var next_action_result_temp_id = std.atomic.Value(u64).init(0);

pub const Store = struct {
    root: std.Io.Dir,
    layout_ready: bool = false,
    /// Size and access tracking for eviction (null: untracked).
    tracker: ?*cas_eviction.Tracker = null,
    /// The CAS whose blobs entries name. When set, `lookup` serves an entry
    /// only if every blob it names is present (see `lookup`).
    blobs: ?cas.Store = null,
    /// Entries may name blobs that only an upstream holds (upstream hits are
    /// recorded locally): without a `RemoteCheck`, a locally missing blob is
    /// then a miss but does not drop the entry.
    may_reference_upstream: bool = false,

    pub fn init(root: std.Io.Dir) Store {
        return .{ .root = root };
    }

    pub fn initReady(root: std.Io.Dir) Store {
        return .{ .root = root, .layout_ready = true };
    }

    pub fn ensureLayout(self: Store, io: std.Io) !void {
        try self.root.createDirPath(io, "sha256");
    }

    pub fn put(
        self: Store,
        io: std.Io,
        allocator: std.mem.Allocator,
        action_digest: cas.Digest,
        result: reapi.ActionResult,
    ) !void {
        if (result.encodedLen() > max_action_result_bytes) return error.ActionResultTooLarge;
        const bytes = try reapi.encodeAlloc(allocator, result);
        defer allocator.free(bytes);
        return self.putEncoded(io, allocator, action_digest, bytes);
    }

    /// Stores an encoded ActionResult as is, e.g. bytes relayed from the
    /// upstream ActionCache, so fields this codebase does not model survive.
    pub fn putEncoded(
        self: Store,
        io: std.Io,
        allocator: std.mem.Allocator,
        action_digest: cas.Digest,
        bytes: []const u8,
    ) !void {
        if (bytes.len > max_action_result_bytes) return error.ActionResultTooLarge;
        if (!self.layout_ready) try self.ensureLayout(io);

        const path = try keyPath(allocator, action_digest);
        defer allocator.free(path);
        const tracker = self.tracker orelse return self.writeEntry(io, allocator, path, bytes);
        try tracker.beginPublish(io, .action_result, action_digest);
        var ok = false;
        defer tracker.endPublish(io, .action_result, action_digest, bytes.len, ok);
        var attempts: usize = 0;
        while (true) : (attempts += 1) {
            self.writeEntry(io, allocator, path, bytes) catch |err| switch (err) {
                error.NoSpaceLeft => {
                    if (attempts < cas.max_no_space_retries and tracker.reclaimForWrite(io)) continue;
                    _ = tracker.stats.write_exhausted.fetchAdd(1, .monotonic);
                    return error.CasFull;
                },
                else => |e| return e,
            };
            ok = true;
            return;
        }
    }

    fn writeEntry(self: Store, io: std.Io, allocator: std.mem.Allocator, path: []const u8, bytes: []const u8) !void {
        while (true) {
            const id = next_action_result_temp_id.fetchAdd(1, .monotonic);
            const temp_path = try std.fmt.allocPrint(allocator, "{s}.tmp-{d}", .{ path, id });
            defer allocator.free(temp_path);

            var file = self.root.createFile(io, temp_path, .{
                .exclusive = true,
                .read = true,
            }) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => |e| return e,
            };
            var closed = false;
            errdefer {
                if (!closed) file.close(io);
                self.root.deleteFile(io, temp_path) catch {};
            }

            try file.writeStreamingAll(io, bytes);
            file.close(io);
            closed = true;
            try self.root.rename(temp_path, self.root, path, io);
            return;
        }
    }

    pub fn get(
        self: Store,
        io: std.Io,
        allocator: std.mem.Allocator,
        action_digest: cas.Digest,
    ) !Entry {
        const path = try keyPath(allocator, action_digest);
        defer allocator.free(path);
        const bytes = try self.readActionResultBytes(io, allocator, path, max_action_result_bytes);
        errdefer allocator.free(bytes);

        var reader = protobuf.Reader.init(bytes);
        const result = reapi.ActionResult.decodeOwned(allocator, &reader) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                // An entry torn by a VM that stopped before the guest flushed
                // its page cache (e.g. zero-filled data blocks) is a miss: the
                // action runs again and its result replaces the entry.
                std.log.warn("ActionCache entry {s} ({d} bytes) does not decode: {s}; treating it as a miss", .{ path, bytes.len, @errorName(err) });
                return error.FileNotFound;
            },
        };
        return .{ .bytes = bytes, .result = result };
    }

    /// Asks a remote CAS (the upstream) which of `digests` it lacks.
    pub const RemoteCheck = struct {
        ctx: *const anyopaque,
        /// Sets `missing_out[i]` when the remote lacks `digests[i]`.
        find_missing: *const fn (
            ctx: *const anyopaque,
            io: std.Io,
            allocator: std.mem.Allocator,
            digests: []const cas.Digest,
            missing_out: []bool,
        ) anyerror!void,
    };

    /// The entry for `action_digest`, or null on a miss; the caller frees it.
    ///
    /// With `blobs` set, an entry is served only if every blob it names
    /// (`appendNamedDigests`, plus the files of output directory trees that
    /// are present locally) is in the local CAS or, for the ones that are
    /// not, `remote` confirms it holds them. Checking touches those blobs,
    /// so a served entry's outputs are protected by the eviction minimum
    /// age. An entry naming a blob that is gone everywhere is a miss and is
    /// dropped. When that cannot be decided (the remote check fails, or no
    /// `remote` is given while entries may name upstream-only blobs) it is a
    /// miss but stays.
    pub fn lookup(
        self: Store,
        io: std.Io,
        allocator: std.mem.Allocator,
        action_digest: cas.Digest,
        remote: ?RemoteCheck,
    ) !?Entry {
        const read_at = if (self.tracker) |tracker| tracker.now(io) else 0;
        var entry = self.get(io, allocator, action_digest) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        errdefer entry.deinit(allocator);
        if (self.blobs) |blobs| {
            switch (try self.validate(io, allocator, blobs, entry.result, remote)) {
                .valid => {},
                .undecided => {
                    entry.deinit(allocator);
                    return null;
                },
                .stale => {
                    entry.deinit(allocator);
                    self.dropStale(io, action_digest, read_at);
                    return null;
                },
            }
        }
        if (self.tracker) |tracker| tracker.touch(io, .action_result, action_digest);
        return entry;
    }

    const Validity = enum { valid, stale, undecided };

    fn validate(
        self: Store,
        io: std.Io,
        allocator: std.mem.Allocator,
        blobs: cas.Store,
        result: reapi.ActionResult,
        remote: ?RemoteCheck,
    ) !Validity {
        var named: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer named.deinit(allocator);
        try appendNamedDigests(allocator, result, &named);
        for (result.output_directories) |directory| {
            const value = directory.tree_digest orelse continue;
            const tree_digest = cas.Digest.fromReapi(value) catch continue;
            const bytes = blobs.readAlloc(io, allocator, tree_digest) catch continue;
            defer allocator.free(bytes);
            appendTreeFileDigests(allocator, bytes, &named) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                // A Tree that does not decode cannot be served either.
                else => return .stale,
            };
        }

        var missing: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer missing.deinit(allocator);
        for (named.items) |digest| {
            if (!(blobs.has(io, digest) catch false)) try missing.append(allocator, digest);
        }
        if (missing.items.len == 0) return .valid;
        const check = remote orelse return if (self.may_reference_upstream) .undecided else .stale;
        const missing_remotely = try allocator.alloc(bool, missing.items.len);
        defer allocator.free(missing_remotely);
        check.find_missing(check.ctx, io, allocator, missing.items, missing_remotely) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .undecided,
        };
        for (missing_remotely) |gone| {
            if (gone) return .stale;
        }
        return .valid;
    }

    /// Removes an entry that names missing blobs, unless it was rewritten
    /// since `read_at`.
    fn dropStale(self: Store, io: std.Io, action_digest: cas.Digest, read_at: u32) void {
        var hex: [64]u8 = undefined;
        std.log.info("ActionCache entry {s}-{d} names blobs that are gone; dropping it", .{ action_digest.formatHex(&hex), action_digest.size_bytes });
        const tracker = self.tracker orelse {
            var path_buffer: [key_path_max_len]u8 = undefined;
            self.root.deleteFile(io, keyPathBuf(action_digest, &path_buffer)) catch {};
            return;
        };
        var root = self.root;
        if (tracker.tryRemove(io, .action_result, action_digest, read_at +| 1, .{ .ctx = &root, .remove = removeEntry }) != null) {
            _ = tracker.stats.action_results_dropped_missing.fetchAdd(1, .monotonic);
        }
    }

    fn removeEntry(ctx: *anyopaque, io: std.Io, kind: cas_eviction.Kind, action_digest: cas.Digest) anyerror!void {
        std.debug.assert(kind == .action_result);
        const root: *std.Io.Dir = @ptrCast(@alignCast(ctx));
        var path_buffer: [key_path_max_len]u8 = undefined;
        try root.deleteFile(io, keyPathBuf(action_digest, &path_buffer));
    }

    fn readActionResultBytes(
        self: Store,
        io: std.Io,
        allocator: std.mem.Allocator,
        path: []const u8,
        max_bytes: usize,
    ) ![]u8 {
        var file = self.root.openFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.SymLinkLoop, error.IsDir, error.NotDir => return error.FailedPrecondition,
            else => |e| return e,
        };
        defer file.close(io);

        const stat = try file.stat(io);
        if (stat.kind != .file) return error.FailedPrecondition;
        if (stat.size > max_bytes) return error.ActionResultTooLarge;
        const exclusive_limit = std.math.add(usize, max_bytes, 1) catch
            return error.ActionResultTooLarge;
        var reader = file.reader(io, &.{});
        return reader.interface.allocRemaining(allocator, .limited(exclusive_limit)) catch |err| switch (err) {
            error.ReadFailed => return reader.err.?,
            error.StreamTooLong => return error.ActionResultTooLarge,
            else => |e| return e,
        };
    }
};

pub const Entry = struct {
    bytes: []u8,
    result: reapi.ActionResult,
    /// Which ActionCache answered (for the per-invocation hit counters).
    source: Source = .local,

    pub const Source = enum { local, upstream };

    pub fn deinit(self: *Entry, allocator: std.mem.Allocator) void {
        self.result.deinit(allocator);
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

fn keyPath(allocator: std.mem.Allocator, action_digest: cas.Digest) ![]u8 {
    var hash: [64]u8 = undefined;
    return std.fmt.allocPrint(
        allocator,
        "{s}{s}-{d}",
        .{ key_prefix, action_digest.formatHex(&hash), action_digest.size_bytes },
    );
}

const key_path_max_len = key_prefix.len + 64 + 1 + 20;

fn keyPathBuf(action_digest: cas.Digest, out: *[key_path_max_len]u8) []const u8 {
    var hash: [64]u8 = undefined;
    return std.fmt.bufPrint(out, "{s}{s}-{d}", .{ key_prefix, action_digest.formatHex(&hash), action_digest.size_bytes }) catch unreachable;
}

/// Every CAS digest `result` names directly: output files, stdout, stderr,
/// and output directory trees and root directories. Malformed digests are
/// skipped.
pub fn appendNamedDigests(allocator: std.mem.Allocator, result: reapi.ActionResult, out: *std.ArrayListUnmanaged(cas.Digest)) !void {
    for (result.output_files) |file| try appendDigest(allocator, file.digest, out);
    for (result.output_directories) |directory| {
        try appendDigest(allocator, directory.tree_digest, out);
        try appendDigest(allocator, directory.root_directory_digest, out);
    }
    try appendDigest(allocator, result.stdout_digest, out);
    try appendDigest(allocator, result.stderr_digest, out);
}

fn appendDigest(allocator: std.mem.Allocator, value: ?reapi.Digest, out: *std.ArrayListUnmanaged(cas.Digest)) !void {
    const digest = cas.Digest.fromReapi(value orelse return) catch return;
    try out.append(allocator, digest);
}

/// The file digests of an encoded `Tree` (root = 1, children = 2).
fn appendTreeFileDigests(allocator: std.mem.Allocator, bytes: []const u8, out: *std.ArrayListUnmanaged(cas.Digest)) !void {
    var reader = protobuf.Reader.init(bytes);
    while (try reader.next()) |tag| {
        if (tag.field_number != 1 and tag.field_number != 2) {
            try reader.skipField(tag.wire_type);
            continue;
        }
        var nested = try reader.readMessage();
        var directory = try reapi.Directory.decodeOwned(allocator, &nested);
        defer directory.deinit(allocator);
        for (directory.files) |file| try appendDigest(allocator, file.digest, out);
    }
}

test "Store persists ActionResult by action digest" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const action_digest = cas.Digest.fromBytes("action");
    const stdout_digest = cas.Digest.fromBytes("stdout");
    var stdout_hash: [64]u8 = undefined;

    const store = Store.init(tmp.dir);
    try store.put(std.testing.io, std.testing.allocator, action_digest, .{
        .exit_code = 3,
        .stdout_digest = stdout_digest.toReapi(&stdout_hash),
    });

    var entry = try store.get(std.testing.io, std.testing.allocator, action_digest);
    defer entry.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(i32, 3), entry.result.exit_code);
    try std.testing.expect(entry.result.stdout_digest.?.eql(stdout_digest.toReapi(&stdout_hash)));
}

test "Store.get treats an entry that does not decode as a miss" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = Store.init(tmp.dir);
    const action_digest = cas.Digest.fromBytes("torn action");
    // What a VM stopped before the guest flushed leaves behind: the entry's
    // size made it to disk, its data blocks did not.
    try store.putEncoded(std.testing.io, std.testing.allocator, action_digest, &([_]u8{0} ** 64));
    try std.testing.expectError(error.FileNotFound, store.get(std.testing.io, std.testing.allocator, action_digest));

    // A later result replaces it.
    try store.put(std.testing.io, std.testing.allocator, action_digest, .{ .exit_code = 0 });
    var entry = try store.get(std.testing.io, std.testing.allocator, action_digest);
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(i32, 0), entry.result.exit_code);
}

test "Store.putEncoded keeps the bytes it was given" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = Store.init(tmp.dir);
    const action_digest = cas.Digest.fromBytes("relayed action");
    // Unknown field 99 followed by exit_code = 7.
    const raw = [_]u8{ 0x98, 0x06, 0x01, 0x20, 0x07 };
    try store.putEncoded(std.testing.io, std.testing.allocator, action_digest, &raw);

    var entry = try store.get(std.testing.io, std.testing.allocator, action_digest);
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &raw, entry.bytes);
    try std.testing.expectEqual(@as(i32, 7), entry.result.exit_code);
}

const LookupTest = struct {
    tmp: std.testing.TmpDir,
    blobs: cas.Store,
    store: Store,

    fn init(self: *LookupTest) !void {
        self.tmp = std.testing.tmpDir(.{});
        self.blobs = cas.Store.init(self.tmp.dir);
        try self.blobs.ensureLayout(std.testing.io);
        self.store = Store.init(self.tmp.dir);
        self.store.blobs = self.blobs;
    }

    fn deinit(self: *LookupTest) void {
        self.tmp.cleanup();
    }

    fn evict(self: *LookupTest, digest: cas.Digest) !void {
        var path_buffer: [cas.blob_path_len]u8 = undefined;
        try self.tmp.dir.deleteFile(std.testing.io, cas.blobSubPath(digest, &path_buffer));
    }

    fn present(self: *LookupTest, action_digest: cas.Digest) bool {
        var entry = self.store.get(std.testing.io, std.testing.allocator, action_digest) catch return false;
        entry.deinit(std.testing.allocator);
        return true;
    }

    fn lookupHit(self: *LookupTest, action_digest: cas.Digest, remote: ?Store.RemoteCheck) !bool {
        var entry = try self.store.lookup(std.testing.io, std.testing.allocator, action_digest, remote) orelse return false;
        entry.deinit(std.testing.allocator);
        return true;
    }
};

/// A remote that reports `missing` as absent, or fails when `fail` is set.
const FakeRemote = struct {
    missing: ?cas.Digest = null,
    fail: bool = false,
    calls: usize = 0,

    fn check(self: *FakeRemote) Store.RemoteCheck {
        return .{ .ctx = self, .find_missing = findMissing };
    }

    fn findMissing(ctx: *const anyopaque, _: std.Io, _: std.mem.Allocator, digests: []const cas.Digest, missing_out: []bool) anyerror!void {
        const self: *FakeRemote = @ptrCast(@alignCast(@constCast(ctx)));
        self.calls += 1;
        if (self.fail) return error.UpstreamUnavailable;
        for (digests, missing_out) |digest, *out| out.* = if (self.missing) |gone| gone.eql(digest) else false;
    }
};

test "Store.lookup serves an entry only while every blob it names is present, and drops it otherwise" {
    var t: LookupTest = undefined;
    try t.init();
    defer t.deinit();
    const io = std.testing.io;

    const output = try t.blobs.putBytes(io, "output file");
    const stdout = try t.blobs.putBytes(io, "stdout");
    const action_digest = cas.Digest.fromBytes("action naming two blobs");
    var hashes: [2][64]u8 = undefined;
    try t.store.put(io, std.testing.allocator, action_digest, .{
        .output_files = &.{.{ .path = "out", .digest = output.toReapi(&hashes[0]) }},
        .stdout_digest = stdout.toReapi(&hashes[1]),
    });
    try std.testing.expect(try t.lookupHit(action_digest, null));

    try t.evict(stdout);
    try std.testing.expect(!try t.lookupHit(action_digest, null));
    // Dropped, so a later lookup is a plain miss.
    try std.testing.expect(!t.present(action_digest));
    try std.testing.expect(!try t.lookupHit(action_digest, null));

    // Without a CAS to check against, lookup is get.
    const unchecked = Store.init(t.tmp.dir);
    try unchecked.put(io, std.testing.allocator, action_digest, .{ .stdout_digest = stdout.toReapi(&hashes[1]) });
    var entry = (try unchecked.lookup(io, std.testing.allocator, action_digest, null)).?;
    entry.deinit(std.testing.allocator);
}

test "Store.lookup checks the files of an output directory's Tree" {
    var t: LookupTest = undefined;
    try t.init();
    defer t.deinit();
    const io = std.testing.io;

    const inner = try t.blobs.putBytes(io, "file inside an output directory");
    var hashes: [3][64]u8 = undefined;
    const tree_bytes = try reapi.encodeAlloc(std.testing.allocator, reapi.Tree{
        .root = .{ .files = &.{.{ .name = "f", .digest = inner.toReapi(&hashes[0]) }} },
    });
    defer std.testing.allocator.free(tree_bytes);
    const tree = try t.blobs.putBytes(io, tree_bytes);
    const action_digest = cas.Digest.fromBytes("action with an output directory");
    try t.store.put(io, std.testing.allocator, action_digest, .{
        .output_directories = &.{.{ .path = "dir", .tree_digest = tree.toReapi(&hashes[1]) }},
    });
    try std.testing.expect(try t.lookupHit(action_digest, null));
    try t.evict(inner);
    try std.testing.expect(!try t.lookupHit(action_digest, null));
    try std.testing.expect(!t.present(action_digest));
}

test "Store.lookup asks the remote about locally missing blobs, and keeps entries it cannot decide" {
    var t: LookupTest = undefined;
    try t.init();
    defer t.deinit();
    const io = std.testing.io;
    t.store.may_reference_upstream = true;

    const local = try t.blobs.putBytes(io, "local output");
    const upstream_only = cas.Digest.fromBytes("an output only the upstream holds");
    const action_digest = cas.Digest.fromBytes("upstream hit recorded locally");
    var hashes: [2][64]u8 = undefined;
    try t.store.put(io, std.testing.allocator, action_digest, .{
        .output_files = &.{
            .{ .path = "a", .digest = local.toReapi(&hashes[0]) },
            .{ .path = "b", .digest = upstream_only.toReapi(&hashes[1]) },
        },
    });

    // No remote to ask: a miss, but the entry may still be good.
    try std.testing.expect(!try t.lookupHit(action_digest, null));
    try std.testing.expect(t.present(action_digest));
    // The remote is unreachable: the same.
    var failing: FakeRemote = .{ .fail = true };
    try std.testing.expect(!try t.lookupHit(action_digest, failing.check()));
    try std.testing.expect(t.present(action_digest));
    // The remote holds it: served.
    var holding: FakeRemote = .{};
    try std.testing.expect(try t.lookupHit(action_digest, holding.check()));
    try std.testing.expectEqual(@as(usize, 1), holding.calls);
    // The remote lacks it too: dropped.
    var lacking: FakeRemote = .{ .missing = upstream_only };
    try std.testing.expect(!try t.lookupHit(action_digest, lacking.check()));
    try std.testing.expect(!t.present(action_digest));

    // Everything local: the remote is not asked.
    const all_local = cas.Digest.fromBytes("all outputs local");
    try t.store.put(io, std.testing.allocator, all_local, .{ .stdout_digest = local.toReapi(&hashes[0]) });
    var unused: FakeRemote = .{ .fail = true };
    try std.testing.expect(try t.lookupHit(all_local, unused.check()));
    try std.testing.expectEqual(@as(usize, 0), unused.calls);
}

test "Store replaces ActionResult through a complete temporary sibling" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = Store.init(tmp.dir);
    const action_digest = cas.Digest.fromBytes("atomically replaced action result");
    try store.put(std.testing.io, std.testing.allocator, action_digest, .{ .exit_code = 1 });
    const path = try keyPath(std.testing.allocator, action_digest);
    defer std.testing.allocator.free(path);
    const before = try tmp.dir.statFile(std.testing.io, path, .{});

    try store.put(std.testing.io, std.testing.allocator, action_digest, .{ .exit_code = 2 });
    const after = try tmp.dir.statFile(std.testing.io, path, .{});
    try std.testing.expect(before.inode != after.inode);

    var result = try store.get(std.testing.io, std.testing.allocator, action_digest);
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(i32, 2), result.result.exit_code);

    var directory = try tmp.dir.openDir(std.testing.io, "sha256", .{ .iterate = true });
    defer directory.close(std.testing.io);
    var iterator = directory.iterate();
    var count: usize = 0;
    while (try iterator.next(std.testing.io)) |entry| {
        try std.testing.expect(std.mem.indexOf(u8, entry.name, ".tmp-") == null);
        count += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), count);
}

test "Store rejects symlink and directory ActionCache entries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = Store.init(tmp.dir);
    try store.ensureLayout(std.testing.io);
    const action_digest = cas.Digest.fromBytes("invalid cached action result");
    const path = try keyPath(std.testing.allocator, action_digest);
    defer std.testing.allocator.free(path);

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "outside",
        .data = &.{ 0x20, 0x01 },
    });
    try tmp.dir.symLink(std.testing.io, "../outside", path, .{});
    try std.testing.expectError(
        error.FailedPrecondition,
        store.get(std.testing.io, std.testing.allocator, action_digest),
    );
    try tmp.dir.deleteFile(std.testing.io, path);

    try tmp.dir.createDirPath(std.testing.io, path);
    try std.testing.expectError(
        error.FailedPrecondition,
        store.get(std.testing.io, std.testing.allocator, action_digest),
    );
}

test "Store reads valid ActionResult larger than one mebibyte" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const output_files = try std.testing.allocator.alloc(reapi.OutputFile, 20_000);
    defer std.testing.allocator.free(output_files);
    const output_path = "generated/deeply/nested/output/file/whose/metadata/exceeds/the/previous/cache/limit.txt";
    for (output_files) |*file| file.* = .{ .path = output_path };

    const result: reapi.ActionResult = .{ .output_files = output_files };
    try std.testing.expect(result.encodedLen() > 1024 * 1024);

    const store = Store.init(tmp.dir);
    const action_digest = cas.Digest.fromBytes("large action result");
    try store.put(std.testing.io, std.testing.allocator, action_digest, result);

    var entry = try store.get(std.testing.io, std.testing.allocator, action_digest);
    defer entry.deinit(std.testing.allocator);
    try std.testing.expectEqual(output_files.len, entry.result.output_files.len);
    try std.testing.expectEqualStrings(output_path, entry.result.output_files[0].path);
    try std.testing.expectEqualStrings(output_path, entry.result.output_files[output_files.len - 1].path);
}

test "Store accepts an ActionResult whose encoded size equals its read limit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = Store.init(tmp.dir);
    const action_digest = cas.Digest.fromBytes("exact action result size");
    try store.put(std.testing.io, std.testing.allocator, action_digest, .{ .exit_code = 7 });

    const path = try keyPath(std.testing.allocator, action_digest);
    defer std.testing.allocator.free(path);
    const stat = try tmp.dir.statFile(std.testing.io, path, .{});
    const exact_size: usize = @intCast(stat.size);
    const bytes = try store.readActionResultBytes(
        std.testing.io,
        std.testing.allocator,
        path,
        exact_size,
    );
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqual(exact_size, bytes.len);
    try std.testing.expectError(
        error.ActionResultTooLarge,
        store.readActionResultBytes(
            std.testing.io,
            std.testing.allocator,
            path,
            exact_size - 1,
        ),
    );
}

test "Store rejects oversized ActionResult before allocating encoded bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var repeated_path: [4096]u8 = undefined;
    @memset(&repeated_path, 'x');
    const output_count = max_action_result_bytes / repeated_path.len + 1;
    const output_files = try std.testing.allocator.alloc(reapi.OutputFile, output_count);
    defer std.testing.allocator.free(output_files);
    for (output_files) |*file| file.* = .{ .path = &repeated_path };

    const result: reapi.ActionResult = .{ .output_files = output_files };
    try std.testing.expect(result.encodedLen() > max_action_result_bytes);

    var empty_storage: [0]u8 = .{};
    var fixed_allocator = std.heap.FixedBufferAllocator.init(&empty_storage);
    const store = Store.init(tmp.dir);
    try std.testing.expectError(
        error.ActionResultTooLarge,
        store.put(
            std.testing.io,
            fixed_allocator.allocator(),
            cas.Digest.fromBytes("oversized action result"),
            result,
        ),
    );
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(std.testing.io, "sha256", .{}));
}

test "Store rejects oversized cached ActionResult before allocating contents" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = Store.init(tmp.dir);
    try store.ensureLayout(std.testing.io);
    const action_digest = cas.Digest.fromBytes("oversized cached action result");
    const path = try keyPath(std.testing.allocator, action_digest);
    defer std.testing.allocator.free(path);
    var file = try tmp.dir.createFile(std.testing.io, path, .{});
    defer file.close(std.testing.io);
    try file.setLength(std.testing.io, max_action_result_bytes + 1);

    var empty_storage: [0]u8 = .{};
    var fixed_allocator = std.heap.FixedBufferAllocator.init(&empty_storage);
    try std.testing.expectError(
        error.ActionResultTooLarge,
        store.readActionResultBytes(
            std.testing.io,
            fixed_allocator.allocator(),
            path,
            max_action_result_bytes,
        ),
    );
}
