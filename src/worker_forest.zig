//! Execroot-style symlink forest for multiplex workers.
//!
//! A multiplex worker serves several requests at once from one working
//! directory, exactly like Bazel's own local multiplex workers run in the
//! shared execroot. Overlay-based unions of per-request actiondfs trees turned
//! out to be unsafe (overlayfs forbids sharing an upper between mounts and
//! misreads its own xattrs when an upper is reused as a lower), so the forest
//! is the plain thing Bazel itself does: a writable directory tree where every
//! input file is a symlink to its CAS blob, directories are real, and tools
//! write their outputs in place. The forest is the superset of every request's
//! tree; a request only adds or re-points entries. Synced `Directory` digests
//! are remembered per path, so unchanged subtrees (the JDK, the compiler jars)
//! cost nothing after the first request.
//!
//! Paths are consistent within one build, but not across builds sharing a
//! daemon: two worktrees at different commits can carry different bytes at
//! the same path, and the same action from two worktrees declares the same
//! outputs. Every in-flight request therefore holds a `Claim` (its input root
//! and declared outputs), and `admit` refuses a request that would change an
//! entry an in-flight request reads, touch a path one writes, or write a path
//! one reads or writes. The check is cheap because of an invariant it keeps:
//! while a claim is held, every path of its input tree is present in the forest
//! with its content, so another request can only hurt it where its own sync
//! changes an existing entry, which within one build almost never happens.
const builtin = @import("builtin");
const std = @import("std");
const cas = @import("cas.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");

pub const max_depth = 128;

pub const Stats = struct {
    directories_synced: u64 = 0,
    directories_skipped: u64 = 0,
    links_written: u64 = 0,
    /// Requests refused because they disagreed with an in-flight request.
    conflicts: u64 = 0,
};

/// What one in-flight request depends on: every path of `root` stays as it
/// was synced, and nobody else touches `outputs`, until `Forest.release`.
pub const Claim = struct {
    root: cas.Digest,
    outputs: [][]u8,

    fn destroy(self: *Claim, allocator: std.mem.Allocator) void {
        for (self.outputs) |output| allocator.free(output);
        allocator.free(self.outputs);
        allocator.destroy(self);
    }
};

pub const Forest = struct {
    /// The forest root (the worker's `/workspace`).
    dir: std.Io.Dir,
    /// Absolute prefix under which `blobs/sha256/...` is reachable both from
    /// the guest and from inside the worker's chroot.
    blob_link_root: []const u8,
    sandbox_uid: u32,
    sandbox_gid: u32,
    mutex: std.Io.Mutex = .init,
    /// Forest path -> digest of the Directory last synced there. Keyed by path,
    /// not digest alone: the same Directory appears at several paths (the
    /// compiler's lib/ is also inside the tool's runfiles), and each one needs
    /// its own links. An entry means every entry of that Directory is present
    /// at that path, so anything that changes or deletes an entry below a
    /// remembered path forgets the path (`forget`).
    synced: std.StringHashMapUnmanaged([32]u8) = .empty,
    /// In-flight requests (see `admit`).
    claims: std.ArrayListUnmanaged(*Claim) = .empty,
    stats: Stats = .{},

    pub fn deinit(self: *Forest, allocator: std.mem.Allocator) void {
        var it = self.synced.keyIterator();
        while (it.next()) |key| allocator.free(key.*);
        self.synced.deinit(allocator);
        // Claims of failed requests stay until the (retired) worker goes.
        for (self.claims.items) |claim| claim.destroy(allocator);
        self.claims.deinit(allocator);
        self.* = undefined;
    }

    /// Admits one request: makes every entry of `root_digest` present, clears
    /// the declared `outputs`, and records a claim the caller must `release`
    /// once the outputs are collected. Fails with `error.ForestConflict` when
    /// the request disagrees with an in-flight one on an input path both read,
    /// or either one's outputs overlap the other's inputs or outputs; nothing
    /// an in-flight request depends on has been changed then, and the caller
    /// should try another worker. Check and sync run under one lock, so no
    /// request can slip in between them.
    pub fn admit(
        self: *Forest,
        io: std.Io,
        allocator: std.mem.Allocator,
        store: cas.Store,
        root_digest: cas.Digest,
        outputs: []const []const u8,
        cancellation: ?*const std.atomic.Value(bool),
    ) !*Claim {
        for (outputs) |output| try validatePath(output);
        const owned_outputs = try allocator.alloc([]u8, outputs.len);
        var owned_count: usize = 0;
        errdefer {
            for (owned_outputs[0..owned_count]) |output| allocator.free(output);
            allocator.free(owned_outputs);
        }
        for (outputs) |output| {
            owned_outputs[owned_count] = try allocator.dupe(u8, output);
            owned_count += 1;
        }
        const claim = try allocator.create(Claim);
        errdefer allocator.destroy(claim);
        claim.* = .{ .root = root_digest, .outputs = owned_outputs };

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        errdefer |err| if (err == error.ForestConflict) {
            self.stats.conflicts += 1;
        };
        try self.claims.ensureUnusedCapacity(allocator, 1);
        try self.checkOutputs(io, allocator, store, outputs);
        try self.syncDirectory(io, allocator, store, root_digest, "", cancellation, 0);
        // A stale file from an earlier action with the same path must not be
        // collected if the tool fails to write it.
        for (outputs) |output| self.deletePath(io, allocator, output);
        self.claims.appendAssumeCapacity(claim);
        return claim;
    }

    /// Ends a request admitted by `admit`: removes its outputs (already
    /// collected) so a later action with the same path starts clean, and
    /// drops the claim. Call it only once the tool can no longer write them;
    /// a failed request's worker is retired instead and keeps its claim.
    pub fn release(self: *Forest, io: std.Io, allocator: std.mem.Allocator, claim: *Claim) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        for (claim.outputs) |output| self.deletePath(io, allocator, output);
        for (self.claims.items, 0..) |candidate, index| {
            if (candidate != claim) continue;
            _ = self.claims.swapRemove(index);
            break;
        }
        claim.destroy(allocator);
    }

    /// A new request's outputs must not overlap an in-flight request's
    /// outputs, nor any path of its input tree. In-flight inputs are all present
    /// in the forest, so an output path that does not exist is nobody's input
    /// and the trees need not be read (the common case).
    fn checkOutputs(self: *Forest, io: std.Io, allocator: std.mem.Allocator, store: cas.Store, outputs: []const []const u8) !void {
        if (self.claims.items.len == 0) return;
        for (outputs) |output| {
            for (self.claims.items) |claim| {
                for (claim.outputs) |other| {
                    if (pathsOverlap(output, other)) return error.ForestConflict;
                }
            }
            if (self.dir.statFile(io, output, .{ .follow_symlinks = false })) |_| {} else |err| switch (err) {
                error.FileNotFound => continue,
                else => {},
            }
            for (self.claims.items) |claim| {
                if (try treeContains(io, allocator, store, claim.root, output)) return error.ForestConflict;
            }
        }
    }

    /// `path` is about to be created, kept or replaced by a sync: it must not
    /// be, or lie under, an in-flight request's output.
    fn checkTouch(self: *const Forest, path: []const u8) !void {
        for (self.claims.items) |claim| {
            for (claim.outputs) |output| {
                if (std.mem.eql(u8, path, output) or isUnder(path, output)) return error.ForestConflict;
            }
        }
    }

    /// An existing entry at `path` is about to be replaced or re-pointed: no
    /// in-flight request may read it or write below it.
    fn checkModify(self: *Forest, io: std.Io, allocator: std.mem.Allocator, store: cas.Store, path: []const u8) !void {
        for (self.claims.items) |claim| {
            for (claim.outputs) |output| {
                if (isUnder(output, path)) return error.ForestConflict;
            }
            if (try treeContains(io, allocator, store, claim.root, path)) return error.ForestConflict;
        }
    }

    /// Whether any in-flight output lies at, above or below `relative`; when
    /// none does, entries of that directory need no per-entry output check.
    fn outputsNear(self: *const Forest, relative: []const u8) bool {
        for (self.claims.items) |claim| {
            for (claim.outputs) |output| {
                if (relative.len == 0 or pathsOverlap(relative, output)) return true;
            }
        }
        return false;
    }

    fn syncDirectory(
        self: *Forest,
        io: std.Io,
        allocator: std.mem.Allocator,
        store: cas.Store,
        digest: cas.Digest,
        relative: []const u8,
        cancellation: ?*const std.atomic.Value(bool),
        depth: usize,
    ) !void {
        if (depth > max_depth) return error.InputTreeTooDeep;
        if (self.synced.get(relative)) |synced_hash| {
            if (std.mem.eql(u8, &synced_hash, &digest.hash)) {
                self.stats.directories_skipped += 1;
                return;
            }
        }
        if (cancellation) |value| {
            if (value.load(.acquire)) return error.ExecutionCancelled;
        }
        const bytes = store.readAlloc(io, allocator, digest) catch |err| switch (err) {
            error.FileNotFound => return error.MissingInputDirectoryBlob,
            else => return err,
        };
        defer allocator.free(bytes);
        var reader = protobuf.Reader.init(bytes);
        var directory = try reapi.Directory.decodeOwned(allocator, &reader);
        defer directory.deinit(allocator);
        const check_touch = self.outputsNear(relative);
        const guard: Guard = .{ .io = io, .allocator = allocator, .store = store, .check_touch = check_touch };

        for (directory.files) |file| {
            try validateEntryName(file.name);
            const path = try joinPath(allocator, relative, file.name);
            defer allocator.free(path);
            const file_digest = try cas.Digest.fromReapi(file.digest orelse return error.MissingFileDigest);
            var blob_buffer: [cas.blob_path_len]u8 = undefined;
            const blob = cas.blobSubPath(file_digest, &blob_buffer);
            var target_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
            const target = try std.fmt.bufPrint(&target_buffer, "{s}/{s}", .{ self.blob_link_root, blob });
            try self.ensureSymlink(guard, path, target);
        }
        for (directory.symlinks) |symlink| {
            try validateEntryName(symlink.name);
            const path = try joinPath(allocator, relative, symlink.name);
            defer allocator.free(path);
            try self.ensureSymlink(guard, path, symlink.target);
        }
        for (directory.directories) |child| {
            try validateEntryName(child.name);
            const path = try joinPath(allocator, relative, child.name);
            defer allocator.free(path);
            try self.ensureDirectory(guard, path);
            const child_digest = try cas.Digest.fromReapi(child.digest orelse return error.MissingDirectoryDigest);
            try self.syncDirectory(io, allocator, store, child_digest, path, cancellation, depth + 1);
        }
        if (self.synced.getPtr(relative)) |synced_hash| {
            synced_hash.* = digest.hash;
        } else {
            const key = try allocator.dupe(u8, relative);
            errdefer allocator.free(key);
            try self.synced.put(allocator, key, digest.hash);
        }
        self.stats.directories_synced += 1;
    }

    const Guard = struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        store: cas.Store,
        check_touch: bool,
    };

    /// Creates `path` as a directory the sandbox uid can write into, replacing
    /// a stale file or symlink of the same name from an earlier tree shape.
    fn ensureDirectory(self: *Forest, guard: Guard, path: []const u8) !void {
        const io = guard.io;
        if (guard.check_touch) try self.checkTouch(path);
        self.dir.createDir(io, path, .default_dir) catch |err| switch (err) {
            error.PathAlreadyExists => {
                const stat = try self.dir.statFile(io, path, .{ .follow_symlinks = false });
                if (stat.kind == .directory) return;
                try self.checkModify(io, guard.allocator, guard.store, path);
                self.forget(guard.allocator, path, false);
                try self.dir.deleteFile(io, path);
                try self.dir.createDir(io, path, .default_dir);
            },
            else => return err,
        };
        self.chown(path);
    }

    fn ensureSymlink(self: *Forest, guard: Guard, path: []const u8, target: []const u8) !void {
        const io = guard.io;
        if (guard.check_touch) try self.checkTouch(path);
        var link_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
        if (self.dir.readLink(io, path, &link_buffer)) |len| {
            if (std.mem.eql(u8, link_buffer[0..len], target)) return;
            try self.checkModify(io, guard.allocator, guard.store, path);
            self.forget(guard.allocator, path, false);
            try self.dir.deleteFile(io, path);
        } else |err| switch (err) {
            error.FileNotFound => {},
            // A regular file or directory left behind by an earlier tree.
            else => {
                try self.checkModify(io, guard.allocator, guard.store, path);
                self.forget(guard.allocator, path, true);
                self.dir.deleteTree(io, path) catch {};
            },
        }
        try self.dir.symLink(io, target, path, .{});
        self.stats.links_written += 1;
    }

    /// Deletes whatever is at `path` (a declared output), forgetting the
    /// remembered digests it invalidates.
    fn deletePath(self: *Forest, io: std.Io, allocator: std.mem.Allocator, path: []const u8) void {
        const stat = self.dir.statFile(io, path, .{ .follow_symlinks = false }) catch return;
        self.forget(allocator, path, stat.kind == .directory);
        self.dir.deleteTree(io, path) catch {};
    }

    /// `path` is about to change: its ancestors (and, for a directory, its
    /// descendants) no longer hold exactly the Directory remembered for them,
    /// so the next sync of those paths must walk them again instead of
    /// skipping an entry that is gone.
    fn forget(self: *Forest, allocator: std.mem.Allocator, path: []const u8, descendants: bool) void {
        self.forgetOne(allocator, "");
        var end: usize = 0;
        while (std.mem.indexOfScalarPos(u8, path, end, '/')) |slash| : (end = slash + 1) {
            self.forgetOne(allocator, path[0..slash]);
        }
        self.forgetOne(allocator, path);
        if (!descendants) return;
        var below: std.ArrayListUnmanaged([]const u8) = .empty;
        defer below.deinit(allocator);
        var it = self.synced.keyIterator();
        while (it.next()) |key| {
            if (!isUnder(key.*, path)) continue;
            below.append(allocator, key.*) catch return self.forgetAll(allocator);
        }
        for (below.items) |key| self.forgetOne(allocator, key);
    }

    /// Always correct, only slower: the next sync walks every directory.
    fn forgetAll(self: *Forest, allocator: std.mem.Allocator) void {
        var it = self.synced.keyIterator();
        while (it.next()) |key| allocator.free(key.*);
        self.synced.clearRetainingCapacity();
    }

    fn forgetOne(self: *Forest, allocator: std.mem.Allocator, path: []const u8) void {
        const removed = self.synced.fetchRemove(path) orelse return;
        allocator.free(removed.key);
    }

    fn chown(self: *Forest, path: []const u8) void {
        if (comptime builtin.os.tag != .linux) return;
        var path_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const path_z = std.fmt.bufPrintZ(&path_buffer, "{s}", .{path}) catch return;
        _ = std.os.linux.fchownat(self.dir.handle, path_z.ptr, self.sandbox_uid, self.sandbox_gid, 0);
    }
};

fn joinPath(allocator: std.mem.Allocator, relative: []const u8, name: []const u8) ![]u8 {
    if (relative.len == 0) return try allocator.dupe(u8, name);
    return try std.fmt.allocPrint(allocator, "{s}/{s}", .{ relative, name });
}

/// `child` lies strictly below `parent`.
fn isUnder(child: []const u8, parent: []const u8) bool {
    if (parent.len == 0) return child.len != 0;
    return child.len > parent.len and std.mem.startsWith(u8, child, parent) and child[parent.len] == '/';
}

fn pathsOverlap(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b) or isUnder(a, b) or isUnder(b, a);
}

fn validatePath(path: []const u8) !void {
    if (path.len == 0 or path[0] == '/' or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidOutputPath;
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |component| {
        if (component.len == 0 or std.mem.eql(u8, component, ".") or std.mem.eql(u8, component, "..")) return error.InvalidOutputPath;
    }
}

/// Whether the input tree under `root` has an entry at `path`, or a file or
/// symlink at one of its prefixes (which the forest cannot change without
/// disturbing that tree either).
fn treeContains(io: std.Io, allocator: std.mem.Allocator, store: cas.Store, root: cas.Digest, path: []const u8) !bool {
    var digest = root;
    var rest = path;
    var depth: usize = 0;
    while (depth <= max_depth) : (depth += 1) {
        const slash = std.mem.indexOfScalar(u8, rest, '/');
        const name = if (slash) |index| rest[0..index] else rest;
        const bytes = store.readAlloc(io, allocator, digest) catch |err| switch (err) {
            error.FileNotFound => return error.MissingInputDirectoryBlob,
            else => return err,
        };
        defer allocator.free(bytes);
        var reader = protobuf.Reader.init(bytes);
        var directory = try reapi.Directory.decodeOwned(allocator, &reader);
        defer directory.deinit(allocator);
        for (directory.files) |file| {
            if (std.mem.eql(u8, file.name, name)) return true;
        }
        for (directory.symlinks) |symlink| {
            if (std.mem.eql(u8, symlink.name, name)) return true;
        }
        const child = for (directory.directories) |child| {
            if (std.mem.eql(u8, child.name, name)) break child;
        } else return false;
        const index = slash orelse return true;
        digest = try cas.Digest.fromReapi(child.digest orelse return error.MissingDirectoryDigest);
        rest = rest[index + 1 ..];
    }
    return error.InputTreeTooDeep;
}

fn validateEntryName(name: []const u8) !void {
    if (name.len == 0 or
        std.mem.indexOfScalar(u8, name, '/') != null or
        std.mem.indexOfScalar(u8, name, 0) != null or
        std.mem.eql(u8, name, ".") or
        std.mem.eql(u8, name, ".."))
    {
        return error.InvalidDirectoryEntryName;
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn putDirectory(store: cas.Store, directory: reapi.Directory) !cas.Digest {
    const bytes = try reapi.encodeAlloc(std.testing.allocator, directory);
    defer std.testing.allocator.free(bytes);
    return try store.putBytes(std.testing.io, bytes);
}

test "Forest.sync mirrors files as CAS symlinks, directories as real directories, and skips synced subtrees" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var cas_dir = try tmp.dir.createDirPathOpen(std.testing.io, "cas", .{});
    defer cas_dir.close(std.testing.io);
    const store = cas.Store.init(cas_dir);
    try store.ensureLayout(std.testing.io);
    try tmp.dir.createDirPath(std.testing.io, "workspace");
    var workspace = try tmp.dir.openDir(std.testing.io, "workspace", .{ .iterate = true });
    defer workspace.close(std.testing.io);

    const jar = try store.putBytes(std.testing.io, "jar bytes");
    const source = try store.putBytes(std.testing.io, "fun main() {}");
    var jar_hash: [64]u8 = undefined;
    var source_hash: [64]u8 = undefined;
    const lib = try putDirectory(store, .{ .files = &.{.{ .name = "kotlin-stdlib.jar", .digest = jar.toReapi(&jar_hash) }} });
    var lib_hash: [64]u8 = undefined;
    const external = try putDirectory(store, .{ .directories = &.{.{ .name = "lib", .digest = lib.toReapi(&lib_hash) }} });
    var external_hash: [64]u8 = undefined;
    const src = try putDirectory(store, .{
        .files = &.{.{ .name = "Main.kt", .digest = source.toReapi(&source_hash) }},
        .symlinks = &.{.{ .name = "link.kt", .target = "Main.kt" }},
    });
    var src_hash: [64]u8 = undefined;
    const root = try putDirectory(store, .{ .directories = &.{
        .{ .name = "external", .digest = external.toReapi(&external_hash) },
        .{ .name = "src", .digest = src.toReapi(&src_hash) },
    } });

    var forest = Forest{ .dir = workspace, .blob_link_root = "/cas", .sandbox_uid = 65534, .sandbox_gid = 65534 };
    defer forest.deinit(std.testing.allocator);
    try syncOnce(&forest, store,root, null);

    var link_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var blob_buffer: [cas.blob_path_len]u8 = undefined;
    var expected_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try workspace.readLink(std.testing.io, "external/lib/kotlin-stdlib.jar", &link_buffer);
    try std.testing.expectEqualStrings(
        try std.fmt.bufPrint(&expected_buffer, "/cas/{s}", .{cas.blobSubPath(jar, &blob_buffer)}),
        link_buffer[0..len],
    );
    const symlink_len = try workspace.readLink(std.testing.io, "src/link.kt", &link_buffer);
    try std.testing.expectEqualStrings("Main.kt", link_buffer[0..symlink_len]);
    try std.testing.expectEqual(std.Io.File.Kind.directory, (try workspace.statFile(std.testing.io, "src", .{ .follow_symlinks = false })).kind);
    try std.testing.expectEqual(@as(u64, 4), forest.stats.directories_synced);
    try std.testing.expectEqual(@as(u64, 3), forest.stats.links_written);

    // A second request with the same external/ subtree and a changed source:
    // external/ is skipped by digest, the source link is re-pointed, and a
    // file that became a directory is replaced.
    const source2 = try store.putBytes(std.testing.io, "fun main() { println() }");
    var source2_hash: [64]u8 = undefined;
    const main_dir = try putDirectory(store, .{});
    var main_dir_hash: [64]u8 = undefined;
    const src2 = try putDirectory(store, .{
        .files = &.{.{ .name = "Other.kt", .digest = source2.toReapi(&source2_hash) }},
        .directories = &.{.{ .name = "link.kt", .digest = main_dir.toReapi(&main_dir_hash) }},
    });
    var src2_hash: [64]u8 = undefined;
    const root2 = try putDirectory(store, .{ .directories = &.{
        .{ .name = "external", .digest = external.toReapi(&external_hash) },
        .{ .name = "src", .digest = src2.toReapi(&src2_hash) },
    } });
    try syncOnce(&forest, store,root2, null);
    try std.testing.expectEqual(@as(u64, 1), forest.stats.directories_skipped);
    try std.testing.expectEqual(std.Io.File.Kind.directory, (try workspace.statFile(std.testing.io, "src/link.kt", .{ .follow_symlinks = false })).kind);
    _ = try workspace.readLink(std.testing.io, "src/Other.kt", &link_buffer);
    // The superset keeps earlier entries, like Bazel's execroot does.
    _ = try workspace.readLink(std.testing.io, "src/Main.kt", &link_buffer);

    // Re-syncing an already synced root is a no-op.
    try syncOnce(&forest, store,root2, null);
    try std.testing.expectEqual(@as(u64, 2), forest.stats.directories_skipped);
}

test "Forest.sync links the same Directory digest at every path it appears" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var cas_dir = try tmp.dir.createDirPathOpen(std.testing.io, "cas", .{});
    defer cas_dir.close(std.testing.io);
    const store = cas.Store.init(cas_dir);
    try store.ensureLayout(std.testing.io);
    try tmp.dir.createDirPath(std.testing.io, "workspace");
    var workspace = try tmp.dir.openDir(std.testing.io, "workspace", .{ .iterate = true });
    defer workspace.close(std.testing.io);

    const jar = try store.putBytes(std.testing.io, "compiler");
    var jar_hash: [64]u8 = undefined;
    const lib = try putDirectory(store, .{ .files = &.{.{ .name = "kotlin-compiler.jar", .digest = jar.toReapi(&jar_hash) }} });
    var lib_hash: [64]u8 = undefined;
    // The compiler's lib/ appears under external/ and again inside the tool's runfiles.
    const root = try putDirectory(store, .{ .directories = &.{
        .{ .name = "external", .digest = lib.toReapi(&lib_hash) },
        .{ .name = "runfiles", .digest = lib.toReapi(&lib_hash) },
    } });
    var forest = Forest{ .dir = workspace, .blob_link_root = "/cas", .sandbox_uid = 65534, .sandbox_gid = 65534 };
    defer forest.deinit(std.testing.allocator);
    try syncOnce(&forest, store,root, null);

    var link_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    _ = try workspace.readLink(std.testing.io, "external/kotlin-compiler.jar", &link_buffer);
    _ = try workspace.readLink(std.testing.io, "runfiles/kotlin-compiler.jar", &link_buffer);
    try std.testing.expectEqual(@as(u64, 0), forest.stats.directories_skipped);
    try std.testing.expectEqual(@as(u64, 2), forest.stats.links_written);
}

/// One request that runs to completion before the next: admit, no outputs, release.
fn syncOnce(forest: *Forest, store: cas.Store, root: cas.Digest, cancellation: ?*const std.atomic.Value(bool)) !void {
    const claim = try forest.admit(std.testing.io, std.testing.allocator, store, root, &.{}, cancellation);
    forest.release(std.testing.io, std.testing.allocator, claim);
}

const TestForest = struct {
    tmp: std.testing.TmpDir,
    cas_dir: std.Io.Dir,
    store: cas.Store,
    workspace: std.Io.Dir,
    forest: Forest,

    fn init(self: *TestForest) !void {
        self.tmp = std.testing.tmpDir(.{});
        errdefer self.tmp.cleanup();
        self.cas_dir = try self.tmp.dir.createDirPathOpen(std.testing.io, "cas", .{});
        self.store = cas.Store.init(self.cas_dir);
        try self.store.ensureLayout(std.testing.io);
        try self.tmp.dir.createDirPath(std.testing.io, "workspace");
        self.workspace = try self.tmp.dir.openDir(std.testing.io, "workspace", .{ .iterate = true });
        self.forest = .{ .dir = self.workspace, .blob_link_root = "/cas", .sandbox_uid = 65534, .sandbox_gid = 65534 };
    }

    fn deinit(self: *TestForest) void {
        self.forest.deinit(std.testing.allocator);
        self.workspace.close(std.testing.io);
        self.cas_dir.close(std.testing.io);
        self.tmp.cleanup();
    }

    /// A Directory holding one file `name` with `contents`.
    fn file(self: *TestForest, name: []const u8, contents: []const u8) !cas.Digest {
        const blob = try self.store.putBytes(std.testing.io, contents);
        var hash: [64]u8 = undefined;
        return putDirectory(self.store, .{ .files = &.{.{ .name = name, .digest = blob.toReapi(&hash) }} });
    }

    /// A Directory with child directories; `names` must be sorted.
    fn dirs(self: *TestForest, names: []const []const u8, children: []const cas.Digest) !cas.Digest {
        var hashes: [4][64]u8 = undefined;
        var nodes: [4]reapi.DirectoryNode = undefined;
        for (names, children, 0..) |name, child, index| nodes[index] = .{ .name = name, .digest = child.toReapi(&hashes[index]) };
        return putDirectory(self.store, .{ .directories = nodes[0..names.len] });
    }

    fn admit(self: *TestForest, root: cas.Digest, outputs: []const []const u8) !*Claim {
        return self.forest.admit(std.testing.io, std.testing.allocator, self.store, root, outputs, null);
    }

    fn release(self: *TestForest, claim: *Claim) void {
        self.forest.release(std.testing.io, std.testing.allocator, claim);
    }

    fn link(self: *TestForest, path: []const u8, buffer: []u8) ![]const u8 {
        return buffer[0..try self.workspace.readLink(std.testing.io, path, buffer)];
    }

    /// The tool writing an output in place.
    fn writeOutput(self: *TestForest, path: []const u8, contents: []const u8) !void {
        if (std.fs.path.dirname(path)) |parent| try self.workspace.createDirPath(std.testing.io, parent);
        try self.workspace.writeFile(std.testing.io, .{ .sub_path = path, .data = contents });
    }

    fn readOutput(self: *TestForest, path: []const u8, buffer: []u8) ![]const u8 {
        return self.workspace.readFile(std.testing.io, path, buffer);
    }
};

test "Forest.admit refuses a request whose input differs at a path an in-flight request reads" {
    var t: TestForest = undefined;
    try t.init();
    defer t.deinit();
    const external = try t.dirs(&.{"lib"}, &.{try t.file("stdlib.jar", "jar")});
    // Two worktrees at different commits: same path, different bytes.
    const root1 = try t.dirs(&.{ "external", "src" }, &.{ external, try t.file("Foo.kt", "worktree 1") });
    const root2 = try t.dirs(&.{ "external", "src" }, &.{ external, try t.file("Foo.kt", "worktree 2") });

    const first = try t.admit(root1, &.{"out/a.jar"});
    var before_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const before = try t.link("src/Foo.kt", &before_buffer);
    try std.testing.expectError(error.ForestConflict, t.admit(root2, &.{"out/b.jar"}));
    // The in-flight request still reads its own bytes.
    var after_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try std.testing.expectEqualStrings(before, try t.link("src/Foo.kt", &after_buffer));
    try std.testing.expectEqual(@as(u64, 1), t.forest.stats.conflicts);
    try std.testing.expectEqual(@as(usize, 1), t.forest.claims.items.len);

    // Once it finishes, the other worktree's request is admitted and re-points the link.
    t.release(first);
    const second = try t.admit(root2, &.{"out/b.jar"});
    try std.testing.expect(!std.mem.eql(u8, before, try t.link("src/Foo.kt", &after_buffer)));
    t.release(second);
    try std.testing.expectEqual(@as(usize, 0), t.forest.claims.items.len);
}

test "Forest.admit keeps concurrent requests off each other's outputs" {
    var t: TestForest = undefined;
    try t.init();
    defer t.deinit();
    const root = try t.dirs(&.{"src"}, &.{try t.file("Foo.kt", "fun main() {}")});
    const first = try t.admit(root, &.{"bazel-out/bin/lib.jar"});
    try t.writeOutput("bazel-out/bin/lib.jar", "first");

    // The same action from another worktree declares the same output.
    try std.testing.expectError(error.ForestConflict, t.admit(root, &.{"bazel-out/bin/lib.jar"}));
    // An output directory enclosing it.
    try std.testing.expectError(error.ForestConflict, t.admit(root, &.{"bazel-out/bin"}));
    // An input at the path being written (the other worktree built it earlier).
    const reads_output = try t.dirs(&.{"bazel-out"}, &.{try t.dirs(&.{"bin"}, &.{try t.file("lib.jar", "old")})});
    try std.testing.expectError(error.ForestConflict, t.admit(reads_output, &.{}));
    // An output at a path the in-flight request reads.
    try std.testing.expectError(error.ForestConflict, t.admit(try t.dirs(&.{"other"}, &.{try t.file("x", "x")}), &.{"src/Foo.kt"}));
    try std.testing.expectEqual(@as(u64, 4), t.forest.stats.conflicts);

    var buffer: [16]u8 = undefined;
    try std.testing.expectEqualStrings("first", try t.readOutput("bazel-out/bin/lib.jar", &buffer));
    var link_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    _ = try t.link("src/Foo.kt", &link_buffer);

    // Release removes the collected output and frees the path.
    t.release(first);
    try std.testing.expectError(error.FileNotFound, t.readOutput("bazel-out/bin/lib.jar", &buffer));
    t.release(try t.admit(root, &.{"bazel-out/bin/lib.jar"}));
}

test "Forest.admit shares one forest between requests that agree, across builds" {
    var t: TestForest = undefined;
    try t.init();
    defer t.deinit();
    const external = try t.dirs(&.{"lib"}, &.{try t.file("stdlib.jar", "jar")});
    // An earlier build left old/Gone.kt behind; nobody in flight reads it.
    try syncOnce(&t.forest, t.store, try t.dirs(&.{"old"}, &.{try t.file("Gone.kt", "v1")}), null);

    const a = try t.admit(try t.dirs(&.{ "external", "src" }, &.{ external, try t.file("Foo.kt", "1") }), &.{"out/a.jar"});
    const b = try t.admit(try t.dirs(&.{ "external", "src2" }, &.{ external, try t.file("Bar.kt", "2") }), &.{"out/b.jar"});
    // A one-line edit elsewhere still joins the warm forest and re-points its link.
    var before_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const before = try t.link("old/Gone.kt", &before_buffer);
    const c = try t.admit(try t.dirs(&.{ "external", "old" }, &.{ external, try t.file("Gone.kt", "v2") }), &.{"out/c.jar"});
    var after_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    try std.testing.expect(!std.mem.eql(u8, before, try t.link("old/Gone.kt", &after_buffer)));
    try std.testing.expectEqual(@as(usize, 3), t.forest.claims.items.len);
    try std.testing.expectEqual(@as(u64, 0), t.forest.stats.conflicts);
    t.release(a);
    t.release(b);
    // `c` stands for a failed request: its retired worker's forest frees the claim.
    _ = c;
}

test "Forest.release relinks an input whose output path was deleted, though its Directory was synced before" {
    var t: TestForest = undefined;
    try t.init();
    defer t.deinit();
    // A dependent read out/lib.jar, so out/ is remembered as synced...
    const consumer = try t.dirs(&.{"out"}, &.{try t.file("lib.jar", "abi")});
    try syncOnce(&t.forest, t.store, consumer, null);
    // ...then its producer ran again on this worker (or another worktree's did).
    const producer = try t.admit(try t.dirs(&.{"src"}, &.{try t.file("Foo.kt", "x")}), &.{"out/lib.jar"});
    try t.writeOutput("out/lib.jar", "abi");
    t.release(producer);
    // The same out/ Directory must be linked again, not skipped as synced.
    try syncOnce(&t.forest, t.store, consumer, null);
    var link_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
    _ = try t.link("out/lib.jar", &link_buffer);
}

test "Forest.admit rejects output paths that escape the forest" {
    var t: TestForest = undefined;
    try t.init();
    defer t.deinit();
    const root = try t.dirs(&.{"src"}, &.{try t.file("Foo.kt", "x")});
    try std.testing.expectError(error.InvalidOutputPath, t.admit(root, &.{"../escape"}));
    try std.testing.expectError(error.InvalidOutputPath, t.admit(root, &.{"/abs"}));
    try std.testing.expectEqual(@as(usize, 0), t.forest.claims.items.len);
}

test "Forest.sync rejects missing blobs, bad names and cancellation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var cas_dir = try tmp.dir.createDirPathOpen(std.testing.io, "cas", .{});
    defer cas_dir.close(std.testing.io);
    const store = cas.Store.init(cas_dir);
    try store.ensureLayout(std.testing.io);
    try tmp.dir.createDirPath(std.testing.io, "workspace");
    var workspace = try tmp.dir.openDir(std.testing.io, "workspace", .{ .iterate = true });
    defer workspace.close(std.testing.io);
    var forest = Forest{ .dir = workspace, .blob_link_root = "/cas", .sandbox_uid = 65534, .sandbox_gid = 65534 };
    defer forest.deinit(std.testing.allocator);

    try std.testing.expectError(error.MissingInputDirectoryBlob, syncOnce(&forest, store,cas.Digest.fromBytes("absent"), null));
    const blob = try store.putBytes(std.testing.io, "x");
    var blob_hash: [64]u8 = undefined;
    const bad = try putDirectory(store, .{ .files = &.{.{ .name = "../escape", .digest = blob.toReapi(&blob_hash) }} });
    try std.testing.expectError(error.InvalidDirectoryEntryName, syncOnce(&forest, store,bad, null));
    var cancelled = std.atomic.Value(bool).init(true);
    const fine = try putDirectory(store, .{ .files = &.{.{ .name = "ok", .digest = blob.toReapi(&blob_hash) }} });
    try std.testing.expectError(error.ExecutionCancelled, syncOnce(&forest, store,fine, &cancelled));
}
