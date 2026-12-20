//! Input pre-fetch before a local Execute (hybrid task 2.5).
//!
//! The executor, actiondfs and the persistent-worker paths read every input
//! straight from the local CAS and cannot fetch on demand, so before a local
//! Execute `ensureLocal` makes the Action, its Command and its whole input
//! tree local, fetching whatever is missing from the upstream through the
//! deduplicating `blob_fetch.Fetcher`. The tree is walked breadth-first; each
//! level (all files and child directories of the directories at that depth)
//! is checked against the presence index and the store, and fetched, as one
//! batch.
//!
//! Directories whose whole subtree is known to be local are memoised by
//! digest in a `Memo`, so a repeated action, or one sharing subtrees with
//! earlier ones, skips them: a fully memoised input root costs two presence
//! checks. CAS eviction calls `Memo.invalidateAll` before it removes blobs,
//! and a walk that overlapped an invalidation does not memoise anything
//! (`Memo.epoch`), so the memo never vouches for an evicted blob.
//!
//! Without an upstream (`origin` null) nothing is fetched: `ensureLocal`
//! only reports which inputs are missing locally, so an Execute whose
//! inputs were evicted gets MISSING violations and Bazel uploads them again.
const std = @import("std");
const blob_fetch = @import("blob_fetch.zig");
const cas = @import("cas.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");

/// Directory digests whose whole subtree is in the local CAS. Thread-safe.
pub const Memo = struct {
    allocator: std.mem.Allocator,
    /// When an insert would exceed this, the memo starts over.
    max_entries: usize = default_max_entries,
    mutex: std.Io.Mutex = .init,
    complete: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty,
    /// Bumped by every invalidation; a walk memoises only if it did not
    /// change while the walk checked presence.
    epoch: u64 = 0,

    pub const default_max_entries: usize = 1 << 20;

    pub fn init(allocator: std.mem.Allocator) Memo {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Memo) void {
        self.complete.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn contains(self: *Memo, io: std.Io, directory: cas.Digest) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.complete.contains(directory);
    }

    pub fn count(self: *Memo, io: std.Io) usize {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.complete.count();
    }

    /// Eviction hook: forgets every memoised subtree. Removing any blob from
    /// the CAS can break any subtree that contains it, and the memo keeps no
    /// reverse index, so an eviction calls this.
    pub fn invalidateAll(self: *Memo, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.complete.clearRetainingCapacity();
        self.epoch +%= 1;
    }

    /// Forgets one directory (not the directories that contain it).
    pub fn invalidate(self: *Memo, io: std.Io, directory: cas.Digest) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        _ = self.complete.remove(directory);
        self.epoch +%= 1;
    }

    /// The current epoch, to pass to `insertAllSince` after a walk.
    pub fn currentEpoch(self: *Memo, io: std.Io) u64 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.epoch;
    }

    /// Best effort: a memo that cannot grow just stays smaller.
    pub fn insertAll(self: *Memo, io: std.Io, directories: *const std.AutoHashMapUnmanaged(cas.Digest, void)) void {
        self.insertAllSince(io, directories, null);
    }

    /// `insertAll`, unless the memo was invalidated since `since` (an epoch
    /// read before the presence checks that found `directories` complete).
    pub fn insertAllSince(self: *Memo, io: std.Io, directories: *const std.AutoHashMapUnmanaged(cas.Digest, void), since: ?u64) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (since) |epoch| {
            if (epoch != self.epoch) return;
        }
        if (self.complete.count() + directories.count() > self.max_entries) self.complete.clearRetainingCapacity();
        var it = directories.keyIterator();
        while (it.next()) |directory| self.complete.put(self.allocator, directory.*, {}) catch return;
    }
};

pub const Outcome = union(enum) {
    /// Everything the action needs is in the local CAS.
    complete,
    /// Blobs that are neither local nor obtainable from the upstream (it
    /// lacks them, is offline or failing, or sent bad bytes). Owned.
    missing: []cas.Digest,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .complete => {},
            .missing => |digests| allocator.free(digests),
        }
        self.* = undefined;
    }
};

/// Makes the Action `action_digest`, its Command and its input tree local.
/// Malformed actions are left for the executor to report. Returns
/// `error.ExecutionCancelled` when `origin.cancellation` is set. With a
/// null `origin` it only checks, reporting what is not local as missing.
pub fn ensureLocal(
    io: std.Io,
    allocator: std.mem.Allocator,
    fetcher: *blob_fetch.Fetcher,
    memo: ?*Memo,
    origin: ?blob_fetch.Origin,
    action_digest: cas.Digest,
) !Outcome {
    var missing: Missing = .{};
    defer missing.deinit(allocator);
    const epoch = if (memo) |value| value.currentEpoch(io) else 0;

    if (try fetcher.fetchOne(io, origin, action_digest) != .local) {
        try missing.add(allocator, action_digest);
        return missing.outcome(allocator);
    }
    const action_bytes = fetcher.store.readAlloc(io, allocator, action_digest) catch |err| switch (err) {
        error.FileNotFound, error.InvalidDigestSize => {
            try missing.add(allocator, action_digest);
            return missing.outcome(allocator);
        },
        else => return err,
    };
    defer allocator.free(action_bytes);
    var reader = protobuf.Reader.init(action_bytes);
    const action = reapi.Action.decode(&reader) catch return .complete;
    const command_digest = cas.Digest.fromReapi(action.command_digest orelse return .complete) catch return .complete;
    const input_root = cas.Digest.fromReapi(action.input_root_digest orelse return .complete) catch return .complete;

    const root_known = if (memo) |value| value.contains(io, input_root) else false;
    const first = [_]cas.Digest{ command_digest, input_root };
    const first_count: usize = if (root_known) 1 else 2;
    var first_results: [2]blob_fetch.Result = undefined;
    try fetcher.fetch(io, origin, first[0..first_count], first_results[0..first_count]);
    for (first[0..first_count], first_results[0..first_count]) |digest, result| {
        if (result != .local) try missing.add(allocator, digest);
    }
    if (!root_known and first_results[1] == .local) {
        try walkTree(io, allocator, fetcher, memo, epoch, origin, input_root, &missing);
    }
    return missing.outcome(allocator);
}

/// Fetches the tree under `root` (already local) level by level and, when
/// it is complete, memoises every directory visited (unless the memo was
/// invalidated since `epoch`).
fn walkTree(
    io: std.Io,
    allocator: std.mem.Allocator,
    fetcher: *blob_fetch.Fetcher,
    memo: ?*Memo,
    epoch: u64,
    origin: ?blob_fetch.Origin,
    root: cas.Digest,
    missing: *Missing,
) !void {
    const missing_before = missing.list.items.len;
    var visited: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty;
    defer visited.deinit(allocator);
    try visited.put(allocator, root, {});

    var level: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer level.deinit(allocator);
    var next: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer next.deinit(allocator);
    var wanted: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer wanted.deinit(allocator);
    var wanted_set: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty;
    defer wanted_set.deinit(allocator);
    var results: std.ArrayListUnmanaged(blob_fetch.Result) = .empty;
    defer results.deinit(allocator);
    try level.append(allocator, root);

    while (level.items.len != 0) {
        if (origin) |source| {
            if (source.cancelled()) return error.ExecutionCancelled;
        }
        wanted.clearRetainingCapacity();
        wanted_set.clearRetainingCapacity();
        next.clearRetainingCapacity();

        for (level.items) |directory_digest| {
            const bytes = fetcher.store.readAlloc(io, allocator, directory_digest) catch |err| switch (err) {
                // Missing directories were recorded when they were fetched.
                error.FileNotFound, error.InvalidDigestSize => {
                    try missing.add(allocator, directory_digest);
                    continue;
                },
                else => return err,
            };
            defer allocator.free(bytes);
            var reader = protobuf.Reader.init(bytes);
            var directory = try reapi.Directory.decodeOwned(allocator, &reader);
            defer directory.deinit(allocator);

            for (directory.files) |file| {
                const digest = cas.Digest.fromReapi(file.digest orelse continue) catch continue;
                if ((try wanted_set.getOrPut(allocator, digest)).found_existing) continue;
                try wanted.append(allocator, digest);
            }
            for (directory.directories) |child| {
                const digest = cas.Digest.fromReapi(child.digest orelse continue) catch continue;
                if (memo) |value| {
                    if (value.contains(io, digest)) continue;
                }
                if ((try visited.getOrPut(allocator, digest)).found_existing) continue;
                try next.append(allocator, digest);
                if ((try wanted_set.getOrPut(allocator, digest)).found_existing) continue;
                try wanted.append(allocator, digest);
            }
        }

        try results.resize(allocator, wanted.items.len);
        try fetcher.fetch(io, origin, wanted.items, results.items);
        for (wanted.items, results.items) |digest, result| {
            if (result != .local) try missing.add(allocator, digest);
        }
        std.mem.swap(std.ArrayListUnmanaged(cas.Digest), &level, &next);
        // Directories that could not be fetched are not walked.
        var kept: usize = 0;
        for (level.items) |digest| {
            if (missing.contains(digest)) continue;
            level.items[kept] = digest;
            kept += 1;
        }
        level.shrinkRetainingCapacity(kept);
    }

    if (missing.list.items.len == missing_before) {
        if (memo) |value| value.insertAllSince(io, &visited, epoch);
    }
}

/// Missing digests in the order found, without duplicates.
const Missing = struct {
    list: std.ArrayListUnmanaged(cas.Digest) = .empty,
    set: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty,

    fn deinit(self: *Missing, allocator: std.mem.Allocator) void {
        self.list.deinit(allocator);
        self.set.deinit(allocator);
    }

    fn add(self: *Missing, allocator: std.mem.Allocator, digest: cas.Digest) !void {
        if ((try self.set.getOrPut(allocator, digest)).found_existing) return;
        try self.list.append(allocator, digest);
    }

    fn contains(self: *const Missing, digest: cas.Digest) bool {
        return self.set.contains(digest);
    }

    fn outcome(self: *Missing, allocator: std.mem.Allocator) !Outcome {
        if (self.list.items.len == 0) return .complete;
        return .{ .missing = try self.list.toOwnedSlice(allocator) };
    }
};

/// The `google.rpc.PreconditionFailure` detail for blobs missing from the
/// CAS: one MISSING violation per blob with subject `blobs/<hash>/<size>`,
/// which makes Bazel upload them and retry. The caller frees `value`.
pub fn missingBlobsDetail(allocator: std.mem.Allocator, missing: []const cas.Digest) !reapi.Any {
    const violations = try allocator.alloc(reapi.PreconditionFailure.Violation, missing.len);
    defer allocator.free(violations);
    const subjects = try allocator.alloc([]u8, missing.len);
    var made: usize = 0;
    defer {
        for (subjects[0..made]) |subject| allocator.free(subject);
        allocator.free(subjects);
    }
    for (missing, violations, subjects) |digest, *violation, *subject| {
        var hash: [64]u8 = undefined;
        subject.* = try std.fmt.allocPrint(allocator, "blobs/{s}/{d}", .{ digest.formatHex(&hash), digest.size_bytes });
        made += 1;
        violation.* = .{ .type = reapi.PreconditionFailure.missing, .subject = subject.* };
    }
    return (reapi.PreconditionFailure{ .violations = violations }).toAny(allocator);
}

// --- Tests -----------------------------------------------------------------

const testing = std.testing;
const fake_upstream = @import("fake_upstream.zig");
const grpc_call = @import("grpc_call.zig");
const staged_cas_index = @import("staged_cas_index.zig");
const upstream = @import("upstream.zig");

const PrefetchEnv = struct {
    tmp: testing.TmpDir,
    store: cas.Store,
    index: staged_cas_index.Index,
    fake: fake_upstream.FakeUpstream,
    up: upstream.Upstream,
    ctx: grpc_call.RequestContext,
    fetcher: blob_fetch.Fetcher,
    memo: Memo,

    fn init(self: *PrefetchEnv) void {
        self.tmp = testing.tmpDir(.{});
        self.store = cas.Store.init(self.tmp.dir);
        self.index = .{};
        self.fake = fake_upstream.FakeUpstream.init(testing.allocator);
        self.fake.availability.backoff = .{ .initial_ns = std.time.ns_per_s * 3600, .max_ns = std.time.ns_per_s * 3600 };
        self.up = self.fake.interface();
        self.ctx = .{};
        self.fetcher = blob_fetch.Fetcher.init(testing.allocator, self.store, &self.index, .{});
        self.memo = Memo.init(testing.allocator);
    }

    fn deinit(self: *PrefetchEnv) void {
        self.memo.deinit();
        self.fetcher.deinit(testing.io);
        self.index.deinit(testing.io, testing.allocator);
        self.fake.deinit();
        self.tmp.cleanup();
    }

    fn origin(self: *PrefetchEnv, cancellation: ?*const std.atomic.Value(bool)) blob_fetch.Origin {
        return .{ .upstream = &self.up, .ctx = &self.ctx, .cancellation = cancellation };
    }

    fn ensure(self: *PrefetchEnv, action: cas.Digest) !Outcome {
        return ensureLocal(testing.io, testing.allocator, &self.fetcher, &self.memo, self.origin(null), action);
    }

    fn putUpstream(self: *PrefetchEnv, data: []const u8) !cas.Digest {
        var hash: [64]u8 = undefined;
        return cas.Digest.fromReapi(try self.fake.putBlob(testing.io, data, &hash));
    }

    fn putUpstreamProto(self: *PrefetchEnv, value: anytype) !cas.Digest {
        const bytes = try reapi.encodeAlloc(testing.allocator, value);
        defer testing.allocator.free(bytes);
        return self.putUpstream(bytes);
    }

    fn uploadCount(self: *PrefetchEnv) u32 {
        return self.fake.callCount(.batch_read_blobs) + self.fake.callCount(.read_blob);
    }
};

/// An action tree held only upstream:
///   root/{a.txt, dup.txt (same bytes as a.txt), sub/{b.txt, deeper/{c.txt}}}
const UpstreamAction = struct {
    action: cas.Digest,
    command: cas.Digest,
    root: cas.Digest,
    sub: cas.Digest,
    deeper: cas.Digest,
    files: [3]cas.Digest,

    fn put(env: *PrefetchEnv, c_contents: []const u8, upload_c: bool) !UpstreamAction {
        var out: UpstreamAction = undefined;
        out.files[0] = try env.putUpstream("contents of a");
        out.files[1] = try env.putUpstream("contents of b");
        out.files[2] = if (upload_c) try env.putUpstream(c_contents) else cas.Digest.fromBytes(c_contents);
        var hashes: [6][64]u8 = undefined;
        out.deeper = try env.putUpstreamProto(reapi.Directory{ .files = &.{
            .{ .name = "c.txt", .digest = out.files[2].toReapi(&hashes[0]) },
        } });
        out.sub = try env.putUpstreamProto(reapi.Directory{
            .files = &.{.{ .name = "b.txt", .digest = out.files[1].toReapi(&hashes[1]) }},
            .directories = &.{.{ .name = "deeper", .digest = out.deeper.toReapi(&hashes[2]) }},
        });
        const a = out.files[0].toReapi(&hashes[3]);
        out.root = try env.putUpstreamProto(reapi.Directory{
            .files = &.{ .{ .name = "a.txt", .digest = a }, .{ .name = "dup.txt", .digest = a } },
            .directories = &.{.{ .name = "sub", .digest = out.sub.toReapi(&hashes[4]) }},
        });
        out.command = try env.putUpstreamProto(reapi.Command{ .arguments = &.{ "/bin/true", c_contents } });
        var command_hash: [64]u8 = undefined;
        out.action = try env.putUpstreamProto(reapi.Action{
            .command_digest = out.command.toReapi(&command_hash),
            .input_root_digest = out.root.toReapi(&hashes[5]),
        });
        return out;
    }
};

/// The (type, subject) pairs of an encoded PreconditionFailure.
fn violationSubjects(allocator: std.mem.Allocator, value: []const u8) ![][]const u8 {
    var subjects: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer subjects.deinit(allocator);
    var reader = protobuf.Reader.init(value);
    while (try reader.next()) |tag| {
        if (tag.field_number != 1) {
            try reader.skipField(tag.wire_type);
            continue;
        }
        var violation = try reader.readMessage();
        var violation_type: []const u8 = "";
        var subject: []const u8 = "";
        while (try violation.next()) |field| switch (field.field_number) {
            1 => violation_type = try violation.readString(),
            2 => subject = try violation.readString(),
            else => try violation.skipField(field.wire_type),
        };
        try testing.expectEqualStrings(reapi.PreconditionFailure.missing, violation_type);
        try subjects.append(allocator, subject);
    }
    return subjects.toOwnedSlice(allocator);
}

test "ensureLocal fetches the action, command and whole input tree from upstream" {
    var env: PrefetchEnv = undefined;
    env.init();
    defer env.deinit();
    const io = testing.io;
    const tree = try UpstreamAction.put(&env, "contents of c", true);

    var outcome = try env.ensure(tree.action);
    defer outcome.deinit(testing.allocator);
    try testing.expect(outcome == .complete);
    for ([_]cas.Digest{ tree.action, tree.command, tree.root, tree.sub, tree.deeper } ++ tree.files) |digest| {
        try testing.expect(try env.store.has(io, digest));
        try testing.expect(env.index.contains(io, digest));
    }
    // One fetch for the action, one for command+root, then one batch per
    // tree level (a.txt and sub; b.txt and deeper; c.txt).
    try testing.expectEqual(@as(u32, 5), env.fake.callCount(.batch_read_blobs));
    try testing.expectEqual(@as(u32, 0), env.fake.callCount(.read_blob));
    try testing.expect(env.memo.contains(io, tree.root));
    try testing.expect(env.memo.contains(io, tree.sub));
    try testing.expect(env.memo.contains(io, tree.deeper));
}

test "ensureLocal skips memoised subtrees until the memo is invalidated" {
    var env: PrefetchEnv = undefined;
    env.init();
    defer env.deinit();
    const io = testing.io;
    const tree = try UpstreamAction.put(&env, "contents of c", true);

    var first = try env.ensure(tree.action);
    first.deinit(testing.allocator);
    const calls = env.uploadCount();

    // Simulate an eviction that did not invalidate the memo: the walk is
    // skipped entirely, which is what makes repeat actions O(1).
    var path_buffer: [cas.blob_path_len]u8 = undefined;
    try env.tmp.dir.deleteFile(io, cas.blobSubPath(tree.files[2], &path_buffer));
    env.fetcher.forget(io, tree.files[2]);
    var memoised = try env.ensure(tree.action);
    memoised.deinit(testing.allocator);
    try testing.expectEqual(calls, env.uploadCount());
    try testing.expect(!try env.store.has(io, tree.files[2]));

    // The eviction hook makes the next pre-fetch walk again and refetch.
    env.memo.invalidateAll(io);
    try testing.expectEqual(@as(usize, 0), env.memo.count(io));
    var refetched = try env.ensure(tree.action);
    defer refetched.deinit(testing.allocator);
    try testing.expect(refetched == .complete);
    try testing.expect(try env.store.has(io, tree.files[2]));
    try testing.expectEqual(calls + 1, env.uploadCount());
    try testing.expect(env.memo.contains(io, tree.root));
}

test "ensureLocal reuses memoised subdirectories across actions" {
    var env: PrefetchEnv = undefined;
    env.init();
    defer env.deinit();
    const io = testing.io;
    const tree = try UpstreamAction.put(&env, "contents of c", true);
    var first = try env.ensure(tree.action);
    first.deinit(testing.allocator);

    // A second action whose root shares `sub`: only the new root and its
    // new file are looked at.
    const new_file = try env.putUpstream("new top-level file");
    var hashes: [4][64]u8 = undefined;
    const root = try env.putUpstreamProto(reapi.Directory{
        .files = &.{.{ .name = "new.txt", .digest = new_file.toReapi(&hashes[0]) }},
        .directories = &.{.{ .name = "sub", .digest = tree.sub.toReapi(&hashes[1]) }},
    });
    const action = try env.putUpstreamProto(reapi.Action{
        .command_digest = tree.command.toReapi(&hashes[2]),
        .input_root_digest = root.toReapi(&hashes[3]),
    });
    const before = env.fake.callCount(.batch_read_blobs);
    var second = try env.ensure(action);
    defer second.deinit(testing.allocator);
    try testing.expect(second == .complete);
    // action, root (command is local), one level with new.txt only.
    try testing.expectEqual(before + 3, env.fake.callCount(.batch_read_blobs));
    try testing.expect(env.memo.contains(io, root));
}

test "ensureLocal reports blobs missing on both sides and memoises nothing" {
    var env: PrefetchEnv = undefined;
    env.init();
    defer env.deinit();
    const io = testing.io;
    const tree = try UpstreamAction.put(&env, "never uploaded", false);

    var outcome = try env.ensure(tree.action);
    defer outcome.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), outcome.missing.len);
    try testing.expect(outcome.missing[0].eql(tree.files[2]));
    try testing.expectEqual(@as(usize, 0), env.memo.count(io));
    // Everything else was fetched.
    try testing.expect(try env.store.has(io, tree.deeper));
    try testing.expect(try env.store.has(io, tree.files[1]));

    // A missing Action is reported on its own.
    const absent_action = cas.Digest.fromBytes("absent action");
    var no_action = try env.ensure(absent_action);
    defer no_action.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), no_action.missing.len);
    try testing.expect(no_action.missing[0].eql(absent_action));
}

test "ensureLocal with the upstream offline reports what is not local" {
    var env: PrefetchEnv = undefined;
    env.init();
    defer env.deinit();
    const io = testing.io;
    const tree = try UpstreamAction.put(&env, "contents of c", true);

    // The action and command are local, the input root is not.
    for ([_]cas.Digest{ tree.action, tree.command }) |digest| {
        try testing.expectEqual(blob_fetch.Result.local, try env.fetcher.fetchOne(io, env.origin(null), digest));
    }
    env.fake.setTransportDown(true);
    var outcome = try env.ensure(tree.action);
    defer outcome.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), outcome.missing.len);
    try testing.expect(outcome.missing[0].eql(tree.root));
}

test "ensureLocal without an origin only checks, and reports an evicted input" {
    var env: PrefetchEnv = undefined;
    env.init();
    defer env.deinit();
    const io = testing.io;
    const tree = try UpstreamAction.put(&env, "contents of c", true);
    var first = try env.ensure(tree.action);
    first.deinit(testing.allocator);
    const calls = env.uploadCount();

    var path_buffer: [cas.blob_path_len]u8 = undefined;
    try env.tmp.dir.deleteFile(io, cas.blobSubPath(tree.files[1], &path_buffer));
    env.index.remove(io, tree.files[1]);
    env.memo.invalidateAll(io);
    var outcome = try ensureLocal(io, testing.allocator, &env.fetcher, &env.memo, null, tree.action);
    defer outcome.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), outcome.missing.len);
    try testing.expect(outcome.missing[0].eql(tree.files[1]));
    try testing.expectEqual(calls, env.uploadCount());
    try testing.expect(!try env.store.has(io, tree.files[1]));
    try testing.expectEqual(@as(usize, 0), env.memo.count(io));

    // Once it is back, the check passes and memoises the tree.
    _ = try env.store.putBytes(io, "contents of b");
    var complete = try ensureLocal(io, testing.allocator, &env.fetcher, &env.memo, null, tree.action);
    defer complete.deinit(testing.allocator);
    try testing.expect(complete == .complete);
    try testing.expect(env.memo.contains(io, tree.root));
}

test "a walk that overlapped an invalidation memoises nothing" {
    var memo = Memo.init(testing.allocator);
    defer memo.deinit();
    const io = testing.io;
    var directories: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty;
    defer directories.deinit(testing.allocator);
    try directories.put(testing.allocator, cas.Digest.fromBytes("dir"), {});

    const before = memo.currentEpoch(io);
    memo.invalidateAll(io); // an eviction while the walk checked presence
    memo.insertAllSince(io, &directories, before);
    try testing.expectEqual(@as(usize, 0), memo.count(io));
    memo.insertAllSince(io, &directories, memo.currentEpoch(io));
    try testing.expectEqual(@as(usize, 1), memo.count(io));
}

test "ensureLocal stops when the request is cancelled" {
    var env: PrefetchEnv = undefined;
    env.init();
    defer env.deinit();
    const tree = try UpstreamAction.put(&env, "contents of c", true);
    var cancelled = std.atomic.Value(bool).init(true);
    try testing.expectError(error.ExecutionCancelled, ensureLocal(testing.io, testing.allocator, &env.fetcher, &env.memo, env.origin(&cancelled), tree.action));
}

test "missingBlobsDetail lists MISSING violations with blobs/<hash>/<size> subjects" {
    const first = cas.Digest.fromBytes("first");
    const second = cas.Digest.fromBytes("second blob");
    const detail = try missingBlobsDetail(testing.allocator, &.{ first, second });
    defer testing.allocator.free(detail.value);
    try testing.expectEqualStrings("type.googleapis.com/google.rpc.PreconditionFailure", detail.type_url);

    const subjects = try violationSubjects(testing.allocator, detail.value);
    defer testing.allocator.free(subjects);
    try testing.expectEqual(@as(usize, 2), subjects.len);
    var hash: [64]u8 = undefined;
    const expected = try std.fmt.allocPrint(testing.allocator, "blobs/{s}/11", .{second.formatHex(&hash)});
    defer testing.allocator.free(expected);
    try testing.expectEqualStrings(expected, subjects[1]);
}

// --- End to end through the dispatch Server --------------------------------

const action_cache = @import("action_cache.zig");
const body_sink = @import("body_sink.zig");
const bytestream = @import("bytestream.zig");
const grpc_record = @import("grpc_record.zig");
const reapi_dispatch = @import("reapi_dispatch.zig");

/// A dispatch `Server` with its own CAS, ActionCache, presence index, blob
/// fetcher and memo, as `guest_worker.run` wires them, in front of a
/// `FakeUpstream`.
const ServerEnv = struct {
    tmp: testing.TmpDir,
    cas_dir: std.Io.Dir,
    ac_dir: std.Io.Dir,
    work_dir: std.Io.Dir,
    index: staged_cas_index.Index,
    fake: fake_upstream.FakeUpstream,
    up: upstream.Upstream,
    fetcher: blob_fetch.Fetcher,
    memo: Memo,
    ctx: grpc_call.RequestContext,
    server: reapi_dispatch.Server,

    fn init(self: *ServerEnv, with_upstream: bool) !void {
        const io = testing.io;
        self.tmp = testing.tmpDir(.{});
        self.cas_dir = try self.tmp.dir.createDirPathOpen(io, "cas", .{});
        self.ac_dir = try self.tmp.dir.createDirPathOpen(io, "ac", .{});
        self.work_dir = try self.tmp.dir.createDirPathOpen(io, "work", .{});
        self.index = .{};
        self.fake = fake_upstream.FakeUpstream.init(testing.allocator);
        self.up = self.fake.interface();
        self.fetcher = blob_fetch.Fetcher.init(testing.allocator, cas.Store.init(self.cas_dir), &self.index, .{});
        self.memo = Memo.init(testing.allocator);
        self.ctx = .{};
        try self.ctx.capture(testing.allocator, grpc_call.authorization_header, "Bearer bazel");
        self.server = .{
            .store = cas.Store.init(self.cas_dir),
            .action_cache_store = action_cache.Store.init(self.ac_dir),
            .cas_presence_index = &self.index,
            .work_root = self.work_dir,
            .blob_fetcher = &self.fetcher,
            .input_memo = &self.memo,
        };
        // The only switch: everything else is wired the same either way.
        if (with_upstream) self.server.upstream = &self.up;
    }

    fn deinit(self: *ServerEnv) void {
        const io = testing.io;
        self.ctx.deinit(testing.allocator);
        self.memo.deinit();
        self.fetcher.deinit(io);
        self.fake.deinit();
        self.index.deinit(io, testing.allocator);
        self.work_dir.close(io);
        self.ac_dir.close(io);
        self.cas_dir.close(io);
        self.tmp.cleanup();
    }

    fn store(self: *ServerEnv) cas.Store {
        return self.server.store;
    }

    /// Calls a unary method; returns the response payload (caller frees the
    /// returned record, which `payload` points into).
    fn unary(self: *ServerEnv, method: []const u8, request: anytype, record_out: *[]u8) ![]const u8 {
        const body = try encodeRecord(request);
        defer testing.allocator.free(body);
        record_out.* = try self.server.handleUnary(testing.io, testing.allocator, .{ .method = method, .body = body, .ctx = &self.ctx });
        var records = grpc_record.Iterator.init(record_out.*);
        return (try records.next()).?.payload;
    }

    /// Calls a server-streaming method and collects the response records.
    fn streaming(self: *ServerEnv, method: []const u8, request: anytype, out: *std.ArrayListUnmanaged(u8)) !void {
        const body = try encodeRecord(request);
        defer testing.allocator.free(body);
        var list_writer = body_sink.ArrayListWriter{ .out = out };
        try self.server.handleServerStreamingResponse(testing.io, testing.allocator, .{
            .method = method,
            .body = body,
            .ctx = &self.ctx,
            .writer = list_writer.writer(),
        });
    }

    fn findMissing(self: *ServerEnv, digests: []const reapi.Digest) !reapi.FindMissingBlobsResponse {
        var record: []u8 = undefined;
        const payload = try self.unary(reapi_dispatch.cas_find_missing_blobs, reapi.FindMissingBlobsRequest{ .blob_digests = digests }, &record);
        defer testing.allocator.free(record);
        var reader = protobuf.Reader.init(payload);
        const response = try reapi.FindMissingBlobsResponse.decodeOwned(testing.allocator, &reader);
        // The decoded digests borrow from `record`; copy their hashes out.
        defer testing.allocator.free(response.missing_blob_digests);
        const copies = try testing.allocator.alloc(reapi.Digest, response.missing_blob_digests.len);
        for (response.missing_blob_digests, copies) |digest, *copy| {
            copy.* = .{ .hash = try testing.allocator.dupe(u8, digest.hash), .size_bytes = digest.size_bytes };
        }
        return .{ .missing_blob_digests = copies };
    }

    fn freeFindMissing(response: *reapi.FindMissingBlobsResponse) void {
        for (response.missing_blob_digests) |digest| testing.allocator.free(digest.hash);
        response.deinit(testing.allocator);
    }

    fn byteStreamRead(self: *ServerEnv, digest: reapi.Digest, out: *std.ArrayListUnmanaged(u8)) !void {
        const name = try std.fmt.allocPrint(testing.allocator, "blobs/{s}/{d}", .{ digest.hash, digest.size_bytes });
        defer testing.allocator.free(name);
        var records: std.ArrayListUnmanaged(u8) = .empty;
        defer records.deinit(testing.allocator);
        try self.streaming(reapi_dispatch.bytestream_read, bytestream.ReadRequest{ .resource_name = name }, &records);
        var it = grpc_record.Iterator.init(records.items);
        while (try it.next()) |record| {
            var reader = protobuf.Reader.init(record.payload);
            try out.appendSlice(testing.allocator, (try bytestream.ReadResponse.decode(&reader)).data);
        }
    }

    fn putUpstream(self: *ServerEnv, data: []const u8, hash: *[64]u8) !reapi.Digest {
        return self.fake.putBlob(testing.io, data, hash);
    }

    fn putUpstreamProto(self: *ServerEnv, value: anytype, hash: *[64]u8) !reapi.Digest {
        const bytes = try reapi.encodeAlloc(testing.allocator, value);
        defer testing.allocator.free(bytes);
        return self.fake.putBlob(testing.io, bytes, hash);
    }
};

fn encodeRecord(value: anytype) ![]u8 {
    const proto = try reapi.encodeAlloc(testing.allocator, value);
    defer testing.allocator.free(proto);
    return grpc_record.encodeAlloc(testing.allocator, .{ .payload = proto });
}

test "setting Server.upstream turns on the whole read-through" {
    var env: ServerEnv = undefined;
    try env.init(true);
    defer env.deinit();
    const io = testing.io;
    const allocator = testing.allocator;

    // 1. An ActionCache hit served from upstream whose output exists only
    //    upstream, as with --remote_download_minimal after a CI build.
    var output_hash: [64]u8 = undefined;
    const output = try env.putUpstream("output bytes", &output_hash);
    const encoded_result = try reapi.encodeAlloc(allocator, reapi.ActionResult{
        .output_files = &.{.{ .path = "bazel-out/file", .digest = output }},
    });
    defer allocator.free(encoded_result);
    const raw_result = try std.mem.concat(allocator, u8, &.{ encoded_result, &.{ 0x98, 0x06, 0x01 } });
    defer allocator.free(raw_result);
    const cached_action = cas.Digest.fromBytes("action built by CI");
    var cached_action_hash: [64]u8 = undefined;
    try env.fake.putActionResult(io, cached_action.toReapi(&cached_action_hash), raw_result);

    var ac_record: []u8 = undefined;
    const ac_payload = try env.unary(reapi_dispatch.ac_get_action_result, reapi.GetActionResultRequest{
        .action_digest = cached_action.toReapi(&cached_action_hash),
    }, &ac_record);
    defer allocator.free(ac_record);
    try testing.expectEqualSlices(u8, raw_result, ac_payload);
    const auth = (try env.fake.lastAuthorization(io, allocator)).?;
    defer allocator.free(auth);
    try testing.expectEqualStrings("Bearer bazel", auth);

    // The output is reported present (upstream has it) but stays upstream...
    var output_missing = try env.findMissing(&.{output});
    defer ServerEnv.freeFindMissing(&output_missing);
    try testing.expectEqual(@as(usize, 0), output_missing.missing_blob_digests.len);
    const output_local = try cas.Digest.fromReapi(output);
    try testing.expect(!try env.store().has(io, output_local));
    try testing.expect(!env.index.contains(io, output_local));
    // ...until Bazel reads it.
    var output_bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer output_bytes.deinit(allocator);
    try env.byteStreamRead(output, &output_bytes);
    try testing.expectEqualStrings("output bytes", output_bytes.items);
    try testing.expect(env.index.contains(io, output_local));

    // 2. FindMissingBlobs reports only blobs missing on both sides.
    const local = try env.store().putBytes(io, "local blob");
    var hashes: [8][64]u8 = undefined;
    const upstream_only = try env.putUpstream("upstream blob", &hashes[0]);
    const nowhere = cas.Digest.fromBytes("nowhere");
    var missing = try env.findMissing(&.{ local.toReapi(&hashes[1]), upstream_only, nowhere.toReapi(&hashes[2]) });
    defer ServerEnv.freeFindMissing(&missing);
    try testing.expectEqual(@as(usize, 1), missing.missing_blob_digests.len);
    try testing.expect(missing.missing_blob_digests[0].eql(nowhere.toReapi(&hashes[2])));

    // 3. A local Execute whose inputs exist only upstream, one of them on
    //    neither side.
    const tool = try env.putUpstream("#!/bin/sh\n", &hashes[3]);
    const not_uploaded = "input Bazel has not uploaded yet";
    const pending = cas.Digest.fromBytes(not_uploaded);
    const input_root = try env.putUpstreamProto(reapi.Directory{ .files = &.{
        .{ .name = "pending.txt", .digest = pending.toReapi(&hashes[4]) },
        .{ .name = "tool.sh", .digest = tool, .is_executable = true },
    } }, &hashes[5]);
    const command = try env.putUpstreamProto(reapi.Command{ .arguments = &.{"./tool.sh"} }, &hashes[6]);
    const action = try env.putUpstreamProto(reapi.Action{ .command_digest = command, .input_root_digest = input_root }, &hashes[7]);

    var execute_records: std.ArrayListUnmanaged(u8) = .empty;
    defer execute_records.deinit(allocator);
    try env.streaming(reapi_dispatch.execution_execute, reapi.ExecuteRequest{ .action_digest = action }, &execute_records);
    var operation_records = grpc_record.Iterator.init(execute_records.items);
    var operation_reader = protobuf.Reader.init((try operation_records.next()).?.payload);
    const operation = try reapi.Operation.decode(&operation_reader);
    try testing.expect(operation.done);
    var response_reader = protobuf.Reader.init(operation.response.?.value);
    const response = try reapi.ExecuteResponse.decode(&response_reader);
    try testing.expectEqual(reapi.StatusCode.failed_precondition, response.status.?.code);
    var pending_hash: [64]u8 = undefined;
    const subject = try std.fmt.allocPrint(allocator, "blobs/{s}/{d}", .{ pending.formatHex(&pending_hash), pending.size_bytes });
    defer allocator.free(subject);
    try testing.expect(std.mem.indexOf(u8, operation.response.?.value, subject) != null);
    // Everything the upstream had is now local.
    for ([_]reapi.Digest{ action, command, input_root, tool }) |digest| {
        try testing.expect(try env.store().has(io, try cas.Digest.fromReapi(digest)));
    }

    // Bazel's retry: FindMissingBlobs names the blob, Bazel uploads it here...
    var retry_missing = try env.findMissing(&.{pending.toReapi(&hashes[4])});
    defer ServerEnv.freeFindMissing(&retry_missing);
    try testing.expectEqual(@as(usize, 1), retry_missing.missing_blob_digests.len);
    var upload_record: []u8 = undefined;
    _ = try env.unary(reapi_dispatch.cas_batch_update_blobs, reapi.BatchUpdateBlobsRequest{ .requests = &.{
        .{ .digest = pending.toReapi(&hashes[4]), .data = not_uploaded },
    } }, &upload_record);
    allocator.free(upload_record);
    // ...and the action is ready to run. The executor itself is not run
    // here: it needs the Linux sandbox, and every failure path it has logs
    // at error level, which fails a Zig unit test.
    var ready = try ensureLocal(io, allocator, &env.fetcher, &env.memo, .{ .upstream = &env.up, .ctx = &env.ctx }, try cas.Digest.fromReapi(action));
    defer ready.deinit(allocator);
    try testing.expect(ready == .complete);
    try testing.expect(env.memo.contains(io, try cas.Digest.fromReapi(input_root)));

    // 4. BatchReadBlobs fills in an upstream-only blob.
    var read_record: []u8 = undefined;
    const read_payload = try env.unary(reapi_dispatch.cas_batch_read_blobs, reapi.BatchReadBlobsRequest{ .digests = &.{upstream_only} }, &read_record);
    defer allocator.free(read_record);
    var read_reader = protobuf.Reader.init(read_payload);
    var read_response = try reapi.BatchReadBlobsResponse.decodeOwned(allocator, &read_reader);
    defer read_response.deinit(allocator);
    try testing.expectEqual(reapi.StatusCode.ok, read_response.responses[0].status.code);
    try testing.expectEqualStrings("upstream blob", read_response.responses[0].data);
}

test "without Server.upstream nothing reads through" {
    var env: ServerEnv = undefined;
    try env.init(false);
    defer env.deinit();
    const io = testing.io;
    const allocator = testing.allocator;

    var hashes: [2][64]u8 = undefined;
    const upstream_only = try env.putUpstream("upstream blob", &hashes[0]);
    const action = cas.Digest.fromBytes("upstream action");
    try env.fake.putActionResult(io, action.toReapi(&hashes[1]), &.{ 0x20, 0x00 });

    var missing = try env.findMissing(&.{upstream_only});
    defer ServerEnv.freeFindMissing(&missing);
    try testing.expectEqual(@as(usize, 1), missing.missing_blob_digests.len);

    var read_record: []u8 = undefined;
    const read_payload = try env.unary(reapi_dispatch.cas_batch_read_blobs, reapi.BatchReadBlobsRequest{ .digests = &.{upstream_only} }, &read_record);
    defer allocator.free(read_record);
    var read_reader = protobuf.Reader.init(read_payload);
    var read_response = try reapi.BatchReadBlobsResponse.decodeOwned(allocator, &read_reader);
    defer read_response.deinit(allocator);
    try testing.expectEqual(reapi.StatusCode.not_found, read_response.responses[0].status.code);

    var bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer bytes.deinit(allocator);
    try testing.expectError(error.FileNotFound, env.byteStreamRead(upstream_only, &bytes));

    var ac_record: []u8 = undefined;
    try testing.expectError(error.FileNotFound, env.unary(reapi_dispatch.ac_get_action_result, reapi.GetActionResultRequest{
        .action_digest = action.toReapi(&hashes[1]),
    }, &ac_record));

    for (std.enums.values(fake_upstream.Method)) |method| {
        try testing.expectEqual(@as(u32, 0), env.fake.callCount(method));
    }
}
