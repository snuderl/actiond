const std = @import("std");
const cas = @import("cas.zig");
const cas_eviction = @import("cas_eviction.zig");

/// Digests known to be in the local CAS. With `tracker` set (eviction on),
/// a positive answer is also confirmed against the tracker, which knows
/// exactly which blobs exist once its startup scan finished, so an entry
/// added after its blob was evicted (a check-then-add race) cannot claim a
/// blob that is gone.
pub const Index = struct {
    const shard_count = 256;

    const Shard = struct {
        lock_flag: std.atomic.Value(u32) = .init(0),
        digests: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty,

        fn lock(self: *Shard) void {
            while (self.lock_flag.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
                std.Thread.yield() catch std.atomic.spinLoopHint();
            }
        }

        fn unlock(self: *Shard) void {
            self.lock_flag.store(0, .release);
        }
    };

    shards: [shard_count]Shard = [_]Shard{.{}} ** shard_count,
    tracker: ?*cas_eviction.Tracker = null,

    pub fn deinit(self: *Index, io: std.Io, allocator: std.mem.Allocator) void {
        _ = io;
        for (&self.shards) |*shard| {
            shard.lock();
            shard.digests.deinit(allocator);
            shard.unlock();
        }
        self.* = .{};
    }

    pub fn add(self: *Index, io: std.Io, allocator: std.mem.Allocator, digest: cas.Digest) !void {
        _ = io;
        if (digest.isEmpty()) return;
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        try shard.digests.put(allocator, digest, {});
    }

    pub fn remove(self: *Index, io: std.Io, digest: cas.Digest) void {
        _ = io;
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        _ = shard.digests.remove(digest);
    }

    pub fn contains(self: *Index, io: std.Io, digest: cas.Digest) bool {
        const listed = listed: {
            const shard = self.shardFor(digest);
            shard.lock();
            defer shard.unlock();
            break :listed shard.digests.contains(digest);
        };
        if (!listed) return false;
        const tracker = self.tracker orelse return true;
        // Also records the use (FindMissingBlobs answers count as uses).
        const present = tracker.presence(io, .blob, digest) orelse return true;
        if (!present) self.remove(io, digest);
        return present;
    }

    fn shardFor(self: *Index, digest: cas.Digest) *Shard {
        return &self.shards[digest.hash[0]];
    }
};

test "staged CAS index tracks digests exactly" {
    var index = Index{};
    defer index.deinit(std.testing.io, std.testing.allocator);

    const digest = cas.Digest.fromBytes("blob");
    try std.testing.expect(!index.contains(std.testing.io, digest));
    try index.add(std.testing.io, std.testing.allocator, digest);
    try std.testing.expect(index.contains(std.testing.io, digest));
    index.remove(std.testing.io, digest);
    try std.testing.expect(!index.contains(std.testing.io, digest));
}
