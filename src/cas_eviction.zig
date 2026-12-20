//! Size-bounded eviction for the guest CAS and ActionCache.
//!
//! `Tracker` keeps, in memory, one entry per CAS blob and per ActionCache
//! entry: its size and the time it was last used (unix seconds). Reads,
//! FindMissingBlobs answers, uploads and output promotion update that time
//! without touching the disk. `Evictor.persistAccessTimes` writes it back as
//! the files' atime from time to time and before the VM stops, and the
//! startup scan reads it from there, so the LRU order survives restarts
//! approximately.
//!
//! When the tracked bytes pass the cap (high watermark), `Evictor.runBatch`
//! removes entries in least-recently-used order until they are below the low
//! watermark (90 % of the cap). It never removes:
//!
//! - an entry used within the minimum age (`Policy.min_age_s`), unless the
//!   disk is critically full (a write failed with ENOSPC, or free space fell
//!   below `Policy.critical_free_bytes`);
//! - a blob being published (an upload, an upstream fetch or an output
//!   promotion between the moment its digest is known and the moment it is
//!   visible; `Tracker.beginPublish`);
//! - a blob reachable from a `Pin`: a blob, a Directory tree, or an Action
//!   (its Command and its whole input tree). Executions pin their Action from
//!   the moment they are created until they are destroyed, so a queued or
//!   running action, its actiondfs mount, its worker forest and its remote
//!   execution uploads keep their inputs.
//!
//! Pins are resolved lazily: the evictor expands the pinned roots into the
//! set of digests they reach (reading Directory protos from the CAS) once per
//! batch, and again whenever a new root is pinned. Deletions happen in chunks
//! under `Pins.mutex`, so a pin taken during a batch waits for the current
//! chunk; once `acquire` returns, nothing it reaches is removed. Callers
//! therefore pin first and check presence second. A pinned root whose Action
//! or Directory is not local yet is "unresolved": publishing that blob later
//! bumps the pin generation, so the next chunk expands it before deleting.
//!
//! Every chunk clears the input pre-fetch memo ("subtree complete locally")
//! before deleting, and every removed blob leaves the presence index, so no
//! memo claims a blob that is gone. After a batch that removed blobs, the
//! evictor asks actiondfs to drop the dentries it caches for unlinked blobs
//! (`/proc/<fstype>_reclaim`, otherwise the space stays allocated) and drops
//! ActionCache entries that name a removed blob.
const builtin = @import("builtin");
const std = @import("std");
const action_cache = @import("action_cache.zig");
const cas = @import("cas.zig");
const input_prefetch = @import("input_prefetch.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");
const staged_cas_index = @import("staged_cas_index.zig");

pub const Kind = enum(u1) { blob, action_result };

/// One "cas eviction: ..." line on stderr, which the host copies into its
/// log. Not `std.log`: release builds drop everything below errors.
pub fn logLine(io: std.Io, comptime fmt: []const u8, args: anytype) void {
    if (builtin.is_test) return;
    var buffer: [512]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writerStreaming(io, &buffer);
    const stderr = &stderr_writer.interface;
    stderr.print("cas eviction: " ++ fmt ++ "\n", args) catch {};
    stderr.flush() catch {};
}

/// The allocation unit sizes are rounded up to (ext4's block size).
pub const block_bytes: u64 = 4096;

pub fn diskBytes(size: u64) u64 {
    return std.mem.alignForward(u64, size, block_bytes);
}

/// Bazel's own assumption (`--experimental_remote_cache_ttl`, default 3h):
/// blobs referenced by a FindMissingBlobs answer or an ActionResult live at
/// least this long.
pub const default_min_age_s: u32 = 3 * 60 * 60;
pub const default_cap: Cap = .{ .percent = 80 };
pub const low_watermark_percent: u64 = 90;
/// A batch works in chunks of this many candidates; pins wait at most one.
const chunk_len: usize = 64;
/// Access times are written back when they are this much newer than the
/// file's atime.
const persist_slack_s: u32 = 60 * 60;
const persist_interval_s: u32 = 15 * 60;
const tick_s: i64 = 10;
/// After a background batch that could not reach the low watermark, wait
/// this long before trying again (unless the disk becomes critically full).
const stuck_backoff_s: u32 = 60;

const Entry = struct {
    /// File size in bytes.
    size: u64 = 0,
    /// Last use, unix seconds.
    access: u32 = 0,
    /// The access time the file's atime is known to hold.
    persisted: u32 = 0,
    /// Publications in progress (see `Tracker.beginPublish`).
    publishing: u16 = 0,
    /// The file exists. False for an entry created by `beginPublish` before
    /// the file is linked, or by `touch` before the startup scan finished.
    present: bool = false,
};

const Map = std.AutoHashMapUnmanaged(cas.Digest, Entry);

const Shard = struct {
    lock_flag: std.atomic.Value(u32) = .init(0),
    maps: [2]Map = .{ .empty, .empty },

    fn lock(self: *Shard) void {
        while (self.lock_flag.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
            std.Thread.yield() catch std.atomic.spinLoopHint();
        }
    }

    fn unlock(self: *Shard) void {
        self.lock_flag.store(0, .release);
    }

    fn map(self: *Shard, kind: Kind) *Map {
        return &self.maps[@intFromEnum(kind)];
    }
};

pub const Stats = struct {
    batches: std.atomic.Value(u64) = .init(0),
    critical_batches: std.atomic.Value(u64) = .init(0),
    evicted_blobs: std.atomic.Value(u64) = .init(0),
    evicted_blob_bytes: std.atomic.Value(u64) = .init(0),
    evicted_action_results: std.atomic.Value(u64) = .init(0),
    /// ActionCache entries dropped because a blob they name is gone, on read
    /// (`action_cache.Store.lookup`) or by the evictor's sweep.
    action_results_dropped_missing: std.atomic.Value(u64) = .init(0),
    /// Candidates kept because a pin reaches them.
    pinned_skips: std.atomic.Value(u64) = .init(0),
    last_batch_ns: std.atomic.Value(u64) = .init(0),
    last_batch_freed_bytes: std.atomic.Value(u64) = .init(0),
    /// Writes that hit ENOSPC and asked for space.
    write_reclaims: std.atomic.Value(u64) = .init(0),
    /// ... and failed because only pinned or in-flight data was left.
    write_exhausted: std.atomic.Value(u64) = .init(0),
};

/// Frees space for a write that failed with ENOSPC; returns whether anything
/// was freed. Set by `Evictor.attach`.
pub const Reclaimer = struct {
    ctx: *anyopaque,
    reclaim: *const fn (ctx: *anyopaque, io: std.Io) bool,
};

/// Removes the file of an entry; called with the entry's shard locked.
pub const Remover = struct {
    ctx: *anyopaque,
    remove: *const fn (ctx: *anyopaque, io: std.Io, kind: Kind, digest: cas.Digest) anyerror!void,
};

pub const Tracker = struct {
    allocator: std.mem.Allocator,
    shards: [256]Shard = [_]Shard{.{}} ** 256,
    /// Sum of `diskBytes(size)` over present entries of both kinds.
    disk_bytes: std.atomic.Value(u64) = .init(0),
    counts: [2]std.atomic.Value(u64) = .{ .init(0), .init(0) },
    /// The startup scan finished; until then presence answers come from the
    /// disk and nothing is evicted.
    ready: std.atomic.Value(bool) = .init(false),
    /// Publishing past this wakes `wake` (the evictor).
    high_bytes: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
    low_bytes: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
    min_age_s: std.atomic.Value(u32) = .init(default_min_age_s),
    wake: ?*std.Io.Event = null,
    reclaimer: ?Reclaimer = null,
    pins: Pins,
    stats: Stats = .{},
    /// Tests: a non-zero value replaces the wall clock.
    fake_now: std.atomic.Value(u32) = .init(0),
    /// Tests: the next this-many blob writes fail with ENOSPC.
    test_write_failures: std.atomic.Value(u32) = .init(0),

    pub fn init(allocator: std.mem.Allocator) Tracker {
        return .{ .allocator = allocator, .pins = .{ .allocator = allocator } };
    }

    pub fn deinit(self: *Tracker) void {
        for (&self.shards) |*shard| {
            for (&shard.maps) |*map| map.deinit(self.allocator);
        }
        self.pins.deinit();
        self.* = undefined;
    }

    pub fn now(self: *Tracker, io: std.Io) u32 {
        const fake = self.fake_now.load(.monotonic);
        if (fake != 0) return fake;
        return unixSeconds(io);
    }

    pub fn isReady(self: *const Tracker) bool {
        return self.ready.load(.acquire);
    }

    pub fn count(self: *const Tracker, kind: Kind) u64 {
        return self.counts[@intFromEnum(kind)].load(.monotonic);
    }

    fn shardFor(self: *Tracker, digest: cas.Digest) *Shard {
        return &self.shards[digest.hash[0]];
    }

    /// Marks `digest` as being published: until the matching `endPublish`
    /// the evictor leaves it alone, even if a file with that name already
    /// exists. Call it before checking for or linking the file.
    pub fn beginPublish(self: *Tracker, io: std.Io, kind: Kind, digest: cas.Digest) error{OutOfMemory}!void {
        const at = self.now(io);
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        const gop = try shard.map(kind).getOrPut(self.allocator, digest);
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.publishing += 1;
        gop.value_ptr.access = @max(gop.value_ptr.access, at);
    }

    /// Ends a `beginPublish`. With `ok` the file now exists with `size`
    /// bytes and counts as used now.
    pub fn endPublish(self: *Tracker, io: std.Io, kind: Kind, digest: cas.Digest, size: u64, ok: bool) void {
        const at = self.now(io);
        var grew = false;
        {
            const shard = self.shardFor(digest);
            shard.lock();
            defer shard.unlock();
            const map = shard.map(kind);
            const entry = map.getPtr(digest) orelse return;
            entry.publishing -|= 1;
            if (ok) {
                if (!entry.present) {
                    entry.present = true;
                    entry.size = size;
                    _ = self.disk_bytes.fetchAdd(diskBytes(size), .monotonic);
                    _ = self.counts[@intFromEnum(kind)].fetchAdd(1, .monotonic);
                    grew = true;
                } else if (entry.size != size) {
                    // An ActionCache entry replaced by different bytes.
                    _ = self.disk_bytes.fetchSub(diskBytes(entry.size), .monotonic);
                    _ = self.disk_bytes.fetchAdd(diskBytes(size), .monotonic);
                    entry.size = size;
                    grew = true;
                }
                entry.access = @max(entry.access, at);
            } else if (!entry.present and entry.publishing == 0) {
                _ = map.remove(digest);
            }
        }
        if (ok and kind == .blob) self.pins.noteAdded(io, digest);
        if (grew and self.disk_bytes.load(.monotonic) > self.high_bytes.load(.monotonic)) {
            if (self.wake) |event| event.set(io);
        }
    }

    /// Records a use of `digest`. In memory only. Before the startup scan
    /// finished, an unknown digest gets a placeholder so the scan does not
    /// overwrite this use with the older time on disk.
    pub fn touch(self: *Tracker, io: std.Io, kind: Kind, digest: cas.Digest) void {
        const at = self.now(io);
        const ready = self.isReady();
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        const map = shard.map(kind);
        if (map.getPtr(digest)) |entry| {
            if (entry.access < at) entry.access = at;
        } else if (!ready) {
            map.put(self.allocator, digest, .{ .access = at }) catch {};
        }
    }

    /// Whether `digest` is present, touching it if so; null until the
    /// startup scan finished (ask the disk then).
    pub fn presence(self: *Tracker, io: std.Io, kind: Kind, digest: cas.Digest) ?bool {
        if (!self.isReady()) return null;
        const at = self.now(io);
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        const entry = shard.map(kind).getPtr(digest) orelse return false;
        if (!entry.present) return false;
        if (entry.access < at) entry.access = at;
        return true;
    }

    /// The access time of a present entry (tests and diagnostics).
    pub fn accessTime(self: *Tracker, kind: Kind, digest: cas.Digest) ?u32 {
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        const entry = shard.map(kind).get(digest) orelse return null;
        if (!entry.present) return null;
        return entry.access;
    }

    /// Startup scan: a file found on disk.
    pub fn insertScanned(self: *Tracker, kind: Kind, digest: cas.Digest, size: u64, access: u32) error{OutOfMemory}!void {
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        const gop = try shard.map(kind).getOrPut(self.allocator, digest);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{ .size = size, .access = access, .persisted = access, .present = true };
        } else {
            const entry = gop.value_ptr;
            // Already published during the scan, or still being published.
            if (entry.present or entry.publishing != 0) return;
            entry.* = .{ .size = size, .access = @max(entry.access, access), .persisted = access, .present = true };
        }
        _ = self.disk_bytes.fetchAdd(diskBytes(size), .monotonic);
        _ = self.counts[@intFromEnum(kind)].fetchAdd(1, .monotonic);
    }

    /// Ends the startup scan: drops placeholders of digests that do not
    /// exist and starts answering presence from memory.
    pub fn finishScan(self: *Tracker) void {
        for (&self.shards) |*shard| {
            shard.lock();
            defer shard.unlock();
            for (&shard.maps) |*map| {
                var stale: [64]cas.Digest = undefined;
                while (true) {
                    var n: usize = 0;
                    var it = map.iterator();
                    while (it.next()) |kv| {
                        if (kv.value_ptr.present or kv.value_ptr.publishing != 0) continue;
                        stale[n] = kv.key_ptr.*;
                        n += 1;
                        if (n == stale.len) break;
                    }
                    for (stale[0..n]) |digest| _ = map.remove(digest);
                    if (n < stale.len) break;
                }
            }
        }
        self.ready.store(true, .release);
    }

    /// Removes the entry if it is present, not being published and was last
    /// used before `cutoff`; `remover` deletes the file meanwhile, with the
    /// shard locked, so no concurrent `touch`, `presence` or `beginPublish`
    /// can interleave. Returns the bytes freed, or null when kept.
    pub fn tryRemove(self: *Tracker, io: std.Io, kind: Kind, digest: cas.Digest, cutoff: u32, remover: Remover) ?u64 {
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        const map = shard.map(kind);
        const entry = map.getPtr(digest) orelse return null;
        if (!entry.present or entry.publishing != 0 or entry.access >= cutoff) return null;
        remover.remove(remover.ctx, io, kind, digest) catch |err| switch (err) {
            error.FileNotFound => {},
            else => {
                logLine(io, "removing {s} failed: {s}", .{ @tagName(kind), @errorName(err) });
                return null;
            },
        };
        const bytes = diskBytes(entry.size);
        _ = map.remove(digest);
        _ = self.disk_bytes.fetchSub(bytes, .monotonic);
        _ = self.counts[@intFromEnum(kind)].fetchSub(1, .monotonic);
        return bytes;
    }

    pub const Candidate = struct {
        digest: cas.Digest,
        kind: Kind,
        access: u32,
        bytes: u64,

        fn older(_: void, a: Candidate, b: Candidate) bool {
            return a.access < b.access;
        }
    };

    /// The least recently used present entries last used before `cutoff`
    /// and not in `skip`, oldest first, covering about `want` bytes (more
    /// when they fit in the same access-time bucket). Caller frees.
    pub fn collectCandidates(
        self: *Tracker,
        allocator: std.mem.Allocator,
        cutoff: u32,
        want: u64,
        skip: ?*const std.AutoHashMapUnmanaged(cas.Digest, void),
    ) ![]Candidate {
        const Scan = struct {
            fn eligible(entry: Entry, cutoff_value: u32) bool {
                return entry.present and entry.publishing == 0 and entry.access < cutoff_value;
            }
        };
        // Pass 1: the range of eligible access times.
        var oldest: u32 = std.math.maxInt(u32);
        var newest: u32 = 0;
        for (&self.shards) |*shard| {
            shard.lock();
            defer shard.unlock();
            for (&shard.maps) |*map| {
                var it = map.valueIterator();
                while (it.next()) |entry| {
                    if (!Scan.eligible(entry.*, cutoff)) continue;
                    oldest = @min(oldest, entry.access);
                    newest = @max(newest, entry.access);
                }
            }
        }
        if (oldest > newest) return allocator.alloc(Candidate, 0);

        // Pass 2: bytes per access-time bucket, to find how far back to go.
        const bucket_count = 1024;
        const width: u64 = (@as(u64, newest - oldest) / bucket_count) + 1;
        var buckets = [_]u64{0} ** bucket_count;
        for (&self.shards) |*shard| {
            shard.lock();
            defer shard.unlock();
            for (&shard.maps, 0..) |*map, kind_index| {
                var it = map.iterator();
                while (it.next()) |kv| {
                    if (!Scan.eligible(kv.value_ptr.*, cutoff)) continue;
                    if (kind_index == @intFromEnum(Kind.blob)) {
                        if (skip) |set| if (set.contains(kv.key_ptr.*)) continue;
                    }
                    buckets[(kv.value_ptr.access - oldest) / width] += diskBytes(kv.value_ptr.size);
                }
            }
        }
        var limit: u64 = newest;
        var sum: u64 = 0;
        for (buckets, 0..) |bytes, index| {
            sum += bytes;
            if (sum >= want) {
                limit = oldest + (index + 1) * width - 1;
                break;
            }
        }

        // Pass 3: collect.
        var out: std.ArrayListUnmanaged(Candidate) = .empty;
        errdefer out.deinit(allocator);
        for (&self.shards) |*shard| {
            shard.lock();
            defer shard.unlock();
            for (&shard.maps, 0..) |*map, kind_index| {
                const kind: Kind = @enumFromInt(kind_index);
                var it = map.iterator();
                while (it.next()) |kv| {
                    const entry = kv.value_ptr.*;
                    if (!Scan.eligible(entry, cutoff) or entry.access > limit) continue;
                    if (kind == .blob) {
                        if (skip) |set| if (set.contains(kv.key_ptr.*)) continue;
                    }
                    try out.append(allocator, .{ .digest = kv.key_ptr.*, .kind = kind, .access = entry.access, .bytes = diskBytes(entry.size) });
                }
            }
        }
        std.mem.sort(Candidate, out.items, {}, Candidate.older);
        return out.toOwnedSlice(allocator);
    }

    pub const Stale = struct { kind: Kind, digest: cas.Digest, access: u32 };

    /// Present entries whose access time is more than `slack` newer than
    /// what their file's atime holds. Caller frees.
    fn collectUnpersisted(self: *Tracker, allocator: std.mem.Allocator, slack: u32) ![]Stale {
        var out: std.ArrayListUnmanaged(Stale) = .empty;
        errdefer out.deinit(allocator);
        for (&self.shards) |*shard| {
            shard.lock();
            defer shard.unlock();
            for (&shard.maps, 0..) |*map, kind_index| {
                var it = map.iterator();
                while (it.next()) |kv| {
                    const entry = kv.value_ptr.*;
                    if (!entry.present or entry.access <= entry.persisted +| slack) continue;
                    try out.append(allocator, .{ .kind = @enumFromInt(kind_index), .digest = kv.key_ptr.*, .access = entry.access });
                }
            }
        }
        return out.toOwnedSlice(allocator);
    }

    fn markPersisted(self: *Tracker, kind: Kind, digest: cas.Digest, access: u32) void {
        const shard = self.shardFor(digest);
        shard.lock();
        defer shard.unlock();
        if (shard.map(kind).getPtr(digest)) |entry| entry.persisted = @max(entry.persisted, access);
    }

    /// Called by a writer that hit ENOSPC: true when space was freed and the
    /// write should be retried.
    pub fn reclaimForWrite(self: *Tracker, io: std.Io) bool {
        _ = self.stats.write_reclaims.fetchAdd(1, .monotonic);
        const reclaimer = self.reclaimer orelse return false;
        return reclaimer.reclaim(reclaimer.ctx, io);
    }
};

pub const PinKind = enum(u2) {
    /// The blob itself.
    blob,
    /// A Directory and everything below it.
    tree,
    /// An Action, its Command and its input tree.
    action,
};

pub const PinKey = struct { kind: PinKind, digest: cas.Digest };

/// Reference-counted pins. See the module comment for the protocol.
pub const Pins = struct {
    allocator: std.mem.Allocator,
    mutex: std.Io.Mutex = .init,
    counts: std.AutoHashMapUnmanaged(PinKey, u32) = .empty,
    /// Bumped when a new root is pinned or an unresolved blob appears.
    generation: std.atomic.Value(u64) = .init(0),
    /// Pins held (sum of the counts).
    held: std.atomic.Value(u64) = .init(0),
    /// Actions or Directories a pinned root reaches that were missing when
    /// the evictor expanded it (only during a batch).
    unresolved: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty,
    unresolved_count: std.atomic.Value(usize) = .init(0),

    fn deinit(self: *Pins) void {
        self.counts.deinit(self.allocator);
        self.unresolved.deinit(self.allocator);
    }

    /// Pins `digest`; release the returned pin exactly once (`Pin.release`
    /// is idempotent, so `defer pin.release(io)` is enough).
    pub fn acquire(self: *Pins, io: std.Io, kind: PinKind, digest: cas.Digest) error{OutOfMemory}!Pin {
        const key: PinKey = .{ .kind = kind, .digest = digest };
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const gop = try self.counts.getOrPut(self.allocator, key);
        if (!gop.found_existing) {
            gop.value_ptr.* = 0;
            _ = self.generation.fetchAdd(1, .acq_rel);
        }
        gop.value_ptr.* += 1;
        _ = self.held.fetchAdd(1, .monotonic);
        return .{ .pins = self, .key = key };
    }

    fn releaseKey(self: *Pins, io: std.Io, key: PinKey) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const value = self.counts.getPtr(key) orelse unreachable;
        value.* -= 1;
        if (value.* == 0) _ = self.counts.remove(key);
        _ = self.held.fetchSub(1, .monotonic);
    }

    /// A blob became present: if an expansion was waiting for it, the next
    /// chunk must expand again before deleting anything.
    fn noteAdded(self: *Pins, io: std.Io, digest: cas.Digest) void {
        if (self.unresolved_count.load(.acquire) == 0) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.unresolved.contains(digest)) _ = self.generation.fetchAdd(1, .acq_rel);
    }

    pub fn heldCount(self: *const Pins) u64 {
        return self.held.load(.monotonic);
    }
};

pub const Pin = struct {
    pins: ?*Pins = null,
    key: PinKey = undefined,

    pub const none: Pin = .{};

    pub fn release(self: *Pin, io: std.Io) void {
        const pins = self.pins orelse return;
        self.pins = null;
        pins.releaseKey(io, self.key);
    }
};

/// Pins `digest` in `tracker`'s registry, or returns `Pin.none` without one.
pub fn acquire(tracker: ?*Tracker, io: std.Io, kind: PinKind, digest: cas.Digest) error{OutOfMemory}!Pin {
    const value = tracker orelse return .none;
    return value.pins.acquire(io, kind, digest);
}

pub const Cap = union(enum) {
    /// Of the CAS filesystem's size.
    percent: u8,
    bytes: u64,

    /// `80%`, or a byte count with an optional K, M, G or T suffix (powers
    /// of 1024).
    pub fn parse(text: []const u8) !Cap {
        if (text.len == 0) return error.InvalidCasCap;
        if (text[text.len - 1] == '%') {
            const value = std.fmt.parseInt(u8, text[0 .. text.len - 1], 10) catch return error.InvalidCasCap;
            if (value == 0 or value > 100) return error.InvalidCasCap;
            return .{ .percent = value };
        }
        const suffix = std.ascii.toUpper(text[text.len - 1]);
        const shift: u6 = switch (suffix) {
            'K' => 10,
            'M' => 20,
            'G' => 30,
            'T' => 40,
            else => 0,
        };
        const digits = if (shift == 0) text else text[0 .. text.len - 1];
        const value = std.fmt.parseInt(u64, digits, 10) catch return error.InvalidCasCap;
        if (value == 0) return error.InvalidCasCap;
        const bytes = std.math.shlExact(u64, value, shift) catch return error.InvalidCasCap;
        return .{ .bytes = bytes };
    }

    pub fn format(self: Cap, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .percent => |value| try writer.print("{d}%", .{value}),
            .bytes => |value| try writer.print("{d}", .{value}),
        }
    }
};

pub const Space = struct { total: u64, free: u64 };

pub const Policy = struct {
    /// High watermark: a batch starts above it.
    max_bytes: u64,
    /// A batch stops at or below it.
    low_bytes: u64,
    min_age_s: u32,
    /// Free space below this is critically full (0: never, without statfs).
    critical_free_bytes: u64 = 0,
    /// How much a write that hit ENOSPC asks to free.
    write_reclaim_bytes: u64 = 64 * 1024 * 1024,

    pub fn resolve(cap: Cap, min_age_s: u32, space: ?Space) Policy {
        const max_bytes: u64 = switch (cap) {
            .bytes => |value| value,
            .percent => |value| if (space) |s| s.total / 100 * value else std.math.maxInt(u64),
        };
        var policy: Policy = .{
            .max_bytes = max_bytes,
            .low_bytes = max_bytes / 100 * low_watermark_percent,
            .min_age_s = min_age_s,
        };
        if (space) |s| {
            policy.critical_free_bytes = std.math.clamp(s.total / 50, 16 * 1024 * 1024, 1024 * 1024 * 1024);
            policy.write_reclaim_bytes = std.math.clamp(s.total / 100, 16 * 1024 * 1024, 512 * 1024 * 1024);
        }
        return policy;
    }
};

/// The guest's eviction options from the kernel command line (`serve-vm
/// --cas-max-size` and `--cas-min-age-s`). Malformed values keep defaults.
pub const CmdlineOptions = struct {
    cap: Cap = default_cap,
    min_age_s: u32 = default_min_age_s,

    pub const cap_key = "actiond.cas_max";
    pub const min_age_key = "actiond.cas_min_age_s";

    pub fn parse(cmdline: []const u8) CmdlineOptions {
        var options = CmdlineOptions{};
        var tokens = std.mem.tokenizeAny(u8, cmdline, " \n\t");
        while (tokens.next()) |token| {
            const equals = std.mem.indexOfScalar(u8, token, '=') orelse continue;
            const key = token[0..equals];
            const value = token[equals + 1 ..];
            if (std.mem.eql(u8, key, cap_key)) {
                options.cap = Cap.parse(value) catch options.cap;
            } else if (std.mem.eql(u8, key, min_age_key)) {
                options.min_age_s = std.fmt.parseInt(u32, value, 10) catch options.min_age_s;
            }
        }
        return options;
    }
};

pub const SpaceProbe = struct {
    ctx: ?*anyopaque = null,
    probe: *const fn (ctx: ?*anyopaque, io: std.Io) ?Space,
};

/// The filesystem of `dir` (Linux `fstatfs`; null elsewhere).
pub fn statfsSpace(dir: std.Io.Dir) ?Space {
    if (comptime builtin.os.tag != .linux) return null;
    // struct statfs on 64-bit Linux: f_type, f_bsize, f_blocks, f_bfree,
    // f_bavail, f_files, f_ffree, f_fsid, f_namelen, f_frsize, f_flags,
    // f_spare[4], all 8 bytes wide except f_fsid (two ints).
    var buffer: [16]u64 = undefined;
    const rc = std.os.linux.syscall2(.fstatfs, @as(usize, @bitCast(@as(isize, dir.handle))), @intFromPtr(&buffer));
    if (std.os.linux.errno(rc) != .SUCCESS) return null;
    const block_size = buffer[1];
    return .{ .total = buffer[2] * block_size, .free = buffer[3] * block_size };
}

pub const Mode = enum {
    /// The evictor's periodic check: runs only above the high watermark or
    /// when the disk is critically full.
    background,
    /// A write hit ENOSPC: frees `write_reclaim_bytes`, ignoring the minimum
    /// age.
    write,
};

pub const BatchReport = struct {
    ran: bool = false,
    critical: bool = false,
    freed_bytes: u64 = 0,
    evicted_blobs: u64 = 0,
    evicted_action_results: u64 = 0,
    action_results_dropped: u64 = 0,
    pinned_skips: u64 = 0,
    reached_target: bool = true,
};

pub const Evictor = struct {
    allocator: std.mem.Allocator,
    tracker: *Tracker,
    /// The CAS store (with `tracker`), for reading Action and Directory
    /// protos while expanding pins.
    store: cas.Store,
    /// The ActionCache root (the directory holding `sha256/`), if any.
    ac_root: ?std.Io.Dir = null,
    presence_index: ?*staged_cas_index.Index = null,
    memo: ?*input_prefetch.Memo = null,
    policy: Policy,
    space_probe: ?SpaceProbe = null,
    /// actiondfs's proc file that drops cached dentries of unlinked blobs.
    actiondfs_reclaim_path: ?[]const u8 = null,
    batch_mutex: std.Io.Mutex = .init,
    wake: std.Io.Event = .unset,
    retry_after: u32 = 0,
    last_persist: u32 = 0,
    reclaim_warned: bool = false,
    /// Tests: runs between collecting candidates and deleting them.
    test_after_collect: ?struct { ctx: *anyopaque, call: *const fn (ctx: *anyopaque, io: std.Io) void } = null,

    pub fn init(allocator: std.mem.Allocator, tracker: *Tracker, store: cas.Store, policy: Policy) Evictor {
        return .{ .allocator = allocator, .tracker = tracker, .store = store, .policy = policy };
    }

    /// Makes `tracker` wake this evictor past the cap and ask it for space
    /// on ENOSPC. `self` must not move afterwards.
    pub fn attach(self: *Evictor) void {
        self.tracker.high_bytes.store(self.policy.max_bytes, .monotonic);
        self.tracker.low_bytes.store(self.policy.low_bytes, .monotonic);
        self.tracker.min_age_s.store(self.policy.min_age_s, .monotonic);
        self.tracker.wake = &self.wake;
        self.tracker.reclaimer = .{ .ctx = self, .reclaim = reclaimThunk };
    }

    fn reclaimThunk(ctx: *anyopaque, io: std.Io) bool {
        const self: *Evictor = @ptrCast(@alignCast(ctx));
        const report = self.runBatch(io, .write) catch |err| {
            logLine(io, "reclaiming space for a write failed: {s}", .{@errorName(err)});
            return false;
        };
        return report.freed_bytes != 0;
    }

    /// The evictor thread: scans the CAS, then checks every few seconds
    /// (or when woken) whether a batch is due.
    pub fn run(self: *Evictor, io: std.Io) void {
        self.scan(io) catch |err| {
            logLine(io, "disabled: scanning the CAS failed: {s}", .{@errorName(err)});
            return;
        };
        logLine(io, "tracking {d} blobs and {d} action results, {d} bytes; cap {d} bytes, low watermark {d}, minimum age {d} s", .{
            self.tracker.count(.blob),
            self.tracker.count(.action_result),
            self.tracker.disk_bytes.load(.monotonic),
            self.policy.max_bytes,
            self.policy.low_bytes,
            self.policy.min_age_s,
        });
        self.last_persist = self.tracker.now(io);
        while (true) {
            self.wake.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(tick_s), .clock = .awake } }) catch {};
            self.wake.reset();
            self.tick(io);
        }
    }

    pub fn tick(self: *Evictor, io: std.Io) void {
        const at = self.tracker.now(io);
        if (at -| self.last_persist >= persist_interval_s) {
            self.persistAccessTimes(io);
            self.last_persist = at;
        }
        _ = self.runBatch(io, .background) catch |err| {
            logLine(io, "batch failed: {s}", .{@errorName(err)});
        };
    }

    fn space(self: *Evictor, io: std.Io) ?Space {
        const probe = self.space_probe orelse return null;
        return probe.probe(probe.ctx, io);
    }

    /// Reads every blob and ActionCache entry on disk into the tracker,
    /// then marks it ready.
    pub fn scan(self: *Evictor, io: std.Io) !void {
        scan_blobs: {
            var blobs = self.store.root.openDir(io, "blobs/sha256", .{ .iterate = true }) catch |err| switch (err) {
                error.FileNotFound => break :scan_blobs,
                else => return err,
            };
            defer blobs.close(io);
            var shards = blobs.iterate();
            while (try shards.next(io)) |shard_entry| {
                if (shard_entry.kind != .directory or shard_entry.name.len != cas.digest_shard_hex_len) continue;
                var shard = try blobs.openDir(io, shard_entry.name, .{ .iterate = true });
                defer shard.close(io);
                var files = shard.iterate();
                while (try files.next(io)) |file| {
                    if (file.kind != .file or file.name.len != cas.digest_hex_len) continue;
                    const hash = cas.parseHexHash(file.name) catch continue;
                    const stat = shard.statFile(io, file.name, .{ .follow_symlinks = false }) catch continue;
                    try self.tracker.insertScanned(.blob, .{ .hash = hash, .size_bytes = stat.size }, stat.size, statAccess(stat));
                }
            }
        }
        if (self.ac_root) |ac_root| scan_ac: {
            var entries = ac_root.openDir(io, "sha256", .{ .iterate = true }) catch |err| switch (err) {
                error.FileNotFound => break :scan_ac,
                else => return err,
            };
            defer entries.close(io);
            var files = entries.iterate();
            while (try files.next(io)) |file| {
                if (file.kind != .file) continue;
                const digest = parseActionResultName(file.name) orelse continue;
                const stat = entries.statFile(io, file.name, .{ .follow_symlinks = false }) catch continue;
                try self.tracker.insertScanned(.action_result, digest, stat.size, statAccess(stat));
            }
        }
        self.tracker.finishScan();
    }

    /// Writes access times that moved on by more than an hour back to the
    /// files' atime, so a restarted guest's scan sees them.
    pub fn persistAccessTimes(self: *Evictor, io: std.Io) void {
        const stale = self.tracker.collectUnpersisted(self.allocator, persist_slack_s) catch return;
        defer self.allocator.free(stale);
        var written: usize = 0;
        for (stale) |item| {
            var path_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
            const dir, const path = self.entryPath(item.kind, item.digest, &path_buffer) orelse continue;
            const at: std.Io.Timestamp = .{ .nanoseconds = @as(i96, item.access) * std.time.ns_per_s };
            dir.setTimestamps(io, path, .{ .follow_symlinks = false, .access_timestamp = .{ .new = at } }) catch continue;
            self.tracker.markPersisted(item.kind, item.digest, item.access);
            written += 1;
        }
        if (written != 0) std.log.debug("cas eviction: persisted {d} access times", .{written});
    }

    fn entryPath(self: *Evictor, kind: Kind, digest: cas.Digest, buffer: *[std.Io.Dir.max_path_bytes]u8) ?struct { std.Io.Dir, []const u8 } {
        switch (kind) {
            .blob => {
                const path = cas.blobSubPath(digest, buffer[0..cas.blob_path_len]);
                return .{ self.store.root, path };
            },
            .action_result => {
                const root = self.ac_root orelse return null;
                var hex: [64]u8 = undefined;
                const path = std.fmt.bufPrint(buffer, "sha256/{s}-{d}", .{ digest.formatHex(&hex), digest.size_bytes }) catch return null;
                return .{ root, path };
            },
        }
    }

    fn removeThunk(ctx: *anyopaque, io: std.Io, kind: Kind, digest: cas.Digest) anyerror!void {
        const self: *Evictor = @ptrCast(@alignCast(ctx));
        var path_buffer: [std.Io.Dir.max_path_bytes]u8 = undefined;
        const dir, const path = self.entryPath(kind, digest, &path_buffer) orelse return error.FileNotFound;
        try dir.deleteFile(io, path);
        if (kind == .blob) {
            if (self.presence_index) |index| index.remove(io, digest);
        }
    }

    fn remover(self: *Evictor) Remover {
        return .{ .ctx = self, .remove = removeThunk };
    }

    /// One eviction batch; see `Mode`. Batches never overlap.
    pub fn runBatch(self: *Evictor, io: std.Io, mode: Mode) !BatchReport {
        self.batch_mutex.lockUncancelable(io);
        defer self.batch_mutex.unlock(io);
        var report: BatchReport = .{};
        if (!self.tracker.isReady()) return report;

        const started = std.Io.Clock.awake.now(io);
        const at = self.tracker.now(io);
        const disk = self.space(io);
        const critically_full = if (disk) |s| s.free < self.policy.critical_free_bytes else false;
        const critical = mode == .write or critically_full;
        const used = self.tracker.disk_bytes.load(.monotonic);
        if (mode == .background and !critical) {
            if (used <= self.policy.max_bytes) return report;
            if (at < self.retry_after) return report;
        }
        var need: u64 = used -| self.policy.low_bytes;
        if (critically_full) need = @max(need, (self.policy.critical_free_bytes * 2) -| disk.?.free);
        if (mode == .write) need = @max(need, self.policy.write_reclaim_bytes);
        if (need == 0) return report;
        report.ran = true;
        report.critical = critical;
        const cutoff: u32 = if (critical) at +| 1 else at -| self.policy.min_age_s;

        var protect = Protector.init(self);
        defer protect.deinit();
        // Expand the current pins first so pinned blobs are not collected.
        try protect.expandPending(io);

        const candidates = try self.tracker.collectCandidates(self.allocator, cutoff, need, &protect.protected);
        defer self.allocator.free(candidates);
        if (builtin.is_test) {
            if (self.test_after_collect) |hook| hook.call(hook.ctx, io);
        }

        var evicted: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty;
        defer evicted.deinit(self.allocator);
        var index: usize = 0;
        while (index < candidates.len and report.freed_bytes < need) {
            try protect.lockStable(io);
            defer self.tracker.pins.mutex.unlock(io);
            // The memo may say a subtree is complete; it will not be after
            // this chunk. Cleared under the pin lock: pinned walkers that
            // record entries meanwhile are protected from this chunk.
            if (self.memo) |memo| memo.invalidateAll(io);
            const end = @min(index + chunk_len, candidates.len);
            for (candidates[index..end]) |candidate| {
                if (report.freed_bytes >= need) break;
                if (candidate.kind == .blob and protect.protected.contains(candidate.digest)) {
                    report.pinned_skips += 1;
                    continue;
                }
                const bytes = self.tracker.tryRemove(io, candidate.kind, candidate.digest, cutoff, self.remover()) orelse continue;
                report.freed_bytes += bytes;
                switch (candidate.kind) {
                    .blob => {
                        report.evicted_blobs += 1;
                        try evicted.put(self.allocator, candidate.digest, {});
                    },
                    .action_result => report.evicted_action_results += 1,
                }
            }
            index = end;
        }
        protect.clearUnresolved(io);
        report.reached_target = report.freed_bytes >= need;

        if (report.evicted_blobs != 0) {
            self.reclaimActiondfs(io);
            report.action_results_dropped = self.sweepActionCache(io, &evicted, at);
        }

        const elapsed_ns: u64 = @intCast(@max(started.durationTo(std.Io.Clock.awake.now(io)).nanoseconds, 0));
        const stats = &self.tracker.stats;
        _ = stats.batches.fetchAdd(1, .monotonic);
        if (critical) _ = stats.critical_batches.fetchAdd(1, .monotonic);
        _ = stats.evicted_blobs.fetchAdd(report.evicted_blobs, .monotonic);
        _ = stats.evicted_action_results.fetchAdd(report.evicted_action_results, .monotonic);
        _ = stats.evicted_blob_bytes.fetchAdd(report.freed_bytes, .monotonic);
        _ = stats.action_results_dropped_missing.fetchAdd(report.action_results_dropped, .monotonic);
        _ = stats.pinned_skips.fetchAdd(report.pinned_skips, .monotonic);
        stats.last_batch_ns.store(elapsed_ns, .monotonic);
        stats.last_batch_freed_bytes.store(report.freed_bytes, .monotonic);
        // Entries kept for their age become candidates within the minimum
        // age: never wait longer than that.
        if (mode == .background and !report.reached_target) self.retry_after = at +| @min(stuck_backoff_s, self.policy.min_age_s);

        logLine(io, "{s}{s} batch freed {d} bytes ({d} blobs, {d} action results) in {d} ms; used {d} of {d} bytes (low {d}); {d} pinned skipped; {d} action results dropped{s}", .{
            @tagName(mode),
            if (critical) " critical" else "",
            report.freed_bytes,
            report.evicted_blobs,
            report.evicted_action_results,
            elapsed_ns / std.time.ns_per_ms,
            self.tracker.disk_bytes.load(.monotonic),
            self.policy.max_bytes,
            self.policy.low_bytes,
            report.pinned_skips,
            report.action_results_dropped,
            if (report.reached_target) "" else "; the rest is pinned, being written or used within the minimum age",
        });
        return report;
    }

    fn reclaimActiondfs(self: *Evictor, io: std.Io) void {
        const path = self.actiondfs_reclaim_path orelse return;
        var file = std.Io.Dir.openFileAbsolute(io, path, .{ .mode = .write_only }) catch |err| {
            // A kernel without it keeps evicted blobs it cached allocated.
            if (!self.reclaim_warned) logLine(io, "{s}: {s}; space of evicted blobs actiondfs still caches is freed only as its cache turns over", .{ path, @errorName(err) });
            self.reclaim_warned = true;
            return;
        };
        defer file.close(io);
        file.writeStreamingAll(io, "1\n") catch |err| {
            logLine(io, "{s}: {s}", .{ path, @errorName(err) });
        };
    }

    /// Drops ActionCache entries naming a blob in `evicted` (their outputs,
    /// stdout/stderr and output directory trees; files inside a still
    /// present Tree are checked on read instead). Entries written at or
    /// after `since` are left alone. Returns how many were dropped.
    fn sweepActionCache(self: *Evictor, io: std.Io, evicted: *const std.AutoHashMapUnmanaged(cas.Digest, void), since: u32) u64 {
        const ac_root = self.ac_root orelse return 0;
        var entries = ac_root.openDir(io, "sha256", .{ .iterate = true }) catch return 0;
        defer entries.close(io);
        var doomed: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer doomed.deinit(self.allocator);
        var files = entries.iterate();
        while (files.next(io) catch null) |file| {
            if (file.kind != .file) continue;
            const digest = parseActionResultName(file.name) orelse continue;
            var buffer: [64 * 1024]u8 = undefined;
            const bytes = entries.readFile(io, file.name, &buffer) catch continue;
            if (namesAny(self.allocator, bytes, evicted)) doomed.append(self.allocator, digest) catch break;
        }
        var dropped: u64 = 0;
        for (doomed.items) |digest| {
            if (self.tracker.tryRemove(io, .action_result, digest, since, self.remover()) != null) dropped += 1;
        }
        return dropped;
    }
};

fn statAccess(stat: std.Io.Dir.Stat) u32 {
    const mtime = stat.mtime.nanoseconds;
    const atime = if (stat.atime) |value| value.nanoseconds else mtime;
    return secondsFromNs(@max(atime, mtime));
}

fn secondsFromNs(ns: i96) u32 {
    if (ns <= 0) return 0;
    return std.math.cast(u32, @divTrunc(ns, std.time.ns_per_s)) orelse std.math.maxInt(u32);
}

fn unixSeconds(io: std.Io) u32 {
    return secondsFromNs(std.Io.Clock.real.now(io).nanoseconds);
}

/// `<hex>-<size>`, the ActionCache's file name for an action digest.
pub fn parseActionResultName(name: []const u8) ?cas.Digest {
    if (name.len < cas.digest_hex_len + 2 or name[cas.digest_hex_len] != '-') return null;
    const hash = cas.parseHexHash(name[0..cas.digest_hex_len]) catch return null;
    const size = std.fmt.parseInt(u64, name[cas.digest_hex_len + 1 ..], 10) catch return null;
    return .{ .hash = hash, .size_bytes = size };
}

/// Whether the encoded ActionResult `bytes` names a digest in `set` (see
/// `action_cache.appendNamedDigests`). Undecodable bytes name nothing.
fn namesAny(allocator: std.mem.Allocator, bytes: []const u8, set: *const std.AutoHashMapUnmanaged(cas.Digest, void)) bool {
    var reader = protobuf.Reader.init(bytes);
    var result = reapi.ActionResult.decodeOwned(allocator, &reader) catch return false;
    defer result.deinit(allocator);
    var digests: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer digests.deinit(allocator);
    action_cache.appendNamedDigests(allocator, result, &digests) catch return false;
    for (digests.items) |digest| {
        if (set.contains(digest)) return true;
    }
    return false;
}

/// The digests the current pins reach, built up over one batch. Never
/// shrinks during the batch: a root unpinned meanwhile stays protected.
const Protector = struct {
    evictor: *Evictor,
    protected: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty,
    expanded_roots: std.AutoHashMapUnmanaged(PinKey, void) = .empty,
    expanded_dirs: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty,
    /// Roots or subtrees that could not be expanded because a blob was
    /// missing: retried when it appears.
    unresolved: std.ArrayListUnmanaged(PinKey) = .empty,
    seen_generation: u64 = std.math.maxInt(u64),

    fn init(evictor: *Evictor) Protector {
        return .{ .evictor = evictor };
    }

    fn deinit(self: *Protector) void {
        const allocator = self.evictor.allocator;
        self.protected.deinit(allocator);
        self.expanded_roots.deinit(allocator);
        self.expanded_dirs.deinit(allocator);
        self.unresolved.deinit(allocator);
    }

    /// Expands pins not expanded yet (without holding the pin lock).
    fn expandPending(self: *Protector, io: std.Io) !void {
        const pins = &self.evictor.tracker.pins;
        var pending: std.ArrayListUnmanaged(PinKey) = .empty;
        defer pending.deinit(self.evictor.allocator);
        {
            pins.mutex.lockUncancelable(io);
            defer pins.mutex.unlock(io);
            self.seen_generation = pins.generation.load(.acquire);
            var it = pins.counts.keyIterator();
            while (it.next()) |key| {
                if (self.expanded_roots.contains(key.*)) continue;
                try pending.append(self.evictor.allocator, key.*);
            }
        }
        for (pending.items) |key| {
            try self.expanded_roots.put(self.evictor.allocator, key, {});
            try self.expand(io, key);
        }
        // Unresolved items whose blob has appeared since.
        var index: usize = 0;
        while (index < self.unresolved.items.len) {
            const key = self.unresolved.items[index];
            if (self.evictor.tracker.presence(io, .blob, key.digest) == true) {
                _ = self.unresolved.swapRemove(index);
                if (key.kind == .tree) _ = self.expanded_dirs.remove(key.digest);
                try self.expand(io, key);
            } else index += 1;
        }
    }

    /// Returns holding `pins.mutex` with every current pin expanded and the
    /// unresolved set published, so a blob published meanwhile bumps the
    /// generation.
    fn lockStable(self: *Protector, io: std.Io) !void {
        const pins = &self.evictor.tracker.pins;
        var attempts: usize = 0;
        while (true) : (attempts += 1) {
            if (attempts > 0) try self.expandPending(io);
            pins.mutex.lockUncancelable(io);
            if (pins.generation.load(.acquire) == self.seen_generation and !self.unresolvedPresent(io)) break;
            if (attempts >= 8) {
                // Pins keep arriving: expand while holding the lock (new
                // pins wait for this expansion).
                pins.mutex.unlock(io);
                try self.expandPending(io);
                pins.mutex.lockUncancelable(io);
                if (pins.generation.load(.acquire) == self.seen_generation) break;
            }
            pins.mutex.unlock(io);
        }
        errdefer pins.mutex.unlock(io);
        pins.unresolved.clearRetainingCapacity();
        for (self.unresolved.items) |key| try pins.unresolved.put(pins.allocator, key.digest, {});
        pins.unresolved_count.store(pins.unresolved.count(), .release);
    }

    fn unresolvedPresent(self: *Protector, io: std.Io) bool {
        for (self.unresolved.items) |key| {
            if (self.evictor.tracker.presence(io, .blob, key.digest) == true) return true;
        }
        return false;
    }

    fn clearUnresolved(self: *Protector, io: std.Io) void {
        const pins = &self.evictor.tracker.pins;
        pins.mutex.lockUncancelable(io);
        defer pins.mutex.unlock(io);
        pins.unresolved.clearRetainingCapacity();
        pins.unresolved_count.store(0, .release);
    }

    fn protect(self: *Protector, digest: cas.Digest) !void {
        try self.protected.put(self.evictor.allocator, digest, {});
    }

    fn expand(self: *Protector, io: std.Io, key: PinKey) !void {
        try self.protect(key.digest);
        switch (key.kind) {
            .blob => {},
            .tree => try self.expandTree(io, key.digest),
            .action => {
                const allocator = self.evictor.allocator;
                const bytes = self.evictor.store.readAlloc(io, allocator, key.digest) catch |err| switch (err) {
                    error.FileNotFound, error.InvalidDigestSize => return self.unresolved.append(allocator, key),
                    else => return err,
                };
                defer allocator.free(bytes);
                var reader = protobuf.Reader.init(bytes);
                const action = reapi.Action.decode(&reader) catch return;
                if (action.command_digest) |value| {
                    if (cas.Digest.fromReapi(value)) |digest| try self.protect(digest) else |_| {}
                }
                if (action.input_root_digest) |value| {
                    if (cas.Digest.fromReapi(value)) |digest| try self.expandTree(io, digest) else |_| {}
                }
            },
        }
    }

    fn expandTree(self: *Protector, io: std.Io, root: cas.Digest) !void {
        const allocator = self.evictor.allocator;
        var stack: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer stack.deinit(allocator);
        try stack.append(allocator, root);
        while (stack.pop()) |digest| {
            try self.protect(digest);
            if ((try self.expanded_dirs.getOrPut(allocator, digest)).found_existing) continue;
            if (digest.isEmpty()) continue;
            const bytes = self.evictor.store.readAlloc(io, allocator, digest) catch |err| switch (err) {
                error.FileNotFound, error.InvalidDigestSize => {
                    try self.unresolved.append(allocator, .{ .kind = .tree, .digest = digest });
                    continue;
                },
                else => return err,
            };
            defer allocator.free(bytes);
            var reader = protobuf.Reader.init(bytes);
            var directory = reapi.Directory.decodeOwned(allocator, &reader) catch continue;
            defer directory.deinit(allocator);
            for (directory.files) |file| {
                const value = file.digest orelse continue;
                try self.protect(cas.Digest.fromReapi(value) catch continue);
            }
            for (directory.directories) |child| {
                const value = child.digest orelse continue;
                try stack.append(allocator, cas.Digest.fromReapi(value) catch continue);
            }
        }
    }
};

/// `cas_eviction_*` lines for the guest stats call.
pub fn appendStats(tracker: *Tracker, allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8)) !void {
    const stats = &tracker.stats;
    const text = try std.fmt.allocPrint(allocator,
        \\cas_eviction_bytes_used {d}
        \\cas_eviction_bytes_cap {d}
        \\cas_eviction_bytes_low {d}
        \\cas_eviction_min_age_s {d}
        \\cas_eviction_blobs {d}
        \\cas_eviction_action_results {d}
        \\cas_eviction_pins_held {d}
        \\cas_eviction_batches {d}
        \\cas_eviction_critical_batches {d}
        \\cas_eviction_evicted_blobs {d}
        \\cas_eviction_evicted_bytes {d}
        \\cas_eviction_evicted_action_results {d}
        \\cas_eviction_action_results_dropped_missing {d}
        \\cas_eviction_pinned_skips {d}
        \\cas_eviction_last_batch_ms {d}
        \\cas_eviction_last_batch_freed_bytes {d}
        \\cas_eviction_write_reclaims {d}
        \\cas_eviction_write_exhausted {d}
        \\
    , .{
        tracker.disk_bytes.load(.monotonic),
        tracker.high_bytes.load(.monotonic),
        tracker.low_bytes.load(.monotonic),
        tracker.min_age_s.load(.monotonic),
        tracker.count(.blob),
        tracker.count(.action_result),
        tracker.pins.heldCount(),
        stats.batches.load(.monotonic),
        stats.critical_batches.load(.monotonic),
        stats.evicted_blobs.load(.monotonic),
        stats.evicted_blob_bytes.load(.monotonic),
        stats.evicted_action_results.load(.monotonic),
        stats.action_results_dropped_missing.load(.monotonic),
        stats.pinned_skips.load(.monotonic),
        stats.last_batch_ns.load(.monotonic) / std.time.ns_per_ms,
        stats.last_batch_freed_bytes.load(.monotonic),
        stats.write_reclaims.load(.monotonic),
        stats.write_exhausted.load(.monotonic),
    });
    defer allocator.free(text);
    try out.appendSlice(allocator, text);
}

const testing = std.testing;

const test_block: u64 = block_bytes;

/// A CAS and ActionCache in a temporary directory with a tracker on a fake
/// clock and an attached evictor (not running its thread).
const TestEnv = struct {
    tmp: std.testing.TmpDir,
    cas_dir: std.Io.Dir,
    ac_dir: std.Io.Dir,
    tracker: Tracker,
    store: cas.Store,
    ac: action_cache.Store,
    evictor: Evictor,
    index: staged_cas_index.Index = .{},
    memo: input_prefetch.Memo,

    /// A cap of `max_blocks` 4 KiB blocks, low watermark `low_blocks`.
    fn init(self: *TestEnv, max_blocks: u64, low_blocks: u64, min_age_s: u32) !void {
        const io = testing.io;
        self.tmp = testing.tmpDir(.{});
        self.cas_dir = try self.tmp.dir.createDirPathOpen(io, "cas", .{});
        self.ac_dir = try self.tmp.dir.createDirPathOpen(io, "ac", .{});
        try self.attachTracker(max_blocks, low_blocks, min_age_s);
    }

    /// A fresh tracker and evictor over the same directories (a restart).
    fn attachTracker(self: *TestEnv, max_blocks: u64, low_blocks: u64, min_age_s: u32) !void {
        const io = testing.io;
        self.tracker = Tracker.init(testing.allocator);
        self.tracker.fake_now.store(test_epoch, .monotonic);
        self.store = .{ .root = self.cas_dir, .tracker = &self.tracker };
        try self.store.ensureLayout(io);
        self.ac = .{ .root = self.ac_dir, .tracker = &self.tracker, .blobs = self.store };
        try self.ac.ensureLayout(io);
        self.index = .{ .tracker = &self.tracker };
        self.memo = input_prefetch.Memo.init(testing.allocator);
        self.evictor = Evictor.init(testing.allocator, &self.tracker, self.store, .{
            .max_bytes = max_blocks * test_block,
            .low_bytes = low_blocks * test_block,
            .min_age_s = min_age_s,
            .write_reclaim_bytes = 2 * test_block,
        });
        self.evictor.ac_root = self.ac_dir;
        self.evictor.presence_index = &self.index;
        self.evictor.memo = &self.memo;
        self.evictor.attach();
        try self.evictor.scan(io);
    }

    fn detachTracker(self: *TestEnv) void {
        self.memo.deinit();
        self.index.deinit(testing.io, testing.allocator);
        self.tracker.deinit();
    }

    fn deinit(self: *TestEnv) void {
        self.detachTracker();
        self.cas_dir.close(testing.io);
        self.ac_dir.close(testing.io);
        self.tmp.cleanup();
    }

    fn setNow(self: *TestEnv, seconds: u32) void {
        self.tracker.fake_now.store(seconds, .monotonic);
    }

    fn put(self: *TestEnv, at: u32, comptime fmt: []const u8, args: anytype) !cas.Digest {
        self.setNow(at);
        var buffer: [256]u8 = undefined;
        return self.store.putBytes(testing.io, try std.fmt.bufPrint(&buffer, fmt, args));
    }

    fn putProto(self: *TestEnv, at: u32, value: anytype) !cas.Digest {
        self.setNow(at);
        const bytes = try reapi.encodeAlloc(testing.allocator, value);
        defer testing.allocator.free(bytes);
        return self.store.putBytes(testing.io, bytes);
    }

    /// Whether the blob file exists, without recording a use.
    fn exists(self: *TestEnv, digest: cas.Digest) bool {
        var path_buffer: [cas.blob_path_len]u8 = undefined;
        _ = self.cas_dir.statFile(testing.io, cas.blobSubPath(digest, &path_buffer), .{}) catch return false;
        return true;
    }
};

/// Fake clock base, well after any real file time so restarts can tell
/// persisted access times from file mtimes.
const test_epoch: u32 = 3_000_000_000;

test "a batch starts above the high watermark and evicts the oldest down to the low one" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(10, 8, 100);
    defer env.deinit();

    var blobs: [11]cas.Digest = undefined;
    for (blobs[0..10], 0..) |*digest, i| digest.* = try env.put(test_epoch + @as(u32, @intCast(i)), "blob {d}", .{i});
    try testing.expectEqual(10 * test_block, env.tracker.disk_bytes.load(.monotonic));
    try testing.expect(!env.evictor.wake.isSet());
    env.setNow(test_epoch + 1000);
    // At the cap, not above it: nothing to do.
    try testing.expect(!(try env.evictor.runBatch(io, .background)).ran);

    blobs[10] = try env.put(test_epoch + 10, "blob {d}", .{10});
    try testing.expect(env.evictor.wake.isSet());
    env.setNow(test_epoch + 1000);
    const report = try env.evictor.runBatch(io, .background);
    try testing.expect(report.ran and report.reached_target and !report.critical);
    try testing.expectEqual(@as(u64, 3), report.evicted_blobs);
    try testing.expectEqual(8 * test_block, env.tracker.disk_bytes.load(.monotonic));
    for (blobs, 0..) |digest, i| try testing.expectEqual(i >= 3, env.exists(digest));
    try testing.expectEqual(@as(u64, 3), env.tracker.stats.evicted_blobs.load(.monotonic));
    try testing.expectEqual(@as(u64, 8), env.tracker.count(.blob));
}

test "eviction order follows the last use, not the write" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(10, 8, 100);
    defer env.deinit();

    var blobs: [11]cas.Digest = undefined;
    for (&blobs, 0..) |*digest, i| digest.* = try env.put(test_epoch + @as(u32, @intCast(i)), "blob {d}", .{i});
    // Read the two oldest later: a presence check and an open both count.
    env.setNow(test_epoch + 500);
    try testing.expect(try env.store.has(io, blobs[0]));
    var file = try env.store.openBlob(io, blobs[1]);
    file.close(io);

    env.setNow(test_epoch + 1000);
    _ = try env.evictor.runBatch(io, .background);
    for (blobs, 0..) |digest, i| try testing.expectEqual(i < 2 or i >= 5, env.exists(digest));
}

test "the minimum age keeps recently used blobs unless the disk is critically full" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(10, 8, 100);
    defer env.deinit();

    var blobs: [12]cas.Digest = undefined;
    for (&blobs, 0..) |*digest, i| digest.* = try env.put(test_epoch + @as(u32, @intCast(i)), "blob {d}", .{i});
    // Everything was used within the last 100 s.
    env.setNow(test_epoch + 50);
    var report = try env.evictor.runBatch(io, .background);
    try testing.expect(report.ran and !report.reached_target);
    try testing.expectEqual(@as(u64, 0), report.evicted_blobs);
    for (blobs) |digest| try testing.expect(env.exists(digest));

    // A stuck background batch backs off.
    env.setNow(test_epoch + 51);
    try testing.expect(!(try env.evictor.runBatch(io, .background)).ran);

    // Critically full: the minimum age no longer applies, LRU order does.
    const Full = struct {
        fn probe(_: ?*anyopaque, _: std.Io) ?Space {
            return .{ .total = 1 << 30, .free = 0 };
        }
    };
    env.evictor.space_probe = .{ .probe = Full.probe };
    env.evictor.policy.critical_free_bytes = 2 * test_block;
    report = try env.evictor.runBatch(io, .background);
    try testing.expect(report.ran and report.critical and report.reached_target);
    try testing.expectEqual(@as(u64, 4), report.evicted_blobs);
    for (blobs, 0..) |digest, i| try testing.expectEqual(i >= 4, env.exists(digest));
    try testing.expectEqual(@as(u64, 1), env.tracker.stats.critical_batches.load(.monotonic));
}

/// file_a, file_b in `sub`, `root` = {file_a, sub/}, a Command and an Action.
const TestTree = struct {
    file_a: cas.Digest,
    file_b: cas.Digest,
    sub: cas.Digest,
    root: cas.Digest,
    command: cas.Digest,
    action: cas.Digest,

    fn build(env: *TestEnv, at: u32, comptime tag: []const u8) !TestTree {
        var tree: TestTree = undefined;
        tree.file_a = try env.put(at, tag ++ " file a", .{});
        tree.file_b = try env.put(at, tag ++ " file b", .{});
        var hashes: [5][64]u8 = undefined;
        tree.sub = try env.putProto(at, reapi.Directory{ .files = &.{.{ .name = "b", .digest = tree.file_b.toReapi(&hashes[0]) }} });
        tree.root = try env.putProto(at, reapi.Directory{
            .files = &.{.{ .name = "a", .digest = tree.file_a.toReapi(&hashes[1]) }},
            .directories = &.{.{ .name = "sub", .digest = tree.sub.toReapi(&hashes[2]) }},
        });
        tree.command = try env.putProto(at, reapi.Command{ .arguments = &.{ "/bin/true", tag } });
        tree.action = try env.putProto(at, reapi.Action{
            .command_digest = tree.command.toReapi(&hashes[3]),
            .input_root_digest = tree.root.toReapi(&hashes[4]),
        });
        return tree;
    }

    fn all(self: TestTree) [6]cas.Digest {
        return .{ self.file_a, self.file_b, self.sub, self.root, self.command, self.action };
    }
};

test "pinned blobs, trees and actions survive even a critical batch, and go once released" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(4, 2, 100);
    defer env.deinit();

    const by_action = try TestTree.build(&env, test_epoch, "action");
    const by_tree = try TestTree.build(&env, test_epoch, "tree");
    const lone = try env.put(test_epoch, "lone pinned blob", .{});
    const loose = try env.put(test_epoch, "unpinned", .{});

    var action_pin = try env.tracker.pins.acquire(io, .action, by_action.action);
    defer action_pin.release(io);
    var tree_pin = try env.tracker.pins.acquire(io, .tree, by_tree.root);
    defer tree_pin.release(io);
    var blob_pin = try env.tracker.pins.acquire(io, .blob, lone);
    defer blob_pin.release(io);
    // A second pin on the same root is counted, not replaced.
    var again = try env.tracker.pins.acquire(io, .blob, lone);
    try testing.expectEqual(@as(u64, 4), env.tracker.pins.heldCount());

    env.setNow(test_epoch + 1000);
    env.evictor.policy.write_reclaim_bytes = 1 << 30;
    const report = try env.evictor.runBatch(io, .write);
    try testing.expect(report.critical and !report.reached_target);
    try testing.expect(!env.exists(loose));
    for (by_action.all()) |digest| try testing.expect(env.exists(digest));
    // Only the tree itself is pinned there, not its Command and Action.
    for (by_tree.all()[0..4]) |digest| try testing.expect(env.exists(digest));
    try testing.expect(!env.exists(by_tree.command) and !env.exists(by_tree.action));
    try testing.expect(env.exists(lone));

    again.release(io);
    again.release(io); // idempotent
    try testing.expect(env.exists(lone));
    action_pin.release(io);
    tree_pin.release(io);
    blob_pin.release(io);
    try testing.expectEqual(@as(u64, 0), env.tracker.pins.heldCount());
    _ = try env.evictor.runBatch(io, .write);
    for (by_action.all()) |digest| try testing.expect(!env.exists(digest));
    try testing.expect(!env.exists(lone));
}

test "a pin taken while a batch runs keeps what it reaches" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(4, 2, 100);
    defer env.deinit();
    const tree = try TestTree.build(&env, test_epoch, "late pin");
    env.setNow(test_epoch + 1000);

    // Pinned after the batch chose its candidates, before it deletes them.
    const Hook = struct {
        env: *TestEnv,
        root: cas.Digest,
        pin: Pin = .none,

        fn call(ctx: *anyopaque, hook_io: std.Io) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.pin = self.env.tracker.pins.acquire(hook_io, .tree, self.root) catch unreachable;
        }
    };
    var hook: Hook = .{ .env = &env, .root = tree.root };
    defer hook.pin.release(io);
    env.evictor.test_after_collect = .{ .ctx = &hook, .call = Hook.call };
    env.evictor.policy.write_reclaim_bytes = 1 << 30;
    const report = try env.evictor.runBatch(io, .write);
    try testing.expect(report.pinned_skips >= 4);
    for (tree.all()[0..4]) |digest| try testing.expect(env.exists(digest));
    try testing.expect(!env.exists(tree.command) and !env.exists(tree.action));
}

test "a pinned action that is not local yet is expanded as soon as it is published" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(4, 2, 100);
    defer env.deinit();

    // Its input tree is local, the Action itself is not.
    var hashes: [2][64]u8 = undefined;
    const tree = try TestTree.build(&env, test_epoch, "late");
    // do_not_cache makes it a different Action from the one TestTree stored.
    const action_value = reapi.Action{ .command_digest = tree.command.toReapi(&hashes[0]), .input_root_digest = tree.root.toReapi(&hashes[1]), .do_not_cache = true };
    const action_bytes = try reapi.encodeAlloc(testing.allocator, action_value);
    defer testing.allocator.free(action_bytes);
    const action = cas.Digest.fromBytes(action_bytes);
    var pin = try env.tracker.pins.acquire(io, .action, action);
    defer pin.release(io);

    var protect = Protector.init(&env.evictor);
    defer protect.deinit();
    try protect.lockStable(io);
    env.tracker.pins.mutex.unlock(io);
    try testing.expect(!protect.protected.contains(tree.file_b));
    try testing.expectEqual(@as(usize, 1), env.tracker.pins.unresolved_count.load(.monotonic));
    const generation = env.tracker.pins.generation.load(.monotonic);

    // Publishing the Action bumps the generation; the next chunk expands it.
    _ = try env.store.putBytes(io, action_bytes);
    try testing.expect(env.tracker.pins.generation.load(.monotonic) != generation);
    try protect.lockStable(io);
    env.tracker.pins.mutex.unlock(io);
    for (tree.all()[0..5]) |digest| try testing.expect(protect.protected.contains(digest));
    try testing.expect(protect.protected.contains(action));
    protect.clearUnresolved(io);
    try testing.expectEqual(@as(usize, 0), env.tracker.pins.unresolved_count.load(.monotonic));
}

test "an eviction clears the subtree memo and the presence index" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(1, 1, 100);
    defer env.deinit();

    const old = try env.put(test_epoch, "old", .{});
    const kept = try env.put(test_epoch + 900, "kept", .{});
    try env.index.add(io, testing.allocator, old);
    try env.index.add(io, testing.allocator, kept);
    var visited: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty;
    defer visited.deinit(testing.allocator);
    try visited.put(testing.allocator, cas.Digest.fromBytes("some directory"), {});
    env.memo.insertAll(io, &visited);
    try testing.expectEqual(@as(usize, 1), env.memo.count(io));

    env.setNow(test_epoch + 1000);
    const report = try env.evictor.runBatch(io, .background);
    try testing.expectEqual(@as(u64, 1), report.evicted_blobs);
    try testing.expectEqual(@as(usize, 0), env.memo.count(io));
    try testing.expect(!env.index.contains(io, old));
    try testing.expect(env.index.contains(io, kept));

    // A stale positive (added after its blob went) is not believed either.
    try env.index.add(io, testing.allocator, old);
    try testing.expect(!env.index.contains(io, old));
}

test "a write that hits ENOSPC evicts and retries, and fails RESOURCE_EXHAUSTED when only pinned data is left" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(100, 90, 100_000);
    defer env.deinit();

    // Recent (within the minimum age) but unpinned: a full disk may take it.
    const evictable = try env.put(test_epoch, "evictable", .{});
    env.tracker.test_write_failures.store(1, .monotonic);
    const written = try env.put(test_epoch + 1, "written after a reclaim", .{});
    try testing.expect(env.exists(written));
    try testing.expect(!env.exists(evictable));
    try testing.expectEqual(@as(u64, 1), env.tracker.stats.write_reclaims.load(.monotonic));

    var pin = try env.tracker.pins.acquire(io, .blob, written);
    defer pin.release(io);
    env.tracker.test_write_failures.store(1, .monotonic);
    try testing.expectError(error.CasFull, env.put(test_epoch + 2, "nothing left to evict", .{}));
    try testing.expect(env.exists(written));
    try testing.expectEqual(@as(u64, 1), env.tracker.stats.write_exhausted.load(.monotonic));

    // Without eviction the error stays NoSpaceLeft (also RESOURCE_EXHAUSTED).
    var untracked = env.store;
    untracked.tracker = null;
    try testing.expectError(error.NoSpaceLeft, untracked.noSpace(io, 0));
}

test "access times survive a restart through the files' atime" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(3, 2, 100);
    defer env.deinit();

    const a = try env.put(test_epoch, "a", .{});
    const b = try env.put(test_epoch + 1, "b", .{});
    const c = try env.put(test_epoch + 2, "c", .{});
    env.setNow(test_epoch + 50_000);
    try testing.expect(try env.store.has(io, a));
    env.evictor.persistAccessTimes(io);

    // Restart: a new tracker learns everything from the disk.
    env.detachTracker();
    try env.attachTracker(3, 2, 100);
    try testing.expectEqual(@as(?u32, test_epoch + 50_000), env.tracker.accessTime(.blob, a));
    try testing.expectEqual(@as(?u32, test_epoch + 1), env.tracker.accessTime(.blob, b));
    try testing.expectEqual(3 * test_block, env.tracker.disk_bytes.load(.monotonic));

    _ = try env.put(test_epoch + 50_001, "d", .{});
    env.setNow(test_epoch + 60_000);
    _ = try env.evictor.runBatch(io, .background);
    // b and c were last used long before a.
    try testing.expect(env.exists(a));
    try testing.expect(!env.exists(b) and !env.exists(c));
}

test "ActionCache entries are bounded with the blobs and dropped when a blob they name is evicted" {
    const io = testing.io;
    var env: TestEnv = undefined;
    try env.init(4, 3, 100);
    defer env.deinit();

    var hash: [64]u8 = undefined;
    const output = try env.put(test_epoch, "old output", .{});
    // Recent entry naming the old output; an old entry naming nothing.
    env.setNow(test_epoch + 950);
    const recent_action = cas.Digest.fromBytes("recent action");
    try env.ac.put(io, testing.allocator, recent_action, .{ .output_files = &.{.{ .path = "out", .digest = output.toReapi(&hash) }} });
    env.setNow(test_epoch + 1);
    const old_action = cas.Digest.fromBytes("old action");
    try env.ac.put(io, testing.allocator, old_action, .{ .exit_code = 0 });
    try testing.expectEqual(@as(u64, 2), env.tracker.count(.action_result));
    _ = try env.put(test_epoch + 960, "recent 1", .{});
    _ = try env.put(test_epoch + 961, "recent 2", .{});
    _ = try env.put(test_epoch + 962, "recent 3", .{});

    env.setNow(test_epoch + 1000);
    const report = try env.evictor.runBatch(io, .background);
    try testing.expectEqual(@as(u64, 1), report.evicted_blobs);
    try testing.expectEqual(@as(u64, 1), report.evicted_action_results);
    try testing.expectEqual(@as(u64, 1), report.action_results_dropped);
    try testing.expectEqual(@as(u64, 0), env.tracker.count(.action_result));
    try testing.expect((try env.ac.lookup(io, testing.allocator, recent_action, null)) == null);
    try testing.expect((try env.ac.lookup(io, testing.allocator, old_action, null)) == null);
}

test "Cap parses percentages and sizes, and Policy resolves them against the disk" {
    try testing.expectEqual(Cap{ .percent = 80 }, try Cap.parse("80%"));
    try testing.expectEqual(Cap{ .bytes = 512 * 1024 * 1024 }, try Cap.parse("512M"));
    try testing.expectEqual(Cap{ .bytes = 20 << 30 }, try Cap.parse("20g"));
    try testing.expectEqual(Cap{ .bytes = 4096 }, try Cap.parse("4096"));
    for ([_][]const u8{ "", "0", "0%", "101%", "x", "-1", "%", "99999999999T" }) |text| {
        try testing.expectError(error.InvalidCasCap, Cap.parse(text));
    }
    const space: Space = .{ .total = 10 << 30, .free = 5 << 30 };
    const policy = Policy.resolve(.{ .percent = 80 }, 60, space);
    try testing.expectEqual(@as(u64, (10 << 30) / 100 * 80), policy.max_bytes);
    try testing.expectEqual(policy.max_bytes / 100 * 90, policy.low_bytes);
    try testing.expectEqual(@as(u64, (10 << 30) / 50), policy.critical_free_bytes);
    // Without statfs a percentage cannot be resolved: no cap.
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), Policy.resolve(.{ .percent = 80 }, 60, null).max_bytes);
    try testing.expectEqual(@as(u64, 1 << 20), Policy.resolve(.{ .bytes = 1 << 20 }, 60, null).max_bytes);
}

test "kernel command-line eviction options keep their defaults when absent or malformed" {
    const defaults = CmdlineOptions.parse("console=hvc0 actiond.scheduler=1");
    try testing.expectEqual(default_cap, defaults.cap);
    try testing.expectEqual(default_min_age_s, defaults.min_age_s);
    const set = CmdlineOptions.parse("quiet actiond.cas_max=64M actiond.cas_min_age_s=5\n");
    try testing.expectEqual(Cap{ .bytes = 64 << 20 }, set.cap);
    try testing.expectEqual(@as(u32, 5), set.min_age_s);
    const percent = CmdlineOptions.parse("actiond.cas_max=50%");
    try testing.expectEqual(Cap{ .percent = 50 }, percent.cap);
    const bad = CmdlineOptions.parse("actiond.cas_max=lots actiond.cas_min_age_s=-1");
    try testing.expectEqual(default_cap, bad.cap);
    try testing.expectEqual(default_min_age_s, bad.min_age_s);
}

test "concurrent writes, reads and pins never lose a pinned or recently used blob" {
    var env: TestEnv = undefined;
    const min_age: u32 = 6;
    try env.init(48, 40, min_age);
    defer env.deinit();

    const Shared = struct {
        env: *TestEnv,
        stop: std.atomic.Value(bool) = .init(false),
        violations: std.atomic.Value(u32) = .init(0),
        mutex: std.Io.Mutex = .init,
        recent: [64]cas.Digest = undefined,
        recent_len: usize = 0,
        next_id: std.atomic.Value(u64) = .init(0),

        fn now(self: *@This()) u32 {
            return self.env.tracker.fake_now.load(.monotonic);
        }

        fn remember(self: *@This(), digest: cas.Digest) void {
            self.mutex.lockUncancelable(testing.io);
            defer self.mutex.unlock(testing.io);
            self.recent[self.recent_len % self.recent.len] = digest;
            self.recent_len += 1;
        }

        fn pick(self: *@This(), random: std.Random) ?cas.Digest {
            self.mutex.lockUncancelable(testing.io);
            defer self.mutex.unlock(testing.io);
            if (self.recent_len == 0) return null;
            const len = @min(self.recent_len, self.recent.len);
            return self.recent[random.uintLessThan(usize, len)];
        }

        fn violation(self: *@This(), comptime what: []const u8) void {
            std.debug.print("violation: {s}\n", .{what});
            _ = self.violations.fetchAdd(1, .monotonic);
        }

        fn writer(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                const id = self.next_id.fetchAdd(1, .monotonic);
                var buffer: [64]u8 = undefined;
                const bytes = std.fmt.bufPrint(&buffer, "stress blob {d}", .{id}) catch unreachable;
                const written_at = self.now();
                const digest = self.env.store.putBytes(testing.io, bytes) catch {
                    self.violation("write failed");
                    continue;
                };
                const present = self.env.store.has(testing.io, digest) catch false;
                if (!present and self.now() < written_at + min_age) self.violation("fresh write evicted");
                self.remember(digest);
            }
        }

        fn reader(self: *@This(), seed: u64) void {
            var prng = std.Random.DefaultPrng.init(seed);
            const Seen = struct { digest: cas.Digest, at: u32 };
            var seen: [16]Seen = undefined;
            var seen_len: usize = 0;
            while (!self.stop.load(.acquire)) {
                const digest = self.pick(prng.random()) orelse continue;
                const before = self.now();
                if (self.env.store.has(testing.io, digest) catch false) {
                    seen[seen_len % seen.len] = .{ .digest = digest, .at = before };
                    seen_len += 1;
                }
                for (seen[0..@min(seen_len, seen.len)]) |item| {
                    const present = self.env.store.has(testing.io, item.digest) catch false;
                    if (!present and self.now() < item.at + min_age) self.violation("recently used blob evicted");
                }
            }
        }

        fn pinner(self: *@This(), seed: u64) void {
            var prng = std.Random.DefaultPrng.init(seed);
            while (!self.stop.load(.acquire)) {
                const digest = self.pick(prng.random()) orelse continue;
                var pin = self.env.tracker.pins.acquire(testing.io, .blob, digest) catch continue;
                defer pin.release(testing.io);
                if (!(self.env.store.has(testing.io, digest) catch false)) continue;
                // Hold it across clock ticks well past the minimum age.
                const until = self.now() + 2 * min_age;
                while (self.now() < until and !self.stop.load(.acquire)) {
                    if (!self.env.exists(digest)) {
                        self.violation("pinned blob evicted");
                        break;
                    }
                    std.Thread.yield() catch {};
                }
            }
        }

        fn evictor(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                _ = self.env.evictor.runBatch(testing.io, .background) catch self.violation("batch failed");
                self.env.evictor.retry_after = 0;
            }
        }

        fn clock(self: *@This()) void {
            var ticks: usize = 0;
            while (ticks < 400) : (ticks += 1) {
                _ = self.env.tracker.fake_now.fetchAdd(1, .monotonic);
                std.Io.sleep(testing.io, .fromMilliseconds(2), .awake) catch {};
            }
            self.stop.store(true, .release);
        }
    };

    var shared: Shared = .{ .env = &env };
    var threads: [8]std.Thread = undefined;
    threads[0] = try std.Thread.spawn(.{}, Shared.clock, .{&shared});
    threads[1] = try std.Thread.spawn(.{}, Shared.evictor, .{&shared});
    threads[2] = try std.Thread.spawn(.{}, Shared.writer, .{&shared});
    threads[3] = try std.Thread.spawn(.{}, Shared.writer, .{&shared});
    threads[4] = try std.Thread.spawn(.{}, Shared.reader, .{ &shared, 1 });
    threads[5] = try std.Thread.spawn(.{}, Shared.reader, .{ &shared, 2 });
    threads[6] = try std.Thread.spawn(.{}, Shared.pinner, .{ &shared, 3 });
    threads[7] = try std.Thread.spawn(.{}, Shared.pinner, .{ &shared, 4 });
    for (threads) |thread| thread.join();

    try testing.expectEqual(@as(u32, 0), shared.violations.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), env.tracker.pins.heldCount());
    // The test only means something if eviction actually ran under load.
    try testing.expect(env.tracker.stats.evicted_blobs.load(.monotonic) > 100);
    try testing.expect(shared.next_id.load(.monotonic) > 200);
}
