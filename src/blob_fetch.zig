//! Fetches blobs from the upstream CAS into the local CAS (hybrid task 2.3).
//!
//! Every read-through path (BatchReadBlobs, ByteStream Read, GetTree, input
//! pre-fetch before a local Execute) goes through one `Fetcher`, so that:
//!
//! - A digest is fetched at most once at a time. Several Bazel servers share
//!   this daemon, so concurrent requests for the same digest attach to the
//!   fetch already in flight as additional waiters.
//! - Cancellation is per waiter. A waiter that leaves detaches only itself;
//!   the upstream call is cancelled only when its last waiter has left.
//! - A failed fetch is delivered to the waiters attached at the time and then
//!   forgotten, so a later request starts a fresh fetch. A failure specific
//!   to the blob (NOT_FOUND, a per-blob error status, wrong bytes) is also
//!   kept in `RecentFailures` for a while so FindMissingBlobs reports the
//!   blob missing and Bazel uploads it instead of retrying the fetch forever.
//! - Upstream concurrency is bounded: at most `Config.max_workers` worker
//!   tasks drain a FIFO of fetch jobs.
//! - Fetched bytes are hash-verified (`cas.BlobWriter.finish` with the
//!   expected digest) before they become visible, and only then added to the
//!   presence index, which keeps meaning "present in the local /cas".
//!
//! Small blobs are grouped into BatchReadBlobs calls; larger ones are
//! streamed with ByteStream Read straight into a `cas.BlobWriter`.
//!
//! Like the rest of the server this uses blocking I/O on OS-thread tasks and
//! polls for cancellation.
const std = @import("std");
const cas = @import("cas.zig");
const grpc_call = @import("grpc_call.zig");
const reapi = @import("reapi.zig");
const staged_cas_index = @import("staged_cas_index.zig");
const upstream = @import("upstream.zig");

/// Where and on whose behalf to read upstream: the upstream, the forwarded
/// headers of the Bazel request being served, its instance name and its
/// cancellation token. Everything is borrowed for the duration of a call.
pub const Origin = struct {
    upstream: *upstream.Upstream,
    ctx: *const grpc_call.RequestContext,
    instance_name: []const u8 = "",
    cancellation: ?*const std.atomic.Value(bool) = null,

    pub fn callOptions(self: Origin) upstream.CallOptions {
        return .{
            .ctx = self.ctx,
            .instance_name = self.instance_name,
            .cancellation = self.cancellation,
        };
    }

    pub fn cancelled(self: Origin) bool {
        const token = self.cancellation orelse return false;
        return token.load(.acquire);
    }
};

/// A fetcher plus the origin to fetch from: what a read-through path needs.
pub const ReadThrough = struct {
    fetcher: *Fetcher,
    origin: Origin,
};

/// The outcome for one requested digest.
pub const Result = enum {
    /// The blob is in the local CAS (it was already, or it was fetched).
    local,
    /// The upstream answered that it does not have the blob.
    not_found,
    /// The fetch failed: upstream offline or erroring, a per-blob error, or
    /// bytes that did not match the digest. Nothing was stored.
    unavailable,
};

pub const Config = struct {
    /// Worker tasks, and so concurrent upstream calls, per fetcher.
    max_workers: u32 = 8,
    /// Blobs up to this size are read with BatchReadBlobs; larger ones with
    /// ByteStream Read.
    batch_blob_max_bytes: u64 = 1024 * 1024,
    /// Upper bound on the summed size of one BatchReadBlobs call.
    batch_max_bytes: u64 = 4 * 1024 * 1024,
    batch_max_blobs: usize = 1024,
    /// How often a waiter re-checks its own cancellation token.
    wait_poll: std.Io.Duration = .fromMilliseconds(20),
    /// How long, and for how many digests, a failed fetch is remembered
    /// (`RecentFailures`).
    failure_ttl: std.Io.Duration = .fromSeconds(5 * 60),
    failure_capacity: usize = 4096,
};

/// Digests the upstream answered for but could not deliver: NOT_FOUND,
/// another per-blob error status, or bytes that do not match the digest.
/// FindMissingBlobs reports these missing instead of asking the upstream
/// again, which breaks the loop where the upstream claims a blob, every fetch
/// of it fails, and Bazel, told it is present, never uploads it.
///
/// Transport failures and cancellation are not recorded: they say nothing
/// about the blob, and FindMissingBlobs already reports local misses while
/// the upstream is offline. Bounded by `capacity`; entries expire after `ttl`
/// (`std.Io.Clock.awake`). When full, expired entries are dropped first, then
/// the entry closest to expiry.
pub const RecentFailures = struct {
    ttl: std.Io.Duration,
    capacity: usize,
    mutex: std.Io.Mutex = .init,
    /// Digest to expiry time in awake-clock nanoseconds.
    entries: std.AutoHashMapUnmanaged(cas.Digest, i96) = .empty,

    pub fn init(ttl: std.Io.Duration, capacity: usize) RecentFailures {
        return .{ .ttl = ttl, .capacity = @max(capacity, 1) };
    }

    pub fn deinit(self: *RecentFailures, allocator: std.mem.Allocator) void {
        self.entries.deinit(allocator);
    }

    pub fn record(self: *RecentFailures, io: std.Io, allocator: std.mem.Allocator, digest: cas.Digest) void {
        self.recordAt(io, allocator, digest, nowNs(io));
    }

    /// Whether `digest` failed within the last `ttl`. Forgets it once expired.
    pub fn contains(self: *RecentFailures, io: std.Io, digest: cas.Digest) bool {
        return self.containsAt(io, digest, nowNs(io));
    }

    /// `record` at awake-clock time `now` (nanoseconds).
    pub fn recordAt(self: *RecentFailures, io: std.Io, allocator: std.mem.Allocator, digest: cas.Digest, now: i96) void {
        if (digest.isEmpty()) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (!self.entries.contains(digest) and self.entries.count() >= self.capacity) self.makeRoomLocked(now);
        self.entries.put(allocator, digest, now + self.ttl.nanoseconds) catch {};
    }

    /// `contains` at awake-clock time `now` (nanoseconds).
    pub fn containsAt(self: *RecentFailures, io: std.Io, digest: cas.Digest, now: i96) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const expiry = self.entries.get(digest) orelse return false;
        if (now < expiry) return true;
        _ = self.entries.remove(digest);
        return false;
    }

    pub fn count(self: *RecentFailures, io: std.Io) usize {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.entries.count();
    }

    /// Frees one slot: an expired entry if there is one, else the entry
    /// closest to expiry.
    fn makeRoomLocked(self: *RecentFailures, now: i96) void {
        var victim: ?cas.Digest = null;
        var victim_expiry: i96 = std.math.maxInt(i96);
        var it = self.entries.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.* < victim_expiry) {
                victim_expiry = entry.value_ptr.*;
                victim = entry.key_ptr.*;
                if (victim_expiry <= now) break;
            }
        }
        if (victim) |digest| _ = self.entries.remove(digest);
    }

    fn nowNs(io: std.Io) i96 {
        return std.Io.Clock.awake.now(io).nanoseconds;
    }
};

pub const Fetcher = struct {
    allocator: std.mem.Allocator,
    store: cas.Store,
    index: ?*staged_cas_index.Index,
    config: Config,

    /// Guards `in_flight`, `queue`, `workers` and every `Job`'s
    /// `waiters`, `refs` and `finished`.
    mutex: std.Io.Mutex = .init,
    /// Digests being fetched. An entry is removed when its job finishes or is
    /// abandoned by its last waiter, so a failure never sticks.
    in_flight: std.AutoHashMapUnmanaged(cas.Digest, *Entry) = .empty,
    queue: std.ArrayListUnmanaged(*Job) = .empty,
    workers: u32 = 0,
    group: std.Io.Group = .init,
    /// Digests whose fetch failed for a blob-specific reason; see
    /// `RecentFailures`.
    recent_failures: RecentFailures,

    pub fn init(allocator: std.mem.Allocator, store: cas.Store, index: ?*staged_cas_index.Index, config: Config) Fetcher {
        return .{
            .allocator = allocator,
            .store = store,
            .index = index,
            .config = config,
            .recent_failures = .init(config.failure_ttl, config.failure_capacity),
        };
    }

    /// Whether a fetch of `digest` recently failed for a blob-specific reason,
    /// so FindMissingBlobs should report it missing rather than trust the
    /// upstream's claim to have it.
    pub fn recentlyFailed(self: *Fetcher, io: std.Io, digest: cas.Digest) bool {
        return self.recent_failures.contains(io, digest);
    }

    fn recordFailure(self: *Fetcher, io: std.Io, digest: cas.Digest) void {
        self.recent_failures.record(io, self.allocator, digest);
    }

    /// Cancels every queued and running fetch and waits for the workers. No
    /// `fetch` call may be in progress.
    pub fn deinit(self: *Fetcher, io: std.Io) void {
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            for (self.queue.items) |job| job.cancel.store(true, .release);
            var it = self.in_flight.valueIterator();
            while (it.next()) |entry| entry.*.job.cancel.store(true, .release);
        }
        self.group.await(io) catch self.group.cancel(io);
        std.debug.assert(self.queue.items.len == 0);
        self.queue.deinit(self.allocator);
        self.in_flight.deinit(self.allocator);
        self.recent_failures.deinit(self.allocator);
        self.* = undefined;
    }

    /// Whether `digest` is in the local CAS. Consults the presence index
    /// first and records a positive `store.has` in it.
    pub fn isLocal(self: *Fetcher, io: std.Io, digest: cas.Digest) bool {
        return isLocalIn(io, self.allocator, self.store, self.index, digest);
    }

    /// Forgets that `digest` is local. CAS eviction removes evicted blobs
    /// from the presence index itself (`cas_eviction.Evictor`), and the
    /// index confirms every hit with the eviction tracker, so this is only
    /// needed for blobs removed behind the tracker's back.
    pub fn forget(self: *Fetcher, io: std.Io, digest: cas.Digest) void {
        if (self.index) |index| index.remove(io, digest);
    }

    /// Makes each of `digests` local if the upstream has it and sets
    /// `results[i]` accordingly. Digests already local are not fetched.
    /// Without an `origin` nothing is fetched: digests not local are
    /// `.not_found`. Returns `error.ExecutionCancelled` when
    /// `origin.cancellation` is set while waiting; fetches other requests
    /// also wait for keep going.
    pub fn fetch(
        self: *Fetcher,
        io: std.Io,
        maybe_origin: ?Origin,
        digests: []const cas.Digest,
        results: []Result,
    ) error{ ExecutionCancelled, OutOfMemory }!void {
        std.debug.assert(digests.len == results.len);
        const allocator = self.allocator;

        var pending: std.ArrayListUnmanaged(usize) = .empty;
        defer pending.deinit(allocator);
        for (digests, results, 0..) |digest, *result, slot| {
            if (self.isLocal(io, digest)) {
                result.* = .local;
            } else {
                result.* = .unavailable;
                try pending.append(allocator, slot);
            }
        }
        if (pending.items.len == 0) return;
        const origin = maybe_origin orelse {
            for (pending.items) |slot| results[slot] = .not_found;
            return;
        };
        if (origin.cancelled()) return error.ExecutionCancelled;

        var waits: std.ArrayListUnmanaged(Wait) = .empty;
        defer waits.deinit(allocator);
        try waits.ensureTotalCapacity(allocator, pending.items.len);
        var released: usize = 0;
        defer self.release(io, waits.items[released..]);

        const run_inline = blk: {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            try self.attachLocked(io, origin, digests, pending.items, &waits);
            break :blk self.startWorkersLocked(io);
        };
        if (run_inline) self.workerMain(io);

        for (waits.items, 0..) |wait, index| {
            self.waitFor(io, origin, wait.entry.job) catch |err| {
                released = index;
                return err;
            };
            results[wait.slot] = wait.entry.result;
            // Release as we go so a finished job can be freed early.
            self.release(io, waits.items[index .. index + 1]);
            released = index + 1;
        }
    }

    /// `fetch` for one digest.
    pub fn fetchOne(self: *Fetcher, io: std.Io, origin: ?Origin, digest: cas.Digest) error{ ExecutionCancelled, OutOfMemory }!Result {
        var result: [1]Result = undefined;
        try self.fetch(io, origin, &.{digest}, &result);
        return result[0];
    }

    /// The number of waiters attached to the in-flight fetch of `digest`, or
    /// null when there is none. For tests and diagnostics.
    pub fn waiterCount(self: *Fetcher, io: std.Io, digest: cas.Digest) ?u32 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const entry = self.in_flight.get(digest) orelse return null;
        return entry.job.waiters;
    }

    const Wait = struct {
        slot: usize,
        entry: *Entry,
    };

    /// Attaches the caller to an in-flight fetch for each pending digest,
    /// creating jobs for those not yet in flight.
    fn attachLocked(
        self: *Fetcher,
        io: std.Io,
        origin: Origin,
        digests: []const cas.Digest,
        pending: []const usize,
        waits: *std.ArrayListUnmanaged(Wait),
    ) error{OutOfMemory}!void {
        _ = io;
        const allocator = self.allocator;
        // Digests this call is the first to ask for, deduplicated.
        var fresh: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer fresh.deinit(allocator);
        var fresh_set: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty;
        defer fresh_set.deinit(allocator);
        var deferred: std.ArrayListUnmanaged(usize) = .empty;
        defer deferred.deinit(allocator);

        for (pending) |slot| {
            const digest = digests[slot];
            if (self.in_flight.get(digest)) |entry| {
                attachToEntry(entry);
                waits.appendAssumeCapacity(.{ .slot = slot, .entry = entry });
                continue;
            }
            const seen = try fresh_set.getOrPut(allocator, digest);
            if (!seen.found_existing) try fresh.append(allocator, digest);
            try deferred.append(allocator, slot);
        }
        if (fresh.items.len == 0) return;

        try self.createJobsLocked(origin, fresh.items);
        for (deferred.items) |slot| {
            const entry = self.in_flight.get(digests[slot]).?;
            attachToEntry(entry);
            waits.appendAssumeCapacity(.{ .slot = slot, .entry = entry });
        }
    }

    fn attachToEntry(entry: *Entry) void {
        entry.job.waiters += 1;
        entry.job.refs += 1;
    }

    /// Splits `fresh` into BatchReadBlobs jobs of small blobs and one
    /// ByteStream job per large blob, registers their entries and queues them.
    fn createJobsLocked(self: *Fetcher, origin: Origin, fresh: []const cas.Digest) error{OutOfMemory}!void {
        var batch: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer batch.deinit(self.allocator);
        var batch_bytes: u64 = 0;

        for (fresh) |digest| {
            if (digest.size_bytes > self.config.batch_blob_max_bytes) {
                try self.queueJobLocked(origin, .stream, &.{digest});
                continue;
            }
            if (batch.items.len != 0 and
                (batch.items.len >= self.config.batch_max_blobs or batch_bytes + digest.size_bytes > self.config.batch_max_bytes))
            {
                try self.queueJobLocked(origin, .batch, batch.items);
                batch.clearRetainingCapacity();
                batch_bytes = 0;
            }
            try batch.append(self.allocator, digest);
            batch_bytes += digest.size_bytes;
        }
        if (batch.items.len != 0) try self.queueJobLocked(origin, .batch, batch.items);
    }

    fn queueJobLocked(self: *Fetcher, origin: Origin, kind: Job.Kind, digests: []const cas.Digest) error{OutOfMemory}!void {
        const job = try Job.create(self.allocator, origin, kind, digests);
        errdefer job.destroy(self.allocator);
        try self.in_flight.ensureUnusedCapacity(self.allocator, @intCast(digests.len));
        try self.queue.append(self.allocator, job);
        for (job.entries) |*entry| self.in_flight.putAssumeCapacity(entry.digest, entry);
    }

    /// Starts workers for the queued jobs. Returns true when none could be
    /// started and none is running, in which case the caller drains the
    /// queue on its own thread (already counted as a worker).
    fn startWorkersLocked(self: *Fetcher, io: std.Io) bool {
        while (self.workers < self.config.max_workers and self.workers < self.queue.items.len) {
            self.workers += 1;
            self.group.concurrent(io, workerMain, .{ self, io }) catch {
                self.workers -= 1;
                break;
            };
        }
        if (self.workers != 0) return false;
        self.workers = 1;
        return true;
    }

    fn workerMain(self: *Fetcher, io: std.Io) void {
        while (true) {
            const job = blk: {
                self.mutex.lockUncancelable(io);
                defer self.mutex.unlock(io);
                if (self.queue.items.len == 0) {
                    self.workers -= 1;
                    return;
                }
                break :blk self.queue.orderedRemove(0);
            };
            self.runJob(io, job);
            self.finishJob(io, job);
        }
    }

    fn runJob(self: *Fetcher, io: std.Io, job: *Job) void {
        if (job.cancel.load(.acquire)) return;
        // The job carries its own copy of the starting request's headers:
        // it can outlive that request when other waiters keep it alive.
        const options: upstream.CallOptions = .{
            .ctx = &job.ctx,
            .instance_name = job.instance_name,
            .cancellation = &job.cancel,
        };
        switch (job.kind) {
            .batch => self.runBatch(io, job, options),
            .stream => self.runStream(io, job, options),
        }
    }

    fn runBatch(self: *Fetcher, io: std.Io, job: *Job, options: upstream.CallOptions) void {
        const allocator = self.allocator;
        const hashes = allocator.alloc([64]u8, job.entries.len) catch return;
        defer allocator.free(hashes);
        const digests = allocator.alloc(reapi.Digest, job.entries.len) catch return;
        defer allocator.free(digests);
        for (job.entries, hashes, digests) |entry, *hash, *digest| digest.* = entry.digest.toReapi(hash);

        const reads = job.upstream.batchReadBlobs(io, allocator, options, digests) catch |err| {
            logFetchFailure("BatchReadBlobs", job.entries[0].digest, err);
            return;
        };
        defer upstream.freeBlobReads(allocator, reads);
        if (reads.len != job.entries.len) return;
        for (job.entries, reads) |*entry, read| {
            entry.result = switch (read.status) {
                .ok => self.storeBytes(io, entry.digest, read.data),
                .not_found => .not_found,
                else => .unavailable,
            };
            // A per-blob status that did not deliver the blob.
            if (read.status != .ok) self.recordFailure(io, entry.digest);
        }
    }

    fn storeBytes(self: *Fetcher, io: std.Io, digest: cas.Digest, bytes: []const u8) Result {
        self.store.putKnownBytes(io, digest, bytes) catch |err| {
            logStoreFailure(digest, err);
            if (isBadBytes(err)) self.recordFailure(io, digest);
            return .unavailable;
        };
        return self.markLocal(io, digest);
    }

    fn runStream(self: *Fetcher, io: std.Io, job: *Job, options: upstream.CallOptions) void {
        const entry = &job.entries[0];
        var writer = self.store.beginBlobWriter(io) catch |err| {
            logStoreFailure(entry.digest, err);
            return;
        };
        defer writer.deinit(io);
        var hash: [64]u8 = undefined;
        job.upstream.readBlob(io, self.allocator, options, entry.digest.toReapi(&hash), upstream.blobWriterSink(&writer)) catch |err| {
            switch (err) {
                error.NotFound => entry.result = .not_found,
                else => logFetchFailure("ByteStream Read", entry.digest, err),
            }
            // NOT_FOUND or another status the upstream sent for this blob.
            if (err == error.NotFound or err == error.UpstreamStatus) self.recordFailure(io, entry.digest);
            return;
        };
        _ = writer.finish(io, entry.digest) catch |err| {
            logStoreFailure(entry.digest, err);
            if (isBadBytes(err)) self.recordFailure(io, entry.digest);
            return;
        };
        entry.result = self.markLocal(io, entry.digest);
    }

    fn markLocal(self: *Fetcher, io: std.Io, digest: cas.Digest) Result {
        if (self.index) |index| index.add(io, self.allocator, digest) catch {};
        return .local;
    }

    fn finishJob(self: *Fetcher, io: std.Io, job: *Job) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.removeEntriesLocked(job);
        job.finished = true;
        job.done.set(io);
        self.dropRefLocked(job);
    }

    fn removeEntriesLocked(self: *Fetcher, job: *Job) void {
        for (job.entries) |*entry| {
            const current = self.in_flight.get(entry.digest) orelse continue;
            if (current == entry) _ = self.in_flight.remove(entry.digest);
        }
    }

    fn dropRefLocked(self: *Fetcher, job: *Job) void {
        job.refs -= 1;
        if (job.refs == 0) job.destroy(self.allocator);
    }

    /// Detaches `waits`. A job whose last waiter leaves before it finished is
    /// cancelled and forgotten, so the next request starts a fresh fetch.
    fn release(self: *Fetcher, io: std.Io, waits: []const Wait) void {
        if (waits.len == 0) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        for (waits) |wait| {
            const job = wait.entry.job;
            job.waiters -= 1;
            if (job.waiters == 0 and !job.finished) {
                job.cancel.store(true, .release);
                self.removeEntriesLocked(job);
            }
            self.dropRefLocked(job);
        }
    }

    fn waitFor(self: *Fetcher, io: std.Io, origin: Origin, job: *Job) error{ExecutionCancelled}!void {
        while (!job.done.isSet()) {
            if (origin.cancelled()) return error.ExecutionCancelled;
            job.done.waitTimeout(io, .{ .duration = .{ .raw = self.config.wait_poll, .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => {},
                error.Canceled => return error.ExecutionCancelled,
            };
        }
    }
};

const Entry = struct {
    digest: cas.Digest,
    job: *Job,
    /// Written by the worker before `job.done` is set.
    result: Result = .unavailable,
};

const Job = struct {
    kind: Kind,
    entries: []Entry,
    upstream: upstream.Upstream,
    ctx: grpc_call.RequestContext,
    instance_name: []u8,
    /// Attached waiters. Under `Fetcher.mutex`.
    waiters: u32 = 0,
    /// One per attached waiter plus one for the queue/worker. Under
    /// `Fetcher.mutex`; the job is freed when it reaches zero.
    refs: u32 = 1,
    /// Set by `done`. Under `Fetcher.mutex`.
    finished: bool = false,
    /// Set when the last waiter leaves (or on shutdown); passed to the
    /// upstream call as its cancellation token.
    cancel: std.atomic.Value(bool) = .init(false),
    done: std.Io.Event = .unset,

    const Kind = enum { batch, stream };

    fn create(allocator: std.mem.Allocator, origin: Origin, kind: Kind, digests: []const cas.Digest) error{OutOfMemory}!*Job {
        const job = try allocator.create(Job);
        errdefer allocator.destroy(job);
        const entries = try allocator.alloc(Entry, digests.len);
        errdefer allocator.free(entries);
        // The fetch may outlive the request that started it (other waiters
        // keep it alive after that request is cancelled or finished), so it
        // owns a copy of that request's credentials. Later waiters reuse the
        // first requester's credentials; the daemon serves a single user.
        var ctx = try upstream.cloneContext(allocator, origin.ctx);
        errdefer ctx.deinit(allocator);
        const instance_name = try allocator.dupe(u8, origin.instance_name);

        job.* = .{
            .kind = kind,
            .entries = entries,
            .upstream = origin.upstream.*,
            .ctx = ctx,
            .instance_name = instance_name,
        };
        for (entries, digests) |*entry, digest| entry.* = .{ .digest = digest, .job = job };
        return job;
    }

    fn destroy(self: *Job, allocator: std.mem.Allocator) void {
        self.ctx.deinit(allocator);
        allocator.free(self.instance_name);
        allocator.free(self.entries);
        allocator.destroy(self);
    }
};

/// `Fetcher.isLocal` without a fetcher. `allocator` is the index's allocator.
pub fn isLocalIn(io: std.Io, allocator: std.mem.Allocator, store: cas.Store, index: ?*staged_cas_index.Index, digest: cas.Digest) bool {
    if (digest.isEmpty()) return true;
    if (index) |value| {
        if (value.contains(io, digest)) return true;
    }
    const present = store.has(io, digest) catch false;
    if (present) {
        if (index) |value| value.add(io, allocator, digest) catch {};
    }
    return present;
}

/// Errors from storing fetched bytes that mean the bytes were wrong, as
/// opposed to a local store failure.
fn isBadBytes(err: anyerror) bool {
    return err == error.DigestMismatch or err == error.InvalidDigestSize;
}

fn logFetchFailure(call: []const u8, digest: cas.Digest, err: anyerror) void {
    if (err == error.ExecutionCancelled) return;
    var hash: [64]u8 = undefined;
    std.log.debug("upstream {s} for {s}/{d} failed: {s}", .{ call, digest.formatHex(&hash), digest.size_bytes, @errorName(err) });
}

fn logStoreFailure(digest: cas.Digest, err: anyerror) void {
    var hash: [64]u8 = undefined;
    std.log.warn("blob {s}/{d} from upstream not stored: {s}", .{ digest.formatHex(&hash), digest.size_bytes, @errorName(err) });
}

// --- Tests -----------------------------------------------------------------

const testing = std.testing;
const fake_upstream = @import("fake_upstream.zig");

const TestEnv = struct {
    tmp: testing.TmpDir,
    store: cas.Store,
    index: staged_cas_index.Index = .{},
    fake: fake_upstream.FakeUpstream,
    up: upstream.Upstream,
    ctx: grpc_call.RequestContext = .{},
    fetcher: Fetcher,

    fn init(self: *TestEnv, config: Config) void {
        self.tmp = testing.tmpDir(.{});
        self.store = cas.Store.init(self.tmp.dir);
        self.index = .{};
        self.fake = fake_upstream.FakeUpstream.init(testing.allocator);
        // Keep the upstream offline for the whole test once it fails.
        self.fake.availability.backoff = .{ .initial_ns = std.time.ns_per_s * 3600, .max_ns = std.time.ns_per_s * 3600 };
        self.up = self.fake.interface();
        self.ctx = .{};
        self.fetcher = Fetcher.init(testing.allocator, self.store, &self.index, config);
    }

    fn deinit(self: *TestEnv) void {
        self.fetcher.deinit(testing.io);
        self.index.deinit(testing.io, testing.allocator);
        self.ctx.deinit(testing.allocator);
        self.fake.deinit();
        self.tmp.cleanup();
    }

    fn origin(self: *TestEnv, cancellation: ?*const std.atomic.Value(bool)) Origin {
        return .{ .upstream = &self.up, .ctx = &self.ctx, .cancellation = cancellation };
    }

    /// Stores `data` upstream and returns its local digest.
    fn putUpstream(self: *TestEnv, data: []const u8) !cas.Digest {
        var hash: [64]u8 = undefined;
        return cas.Digest.fromReapi(try self.fake.putBlob(testing.io, data, &hash));
    }

    fn waitForWaiters(self: *TestEnv, digest: cas.Digest, count: u32) !void {
        while ((self.fetcher.waiterCount(testing.io, digest) orelse 0) != count) {
            try testing.io.sleep(.fromMilliseconds(1), .awake);
        }
    }
};

const FetchThread = struct {
    env: *TestEnv,
    digest: cas.Digest,
    cancel: std.atomic.Value(bool) = .init(false),
    outcome: error{ ExecutionCancelled, OutOfMemory }!Result = error.OutOfMemory,
    thread: std.Thread = undefined,

    fn start(self: *FetchThread) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn run(self: *FetchThread) void {
        self.outcome = self.env.fetcher.fetchOne(testing.io, self.env.origin(&self.cancel), self.digest);
    }
};

test "fetch batches small blobs, streams large ones, verifies and indexes them" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 8 });
    defer env.deinit();
    const io = testing.io;

    const small_a = try env.putUpstream("a");
    const small_b = try env.putUpstream("bb");
    const large = try env.putUpstream("a blob larger than eight bytes");
    const local = try env.store.putBytes(io, "already local");
    const absent = cas.Digest.fromBytes("absent");

    const digests = [_]cas.Digest{ small_a, small_b, large, local, absent, cas.Digest.empty() };
    var results: [digests.len]Result = undefined;
    try env.fetcher.fetch(io, env.origin(null), &digests, &results);

    try testing.expectEqualSlices(Result, &.{ .local, .local, .local, .local, .not_found, .local }, &results);
    try testing.expectEqual(@as(u32, 1), env.fake.callCount(.batch_read_blobs));
    try testing.expectEqual(@as(u32, 1), env.fake.callCount(.read_blob));
    for ([_]cas.Digest{ small_a, small_b, large }) |digest| {
        try testing.expect(try env.store.has(io, digest));
        try testing.expect(env.index.contains(io, digest));
    }
    const bytes = try env.store.readAlloc(io, testing.allocator, large);
    defer testing.allocator.free(bytes);
    try testing.expectEqualStrings("a blob larger than eight bytes", bytes);
    try testing.expect(!env.index.contains(io, absent));
    try testing.expect(env.fetcher.waiterCount(io, small_a) == null);

    // Everything is local now: no further upstream calls.
    try env.fetcher.fetch(io, env.origin(null), digests[0..4], results[0..4]);
    try testing.expectEqual(@as(u32, 1), env.fake.callCount(.batch_read_blobs));
    try testing.expectEqual(@as(u32, 1), env.fake.callCount(.read_blob));
}

test "fetch splits batches by count and size" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 4, .batch_max_bytes = 6, .batch_max_blobs = 2 });
    defer env.deinit();
    const io = testing.io;

    const digests = [_]cas.Digest{
        try env.putUpstream("aaaa"),
        try env.putUpstream("bbb"), // 4 + 3 > 6: new batch
        try env.putUpstream("c"),
        try env.putUpstream("d"), // third in a batch of max 2: new batch
    };
    var results: [digests.len]Result = undefined;
    try env.fetcher.fetch(io, env.origin(null), &digests, &results);
    try testing.expectEqualSlices(Result, &.{ .local, .local, .local, .local }, &results);
    try testing.expectEqual(@as(u32, 3), env.fake.callCount(.batch_read_blobs));
}

test "concurrent requests for one digest share one upstream fetch" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 0 });
    defer env.deinit();
    const io = testing.io;
    const digest = try env.putUpstream("shared blob");

    env.fake.setBlocked(.read_blob, true);
    var threads: [4]FetchThread = undefined;
    for (&threads) |*thread| {
        thread.* = .{ .env = &env, .digest = digest };
        try thread.start();
    }
    try env.fake.waitForInFlight(io, .read_blob, 1);
    try env.waitForWaiters(digest, threads.len);
    try testing.expectEqual(@as(u32, 1), env.fake.inFlight(.read_blob));

    env.fake.setBlocked(.read_blob, false);
    for (&threads) |*thread| {
        thread.thread.join();
        try testing.expectEqual(Result.local, try thread.outcome);
    }
    try testing.expectEqual(@as(u32, 1), env.fake.callCount(.read_blob));
    try testing.expect(try env.store.has(io, digest));
}

test "a waiter's cancellation detaches only that waiter" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 0 });
    defer env.deinit();
    const io = testing.io;
    const digest = try env.putUpstream("blob two waiters want");

    env.fake.setBlocked(.read_blob, true);
    var leaving = FetchThread{ .env = &env, .digest = digest };
    var staying = FetchThread{ .env = &env, .digest = digest };
    try leaving.start();
    try staying.start();
    try env.fake.waitForInFlight(io, .read_blob, 1);
    try env.waitForWaiters(digest, 2);

    leaving.cancel.store(true, .release);
    leaving.thread.join();
    try testing.expectError(error.ExecutionCancelled, leaving.outcome);
    try testing.expectEqual(@as(?u32, 1), env.fetcher.waiterCount(io, digest));
    try testing.expectEqual(@as(u32, 1), env.fake.inFlight(.read_blob));

    env.fake.setBlocked(.read_blob, false);
    staying.thread.join();
    try testing.expectEqual(Result.local, try staying.outcome);
    try testing.expectEqual(@as(u32, 1), env.fake.callCount(.read_blob));
}

test "the last waiter leaving cancels the upstream fetch and a later request starts afresh" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 0 });
    defer env.deinit();
    const io = testing.io;
    const digest = try env.putUpstream("abandoned blob");

    env.fake.setBlocked(.read_blob, true);
    var only = FetchThread{ .env = &env, .digest = digest };
    try only.start();
    try env.fake.waitForInFlight(io, .read_blob, 1);
    try env.waitForWaiters(digest, 1);
    only.cancel.store(true, .release);
    only.thread.join();
    try testing.expectError(error.ExecutionCancelled, only.outcome);

    // The upstream call observes the job's cancellation while still blocked.
    while (env.fake.inFlight(.read_blob) != 0) try io.sleep(.fromMilliseconds(1), .awake);
    try testing.expect(env.fetcher.waiterCount(io, digest) == null);
    try testing.expect(!try env.store.has(io, digest));
    // Cancellation is not an upstream failure.
    try testing.expect(env.up.isOnline(io));

    env.fake.setBlocked(.read_blob, false);
    try testing.expectEqual(Result.local, try env.fetcher.fetchOne(io, env.origin(null), digest));
    try testing.expectEqual(@as(u32, 2), env.fake.callCount(.read_blob));
}

test "a failed fetch reaches its waiters and does not poison later requests" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 0 });
    defer env.deinit();
    const io = testing.io;
    const digest = try env.putUpstream("flaky blob");

    env.fake.setBlocked(.read_blob, true);
    env.fake.injectFailure(io, .read_blob, .{ .status = .{ .code = .internal } }, 1);
    var first = FetchThread{ .env = &env, .digest = digest };
    var second = FetchThread{ .env = &env, .digest = digest };
    try first.start();
    try second.start();
    try env.fake.waitForInFlight(io, .read_blob, 1);
    try env.waitForWaiters(digest, 2);
    env.fake.setBlocked(.read_blob, false);
    first.thread.join();
    second.thread.join();
    try testing.expectEqual(Result.unavailable, try first.outcome);
    try testing.expectEqual(Result.unavailable, try second.outcome);
    try testing.expectEqual(@as(u32, 1), env.fake.callCount(.read_blob));
    try testing.expect(!try env.store.has(io, digest));

    try testing.expectEqual(Result.local, try env.fetcher.fetchOne(io, env.origin(null), digest));
    try testing.expectEqual(@as(u32, 2), env.fake.callCount(.read_blob));
}

test "an offline upstream makes fetches unavailable without calling it" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 8 });
    defer env.deinit();
    const io = testing.io;
    const small = try env.putUpstream("small");
    const large = try env.putUpstream("large enough to stream");

    env.fake.setTransportDown(true);
    try testing.expectEqual(Result.unavailable, try env.fetcher.fetchOne(io, env.origin(null), small));
    try testing.expect(!env.up.isOnline(io));
    const calls = env.fake.callCount(.batch_read_blobs);

    var results: [2]Result = undefined;
    try env.fetcher.fetch(io, env.origin(null), &.{ small, large }, &results);
    try testing.expectEqualSlices(Result, &.{ .unavailable, .unavailable }, &results);
    try testing.expectEqual(calls, env.fake.callCount(.batch_read_blobs));
    try testing.expectEqual(@as(u32, 0), env.fake.callCount(.read_blob));
    try testing.expect(!try env.store.has(io, small));
}

test "bytes that do not match the digest are rejected and not cached" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 8 });
    defer env.deinit();
    const io = testing.io;

    const small = cas.Digest.fromBytes("good");
    const large = cas.Digest.fromBytes("a good large blob");
    var small_hash: [64]u8 = undefined;
    var large_hash: [64]u8 = undefined;
    // Same sizes, different bytes: only the hash check can catch these.
    try env.fake.putBlobAs(io, small.toReapi(&small_hash), "evil");
    try env.fake.putBlobAs(io, large.toReapi(&large_hash), "an evil large blob");
    const short = cas.Digest.fromBytes("short");
    var short_hash: [64]u8 = undefined;
    try env.fake.putBlobAs(io, short.toReapi(&short_hash), "shor");

    var results: [3]Result = undefined;
    try env.fetcher.fetch(io, env.origin(null), &.{ small, large, short }, &results);
    try testing.expectEqualSlices(Result, &.{ .unavailable, .unavailable, .unavailable }, &results);
    for ([_]cas.Digest{ small, large, short }) |digest| {
        try testing.expect(!try env.store.has(io, digest));
        try testing.expect(!env.index.contains(io, digest));
    }
    // No temporary files are left behind.
    var blobs = try env.tmp.dir.openDir(io, "blobs/sha256", .{ .iterate = true });
    defer blobs.close(io);
    var it = blobs.iterate();
    while (try it.next(io)) |entry| try testing.expect(std.mem.indexOf(u8, entry.name, ".tmp-") == null);
}

test "blob-specific fetch failures are remembered; transport failures are not" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 8 });
    defer env.deinit();
    const io = testing.io;

    // Same sizes, wrong bytes, through BatchReadBlobs and ByteStream.
    const bad_small = cas.Digest.fromBytes("good");
    const bad_large = cas.Digest.fromBytes("a good large blob");
    var hashes: [2][64]u8 = undefined;
    try env.fake.putBlobAs(io, bad_small.toReapi(&hashes[0]), "evil");
    try env.fake.putBlobAs(io, bad_large.toReapi(&hashes[1]), "a bad large blob!");
    const absent = cas.Digest.fromBytes("absent");
    const fine = try env.putUpstream("fine");
    const status_failed = try env.putUpstream("streamed but refused");

    var results: [4]Result = undefined;
    try env.fetcher.fetch(io, env.origin(null), &.{ bad_small, bad_large, absent, fine }, &results);
    try testing.expectEqualSlices(Result, &.{ .unavailable, .unavailable, .not_found, .local }, &results);
    env.fake.injectFailure(io, .read_blob, .{ .status = .{ .code = .data_loss } }, 1);
    try testing.expectEqual(Result.unavailable, try env.fetcher.fetchOne(io, env.origin(null), status_failed));

    for ([_]cas.Digest{ bad_small, bad_large, absent, status_failed }) |digest| {
        try testing.expect(env.fetcher.recentlyFailed(io, digest));
    }
    try testing.expect(!env.fetcher.recentlyFailed(io, fine));

    // A transport failure says nothing about the blob.
    const unreachable_blob = try env.putUpstream("upstream went away");
    env.fake.setTransportDown(true);
    try testing.expectEqual(Result.unavailable, try env.fetcher.fetchOne(io, env.origin(null), unreachable_blob));
    try testing.expect(!env.fetcher.recentlyFailed(io, unreachable_blob));
    try testing.expectEqual(@as(usize, 4), env.fetcher.recent_failures.count(io));
}

test "RecentFailures expires entries and stays within its capacity" {
    const io = testing.io;
    var failures = RecentFailures.init(.fromNanoseconds(100), 2);
    defer failures.deinit(testing.allocator);
    const a = cas.Digest.fromBytes("a");
    const b = cas.Digest.fromBytes("b");
    const c = cas.Digest.fromBytes("c");
    const d = cas.Digest.fromBytes("d");

    failures.recordAt(io, testing.allocator, cas.Digest.empty(), 0);
    try testing.expectEqual(@as(usize, 0), failures.count(io));

    failures.recordAt(io, testing.allocator, a, 1000);
    failures.recordAt(io, testing.allocator, b, 1010);
    // Full: the entry closest to expiry (a) makes room for c.
    failures.recordAt(io, testing.allocator, c, 1020);
    try testing.expectEqual(@as(usize, 2), failures.count(io));
    try testing.expect(!failures.containsAt(io, a, 1020));
    try testing.expect(failures.containsAt(io, b, 1109));
    try testing.expect(failures.containsAt(io, c, 1109));

    // Expired at exactly ttl after the failure, and forgotten then.
    try testing.expect(!failures.containsAt(io, b, 1110));
    try testing.expectEqual(@as(usize, 1), failures.count(io));
    // An expired entry is dropped before a live one to make room.
    failures.recordAt(io, testing.allocator, a, 1115);
    failures.recordAt(io, testing.allocator, d, 1125);
    try testing.expect(!failures.containsAt(io, c, 1125));
    try testing.expect(failures.containsAt(io, a, 1125));
    try testing.expect(failures.containsAt(io, d, 1125));
}

test "fetches forward a copy of the starting request's credentials and instance name" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 0 });
    defer env.deinit();
    const io = testing.io;
    const digest = try env.putUpstream("credentialed blob");

    var ctx = grpc_call.RequestContext{};
    try ctx.capture(testing.allocator, grpc_call.authorization_header, "Bearer starter");
    var origin = env.origin(null);
    origin.ctx = &ctx;
    origin.instance_name = "main";
    try testing.expectEqual(Result.local, try env.fetcher.fetchOne(io, origin, digest));
    // The request's own copy may go away; the fake saw the fetch's copy.
    ctx.deinit(testing.allocator);
    const auth = (try env.fake.lastAuthorization(io, testing.allocator)).?;
    defer testing.allocator.free(auth);
    try testing.expectEqualStrings("Bearer starter", auth);
    try testing.expectEqualStrings("main", env.fake.last_instance_name);
}

const MultiFetchThread = struct {
    env: *TestEnv,
    digests: []const cas.Digest,
    results: []Result,
    outcome: error{ ExecutionCancelled, OutOfMemory }!void = error.OutOfMemory,

    fn run(self: *MultiFetchThread) void {
        self.outcome = self.env.fetcher.fetch(testing.io, self.env.origin(null), self.digests, self.results);
    }
};

test "upstream concurrency is bounded by max_workers" {
    var env: TestEnv = undefined;
    env.init(.{ .batch_blob_max_bytes = 0, .max_workers = 2 });
    defer env.deinit();
    const io = testing.io;

    var digests: [5]cas.Digest = undefined;
    const payloads = [_][]const u8{ "one", "two", "three", "four", "five" };
    for (&digests, payloads) |*digest, payload| digest.* = try env.putUpstream(payload);
    var results: [digests.len]Result = undefined;

    env.fake.setBlocked(.read_blob, true);
    var fetch_thread = MultiFetchThread{ .env = &env, .digests = &digests, .results = &results };
    const thread = try std.Thread.spawn(.{}, MultiFetchThread.run, .{&fetch_thread});
    try env.fake.waitForInFlight(io, .read_blob, 2);
    for (0..20) |_| {
        try testing.expectEqual(@as(u32, 2), env.fake.inFlight(.read_blob));
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    env.fake.setBlocked(.read_blob, false);
    thread.join();
    try fetch_thread.outcome;
    try testing.expectEqualSlices(Result, &.{ .local, .local, .local, .local, .local }, &results);
    try testing.expectEqual(@as(u32, 5), env.fake.callCount(.read_blob));
}

test "forget drops a digest from the presence index" {
    var env: TestEnv = undefined;
    env.init(.{});
    defer env.deinit();
    const io = testing.io;
    const digest = try env.putUpstream("to be evicted");
    try testing.expectEqual(Result.local, try env.fetcher.fetchOne(io, env.origin(null), digest));
    try testing.expect(env.index.contains(io, digest));
    env.fetcher.forget(io, digest);
    try testing.expect(!env.index.contains(io, digest));
}

test "fetch returns at once when the request is already cancelled" {
    var env: TestEnv = undefined;
    env.init(.{});
    defer env.deinit();
    const io = testing.io;
    const digest = try env.putUpstream("never fetched");
    var cancelled = std.atomic.Value(bool).init(true);
    try testing.expectError(error.ExecutionCancelled, env.fetcher.fetchOne(io, env.origin(&cancelled), digest));
    try testing.expectEqual(@as(u32, 0), env.fake.callCount(.batch_read_blobs));
}
