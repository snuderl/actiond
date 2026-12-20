//! Remote execution backend (hybrid task 3.3): runs a scheduler `Job` on the
//! upstream RBE.
//!
//! 1. Inputs. The Action, its Command and the input tree are walked from the
//!    local CAS; upstream `FindMissingBlobs` is asked in batches and only the
//!    missing blobs are uploaded (`BatchUpdateBlobs` for small ones, ByteStream
//!    `writeBlob` for large ones). Directories whose whole subtree was found
//!    or uploaded are remembered for `memo_ttl_ns` (upstream can evict, so the
//!    memo expires) and skipped by later walks. The Action and Command, when
//!    local and small, are uploaded with the missing blobs without being
//!    checked, so an action whose input tree is memoised costs one
//!    BatchUpdateBlobs and no FindMissingBlobs. A blob missing both locally
//!    and upstream fails the execution with FAILED_PRECONDITION and MISSING
//!    violations, so Bazel uploads it again.
//! 2. Execute. Upstream `Execute` is called with the job's own credentials
//!    (copied from the waiter that created the execution). If the stream
//!    breaks after the upstream named the operation, it is resumed with
//!    `WaitExecution` under the last name seen, at most `max_resumes` times.
//!    Only the final Operation is relayed: the scheduler has already sent
//!    every waiter an Operation with our own name (which WaitExecution needs)
//!    and upstream's intermediate stages only feed Bazel's progress display.
//! 3. Result. Waiters get the upstream's done Operation byte for byte except
//!    for its `name`, which is rewritten at the wire level to ours
//!    (`operations/<hash>-<size>`); ExecuteResponse and ActionResult are never
//!    decoded and re-encoded on that path. A successful, cacheable result
//!    (status OK, exit code 0, `do_not_cache` unset) is recorded in the LOCAL
//!    ActionCache, with the upstream's ActionResult bytes unchanged, so later
//!    requests hit locally. The upstream ActionCache is
//!    never written: RBE does that itself. Outputs stay upstream; the cache
//!    read-through layer fetches them when something reads them.
//! 4. Upstream reporting missing inputs (FAILED_PRECONDITION with MISSING
//!    violations, as a gRPC status or in the ExecuteResponse) drops the memo
//!    for the named digests, re-walks the whole tree without the memo,
//!    reading the directories only the upstream has (which the first walk
//!    trusts, see `walkTree`), uploads what is missing and executes once
//!    more.
//!
//! Errors the scheduler acts on (see `scheduler.zig`, fallbacks):
//! - `error.RemoteUnavailable`: the upstream is offline or unreachable, or
//!   said UNAVAILABLE, before it accepted the action.
//! - `error.RemoteRejected`: the upstream refused the action before running
//!   it (an error status on the call, or a done Operation whose status says
//!   it never ran: INVALID_ARGUMENT, FAILED_PRECONDITION, UNIMPLEMENTED,
//!   PERMISSION_DENIED, UNAUTHENTICATED, RESOURCE_EXHAUSTED without a result).
//!   `status` holds the upstream's status.
//! - `error.RemoteStreamLost`: a stream that broke after the action was
//!   accepted and could not be resumed.
//! - `error.RemoteInfrastructure`: a done Operation without an ActionResult
//!   whose status says the executor failed (INTERNAL, UNKNOWN, ABORTED):
//!   the action did not produce a result of its own. `status` holds it.
//! - Anything else is final, including a result with a non-zero exit and a
//!   DEADLINE_EXCEEDED (the action's own timeout).
const std = @import("std");
const action_cache = @import("action_cache.zig");
const action_executor = @import("action_executor.zig");
const cas = @import("cas.zig");
const grpc_call = @import("grpc_call.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");
const scheduler = @import("scheduler.zig");
const slot_pool = @import("slot_pool.zig");
const upstream = @import("upstream.zig");

pub const Error = error{
    RemoteUnavailable,
    RemoteRejected,
    RemoteStreamLost,
    RemoteInfrastructure,
    /// Inputs missing both locally and upstream; `status` carries MISSING
    /// violations.
    MissingInputs,
    InvalidUpstreamOperation,
};

pub const default_memo_ttl_ns: u64 = 30 * std.time.ns_per_min;

pub const Config = struct {
    upstream: upstream.Upstream,
    blob_store: cas.Store,
    /// The local ActionCache that successful remote results are recorded in.
    result_store: ?action_cache.Store = null,
    /// How long a directory known to be complete upstream is trusted.
    memo_ttl_ns: u64 = default_memo_ttl_ns,
    /// Above this many entries expired ones are pruned, then all are dropped.
    memo_max_entries: usize = 1 << 20,
    clock: slot_pool.Clock = .awake,
    /// Digests per upstream FindMissingBlobs call.
    find_missing_batch: usize = 1000,
    /// Blobs up to this size go through BatchUpdateBlobs, larger ones
    /// through ByteStream Write.
    small_blob_max_bytes: usize = 1 << 20,
    /// Payload bytes per BatchUpdateBlobs call (BuildBuddy accepts 4 MiB
    /// messages).
    batch_max_bytes: usize = 2 << 20,
    /// WaitExecution attempts after the Operation stream breaks.
    max_resumes: u32 = 3,
    /// How long a resume waits for the upstream's offline backoff to pass.
    resume_max_wait_ms: u32 = 60_000,
};

pub const Stats = struct {
    executes: u64 = 0,
    resumes: u64 = 0,
    blobs_checked: u64 = 0,
    blobs_uploaded: u64 = 0,
    bytes_uploaded: u64 = 0,
    memo_hits: u64 = 0,
    /// Executions whose inputs needed no FindMissingBlobs call: the input
    /// tree was memoised, the Action and Command were uploaded blind, and
    /// remembered upstream answers covered the rest.
    find_missing_skipped: u64 = 0,
    /// Input blobs whose upstream presence came from a remembered answer
    /// (`upstream.BlobPresence`) instead of a FindMissingBlobs call.
    presence_answers: u64 = 0,
    /// Input Directories read from the upstream because the local CAS
    /// lacked them, so the walk could check their subtrees.
    upstream_directory_reads: u64 = 0,
    /// Input Directories the local CAS lacked that a first attempt trusted
    /// the upstream to hold with their subtrees (see `walkTree`).
    upstream_directories_trusted: u64 = 0,
    missing_input_retries: u64 = 0,
    local_ac_writes: u64 = 0,
    /// Time (`Config.clock` ns, summed over executions) spent making sure
    /// the upstream has the inputs: tree walk, FindMissingBlobs, uploads.
    inputs_ns: u64 = 0,
    /// Time from sending Execute until the done Operation arrived,
    /// resumes and missing-input recoveries included.
    execute_ns: u64 = 0,
    /// Time recording successful results in the local ActionCache.
    record_ns: u64 = 0,
};

/// Status codes that, without an ActionResult, mean the upstream refused the
/// action before running it.
const rejection_codes = [_]reapi.StatusCode{
    .invalid_argument,
    .failed_precondition,
    .unimplemented,
    .permission_denied,
    .unauthenticated,
    .resource_exhausted,
};

pub const RemoteBackend = struct {
    allocator: std.mem.Allocator,
    config: Config,
    mutex: std.Io.Mutex = .init,
    /// Directory digest -> expiry (`config.clock` ns): the directory and its
    /// whole subtree were present upstream when last checked, except for
    /// subdirectories a first attempt trusted (see `walkTree`).
    memo: std.AutoHashMapUnmanaged(cas.Digest, i64) = .empty,
    stats: Stats = .{},

    pub fn init(allocator: std.mem.Allocator, config: Config) RemoteBackend {
        return .{ .allocator = allocator, .config = config };
    }

    pub fn deinit(self: *RemoteBackend) void {
        self.memo.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn backend(self: *RemoteBackend) scheduler.Backend {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn snapshotStats(self: *RemoteBackend, io: std.Io) Stats {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.stats;
    }

    pub fn appendStats(self: *RemoteBackend, io: std.Io, allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8)) !void {
        const stats = self.snapshotStats(io);
        inline for (@typeInfo(Stats).@"struct".fields) |field| {
            const line = try std.fmt.allocPrint(allocator, "remote_execute_{s} {d}\n", .{ field.name, @field(stats, field.name) });
            defer allocator.free(line);
            try out.appendSlice(allocator, line);
        }
    }

    const vtable: scheduler.Backend.VTable = .{ .execute = execute };

    fn execute(
        ptr: *anyopaque,
        io: std.Io,
        allocator: std.mem.Allocator,
        job: *const scheduler.Job,
        cancellation: *const std.atomic.Value(bool),
        status: *grpc_call.ResponseStatus,
    ) anyerror![]u8 {
        const self: *RemoteBackend = @ptrCast(@alignCast(ptr));
        self.bump(io, .executes, 1);
        const options = upstream.CallOptions{
            .ctx = job.ctx,
            .instance_name = job.request.instance_name,
            .cancellation = cancellation,
            .status = status,
        };
        var action: ?action_executor.LoadedAction = action_executor.loadAction(io, allocator, self.config.blob_store, job.action_digest) catch null;
        defer if (action) |*loaded| loaded.deinit(allocator);
        var loaded_action: ?reapi.Action = if (action) |loaded| loaded.action else null;

        const inputs_started = self.config.clock.now(io);
        try self.ensureInputs(io, allocator, options, job.action_digest, loaded_action, .use_memo);
        const execute_started = self.config.clock.now(io);
        self.bump(io, .inputs_ns, elapsedNs(inputs_started, execute_started));
        // Set once the done Operation arrived; error paths end at return.
        var execute_ended: ?i64 = null;
        defer self.bump(io, .execute_ns, elapsedNs(execute_started, execute_ended orelse self.config.clock.now(io)));
        var retried = false;
        while (true) {
            const done = self.executeUpstream(io, allocator, options, job) catch |err| switch (err) {
                error.UpstreamMissingInputs => {
                    if (retried) {
                        self.diagnoseMissingAgain(io, allocator, options, job.action_digest, loaded_action, status.details_bin);
                        return error.RemoteRejected;
                    }
                    retried = true;
                    if (action == null) {
                        action = self.loadUpstreamAction(io, allocator, options, job.action_digest);
                        loaded_action = if (action) |loaded| loaded.action else null;
                    }
                    try self.recoverMissing(io, allocator, options, job.action_digest, loaded_action, status.details_bin);
                    continue;
                },
                else => return err,
            };
            defer allocator.free(done);
            switch (try classifyDone(allocator, done, status)) {
                .success => {
                    const record_started = self.config.clock.now(io);
                    execute_ended = record_started;
                    self.recordLocally(io, allocator, job.action_digest, loaded_action, done, cancellation);
                    self.bump(io, .record_ns, elapsedNs(record_started, self.config.clock.now(io)));
                    return rewriteOperationName(allocator, done, job.operation_name);
                },
                .unavailable => return error.RemoteUnavailable,
                .infrastructure => {
                    var hash: [64]u8 = undefined;
                    std.log.warn("upstream executor failed on action {s}/{d} without a result: code={t} message=\"{s}\"", .{ job.action_digest.formatHex(&hash), job.action_digest.size_bytes, status.code orelse .unknown, status.message[0..@min(status.message.len, 300)] });
                    return error.RemoteInfrastructure;
                },
                .rejected => {
                    var hash: [64]u8 = undefined;
                    std.log.warn("upstream rejected action {s}/{d}: code={t} message=\"{s}\"", .{ job.action_digest.formatHex(&hash), job.action_digest.size_bytes, status.code orelse .unknown, status.message[0..@min(status.message.len, 300)] });
                    return error.RemoteRejected;
                },
                .missing => {
                    if (retried) {
                        self.diagnoseMissingAgain(io, allocator, options, job.action_digest, loaded_action, status.details_bin);
                        return error.RemoteRejected;
                    }
                    retried = true;
                    if (action == null) {
                        action = self.loadUpstreamAction(io, allocator, options, job.action_digest);
                        loaded_action = if (action) |loaded| loaded.action else null;
                    }
                    try self.recoverMissing(io, allocator, options, job.action_digest, loaded_action, status.details_bin);
                },
            }
        }
    }

    /// Reads the Action from the upstream, for an action Bazel never sent us
    /// (our union FindMissingBlobs said the upstream has it). Recovering from
    /// a missing input needs its input root: the upstream can hold the Action
    /// and the top of its tree but not every Directory below, and the missing
    /// ones may exist only in the local CAS. Null when the upstream cannot
    /// supply it; recovery then only re-checks the Action itself.
    fn loadUpstreamAction(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        options: upstream.CallOptions,
        digest: cas.Digest,
    ) ?action_executor.LoadedAction {
        var hash: [64]u8 = undefined;
        const request = [_]reapi.Digest{digest.toReapi(&hash)};
        var status: grpc_call.ResponseStatus = .{};
        defer status.deinit(allocator);
        var read_options = options;
        read_options.status = &status;
        const reads = self.config.upstream.batchReadBlobs(io, allocator, read_options, &request) catch return null;
        defer upstream.freeBlobReads(allocator, reads);
        if (reads.len != 1 or reads[0].status != .ok) return null;
        const data = reads[0].data;
        if (data.len != digest.size_bytes or !cas.Digest.fromBytes(data).eql(digest)) return null;
        const bytes = allocator.dupe(u8, data) catch return null;
        var reader = protobuf.Reader.init(bytes);
        const decoded = reapi.Action.decodeOwned(allocator, &reader) catch {
            allocator.free(bytes);
            return null;
        };
        return .{ .bytes = bytes, .action = decoded };
    }

    // --- Inputs --------------------------------------------------------------

    const MemoMode = enum { use_memo, ignore_memo };

    /// Makes sure the upstream has the Action, Command and input tree.
    fn ensureInputs(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        options: upstream.CallOptions,
        action_digest: cas.Digest,
        action: ?reapi.Action,
        mode: MemoMode,
    ) !void {
        var walk = Walk{ .allocator = allocator };
        defer walk.deinit();
        // The Action and Command are new for almost every action and small:
        // when they are local they are uploaded without asking, so an action
        // whose input tree is memoised needs no FindMissingBlobs round trip.
        // An Action we could not load is one Bazel did not send because our
        // union FindMissingBlobs had just found it upstream: on the first
        // attempt it is not checked again (one upstream round trip per
        // action, ~180 ms to BuildBuddy). Should the upstream have lost it
        // since, Execute answers MISSING and the retry (`ignore_memo`)
        // checks it.
        var blind: [2]cas.Digest = undefined;
        var blind_len: usize = 0;
        if (action) |value| {
            if (mode == .use_memo) {
                if (try self.uploadBlind(io, &walk, action_digest)) {
                    blind[blind_len] = action_digest;
                    blind_len += 1;
                }
                if (value.command_digest) |reapi_digest| {
                    const digest = try cas.Digest.fromReapi(reapi_digest);
                    if (try self.uploadBlind(io, &walk, digest)) {
                        blind[blind_len] = digest;
                        blind_len += 1;
                    }
                }
            }
        }
        if (action != null or mode == .ignore_memo) try walk.add(action_digest);
        if (action) |value| {
            if (value.command_digest) |digest| try walk.add(try cas.Digest.fromReapi(digest));
            if (value.input_root_digest) |digest| try self.walkTree(io, allocator, &walk, try cas.Digest.fromReapi(digest), mode, options);
        }
        if (options.cancelled()) return error.ExecutionCancelled;
        self.bump(io, .blobs_checked, walk.candidates.items.len);

        var missing: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer missing.deinit(allocator);
        // On the first attempt, what the upstream answered moments ago (the
        // union FindMissingBlobs Bazel's check went through, or an earlier
        // action's) stands in for asking again. Only a remembered "missing"
        // for a blob we hold is used: one we lack is asked about, so that an
        // input is reported absent only on a fresh answer.
        var ask: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer ask.deinit(allocator);
        const presence = if (mode == .use_memo) self.config.upstream.blob_presence else null;
        if (presence) |known| {
            var answered: u64 = 0;
            for (walk.candidates.items) |digest| switch (known.lookup(io, options.instance_name, digest)) {
                .unknown => try ask.append(allocator, digest),
                .present => answered += 1,
                .missing => if (self.config.blob_store.has(io, digest) catch false) {
                    answered += 1;
                    try missing.append(allocator, digest);
                } else try ask.append(allocator, digest),
            };
            self.bump(io, .presence_answers, answered);
        } else {
            try ask.appendSlice(allocator, walk.candidates.items);
        }
        if (ask.items.len == 0) {
            self.bump(io, .find_missing_skipped, 1);
        } else {
            try self.findMissing(io, allocator, options, ask.items, &missing);
        }

        var absent: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer absent.deinit(allocator);
        for (missing.items) |digest| {
            if (!(self.config.blob_store.has(io, digest) catch false)) try absent.append(allocator, digest);
        }
        if (absent.items.len != 0) {
            try setMissingStatus(allocator, options.status.?, absent.items);
            return error.MissingInputs;
        }
        try missing.appendSlice(allocator, blind[0..blind_len]);
        try self.upload(io, allocator, options, missing.items);
        if (!walk.incomplete) self.remember(io, walk.directories.items);
    }

    /// Whether `digest` is uploaded without a FindMissingBlobs check: small
    /// and in the local CAS. Marks it seen so the walk does not check it.
    fn uploadBlind(self: *RemoteBackend, io: std.Io, walk: *Walk, digest: cas.Digest) !bool {
        if (digest.size_bytes == 0 or digest.size_bytes > self.config.small_blob_max_bytes) return false;
        if (walk.seen.contains(digest)) return false;
        if (!(self.config.blob_store.has(io, digest) catch false)) return false;
        try walk.seen.put(walk.allocator, digest, {});
        return true;
    }

    /// Breadth-first over the input tree. A memoised directory is neither
    /// checked nor descended into.
    ///
    /// A directory the local CAS lacks is one Bazel did not upload because
    /// our union FindMissingBlobs found it upstream. On the first attempt
    /// (`use_memo`) it is trusted with its subtree: neither checked nor
    /// read. Reading it costs one upstream round trip per tree level, and
    /// the external trees every JVM action has (JDK, Maven jars) are many
    /// levels deep: on a large JVM build with new action keys that was 1.75 s
    /// per action and doubled the build. The trust can be wrong (an earlier
    /// partial upload, eviction below a directory the upstream kept): the
    /// upstream then fails Execute with MISSING and the retry walks with
    /// `ignore_memo`, which reads such directories from the upstream and
    /// checks their subtrees, since the blobs below may exist only here.
    /// There a directory neither side has is still checked upstream (it then
    /// fails as missing) but cannot be descended into, so nothing from that
    /// walk is memoised. Goes one level at a time so the upstream reads of a
    /// level share one BatchReadBlobs.
    fn walkTree(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        walk: *Walk,
        root: cas.Digest,
        mode: MemoMode,
        options: upstream.CallOptions,
    ) !void {
        var level: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer level.deinit(allocator);
        var next_level: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer next_level.deinit(allocator);
        var contents: std.ArrayListUnmanaged(?[]u8) = .empty;
        defer contents.deinit(allocator);
        defer freeContents(allocator, contents.items);
        try next_level.append(allocator, root);
        const now = self.config.clock.now(io);
        while (next_level.items.len != 0) {
            if (options.cancelled()) return error.ExecutionCancelled;
            level.clearRetainingCapacity();
            for (next_level.items) |digest| {
                if (!try walk.visitDirectory(digest)) continue;
                if (mode == .use_memo and self.memoFresh(io, digest, now)) {
                    self.bump(io, .memo_hits, 1);
                    continue;
                }
                if (mode == .use_memo and !digest.isEmpty() and !(self.config.blob_store.has(io, digest) catch false)) {
                    self.bump(io, .upstream_directories_trusted, 1);
                    continue;
                }
                try walk.add(digest);
                try walk.directories.append(allocator, digest);
                if (digest.isEmpty()) continue;
                try level.append(allocator, digest);
            }
            next_level.clearRetainingCapacity();

            freeContents(allocator, contents.items);
            contents.clearRetainingCapacity();
            try contents.appendNTimes(allocator, null, level.items.len);
            for (level.items, contents.items) |digest, *bytes| {
                bytes.* = self.config.blob_store.readAlloc(io, allocator, digest) catch null;
            }
            try self.readUpstreamDirectories(io, allocator, options, level.items, contents.items);

            for (contents.items) |maybe_bytes| {
                const bytes = maybe_bytes orelse {
                    walk.incomplete = true;
                    continue;
                };
                var reader = protobuf.Reader.init(bytes);
                var directory = reapi.Directory.decodeOwned(allocator, &reader) catch {
                    walk.incomplete = true;
                    continue;
                };
                defer directory.deinit(allocator);
                for (directory.files) |file| {
                    const file_digest = file.digest orelse continue;
                    try walk.add(try cas.Digest.fromReapi(file_digest));
                }
                for (directory.directories) |child| {
                    const child_digest = child.digest orelse continue;
                    try next_level.append(allocator, try cas.Digest.fromReapi(child_digest));
                }
            }
        }
    }

    /// Fills each null `contents[i]` with Directory `digests[i]` read from
    /// the upstream (one BatchReadBlobs, digest-checked); entries the
    /// upstream cannot supply stay null. Leaves `options.status` alone: the
    /// caller decides what a miss means.
    fn readUpstreamDirectories(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        options: upstream.CallOptions,
        digests: []const cas.Digest,
        contents: []?[]u8,
    ) error{ OutOfMemory, ExecutionCancelled }!void {
        var wanted: std.ArrayListUnmanaged(usize) = .empty;
        defer wanted.deinit(allocator);
        for (contents, 0..) |bytes, index| {
            if (bytes == null) try wanted.append(allocator, index);
        }
        if (wanted.items.len == 0) return;
        const hashes = try allocator.alloc([64]u8, wanted.items.len);
        defer allocator.free(hashes);
        const request = try allocator.alloc(reapi.Digest, wanted.items.len);
        defer allocator.free(request);
        for (wanted.items, hashes, request) |index, *hash, *digest| digest.* = digests[index].toReapi(hash);

        var status: grpc_call.ResponseStatus = .{};
        defer status.deinit(allocator);
        var read_options = options;
        read_options.status = &status;
        const reads = self.config.upstream.batchReadBlobs(io, allocator, read_options, request) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ExecutionCancelled => return error.ExecutionCancelled,
            else => return,
        };
        defer upstream.freeBlobReads(allocator, reads);
        if (reads.len != wanted.items.len) return;
        var read: u64 = 0;
        for (wanted.items, reads) |index, result| {
            if (result.status != .ok) continue;
            const digest = digests[index];
            if (result.data.len != digest.size_bytes or !cas.Digest.fromBytes(result.data).eql(digest)) continue;
            contents[index] = try allocator.dupe(u8, result.data);
            read += 1;
        }
        self.bump(io, .upstream_directory_reads, read);
    }

    fn findMissing(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        options: upstream.CallOptions,
        digests: []const cas.Digest,
        missing: *std.ArrayListUnmanaged(cas.Digest),
    ) !void {
        const batch = @max(self.config.find_missing_batch, 1);
        const hashes = try allocator.alloc([64]u8, @min(batch, digests.len));
        defer allocator.free(hashes);
        const request = try allocator.alloc(reapi.Digest, hashes.len);
        defer allocator.free(request);
        const answers = try allocator.alloc(bool, hashes.len);
        defer allocator.free(answers);

        var start: usize = 0;
        while (start < digests.len) : (start += batch) {
            const chunk = digests[start..@min(start + batch, digests.len)];
            for (chunk, 0..) |digest, index| request[index] = digest.toReapi(&hashes[index]);
            self.config.upstream.findMissingBlobs(io, allocator, options, request[0..chunk.len], answers[0..chunk.len]) catch |err| return mapUpstreamError(err);
            for (chunk, answers[0..chunk.len]) |digest, is_missing| {
                if (self.config.upstream.blob_presence) |presence| presence.record(io, options.instance_name, digest, is_missing);
                if (is_missing) try missing.append(allocator, digest);
            }
        }
    }

    fn upload(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        options: upstream.CallOptions,
        digests: []const cas.Digest,
    ) !void {
        var batch = UploadBatch{ .allocator = allocator };
        defer batch.deinit();
        for (digests) |digest| {
            if (options.cancelled()) return error.ExecutionCancelled;
            if (digest.size_bytes > self.config.small_blob_max_bytes) {
                try self.uploadLarge(io, allocator, options, digest);
                continue;
            }
            if (batch.bytes + digest.size_bytes > self.config.batch_max_bytes and batch.blobs.items.len != 0) {
                try self.flush(io, allocator, options, &batch);
            }
            const data = try self.config.blob_store.readAlloc(io, allocator, digest);
            batch.append(digest, data) catch |err| {
                allocator.free(data);
                return err;
            };
        }
        if (batch.blobs.items.len != 0) try self.flush(io, allocator, options, &batch);
    }

    fn flush(self: *RemoteBackend, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, batch: *UploadBatch) !void {
        const blobs = try allocator.alloc(upstream.UploadBlob, batch.blobs.items.len);
        defer allocator.free(blobs);
        for (batch.blobs.items, blobs) |entry, *blob| blob.* = .{ .digest = entry.digest.toReapi(entry.hash), .data = entry.data };
        const statuses = try allocator.alloc(reapi.StatusCode, blobs.len);
        defer allocator.free(statuses);
        self.config.upstream.batchUpdateBlobs(io, allocator, options, blobs, statuses) catch |err| {
            const status = options.status.?;
            std.log.warn("upstream BatchUpdateBlobs of {d} blobs failed: {s} code={t} message=\"{s}\"", .{ blobs.len, @errorName(err), status.code orelse .unknown, status.message[0..@min(status.message.len, 300)] });
            return mapUpstreamError(err);
        };
        for (batch.blobs.items, statuses) |entry, code| {
            if (code == .ok) continue;
            var hash: [64]u8 = undefined;
            try setStatus(allocator, options.status.?, code, "uploading blobs/{s}/{d} to the upstream failed", .{ entry.digest.formatHex(&hash), entry.digest.size_bytes });
            return error.RemoteRejected;
        }
        if (self.config.upstream.blob_presence) |presence| {
            for (batch.blobs.items) |entry| presence.record(io, options.instance_name, entry.digest, false);
        }
        self.bump(io, .blobs_uploaded, blobs.len);
        self.bump(io, .bytes_uploaded, batch.bytes);
        batch.clear();
    }

    fn uploadLarge(self: *RemoteBackend, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digest: cas.Digest) !void {
        var file = try self.config.blob_store.openBlob(io, digest);
        defer file.close(io);
        var buffer: [64 * 1024]u8 = undefined;
        var reader = file.reader(io, &buffer);
        var hash: [64]u8 = undefined;
        self.config.upstream.writeBlob(io, allocator, options, digest.toReapi(&hash), &reader.interface) catch |err| {
            const status = options.status.?;
            std.log.warn("upstream ByteStream write of blobs/{s}/{d} failed: {s} code={t} message=\"{s}\"", .{
                hash[0..64],
                digest.size_bytes,
                @errorName(err),
                status.code orelse .unknown,
                status.message[0..@min(status.message.len, 300)],
            });
            return switch (err) {
                error.ReadFailed => error.LocalBlobUnreadable,
                else => mapUpstreamError(err),
            };
        };
        if (self.config.upstream.blob_presence) |presence| presence.record(io, options.instance_name, digest, false);
        self.bump(io, .blobs_uploaded, 1);
        self.bump(io, .bytes_uploaded, digest.size_bytes);
    }

    /// The upstream lost inputs we thought it had: forget them, walk the
    /// whole tree again without the memo and upload what is missing.
    fn recoverMissing(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        options: upstream.CallOptions,
        action_digest: cas.Digest,
        action: ?reapi.Action,
        status_details: []const u8,
    ) !void {
        self.bump(io, .missing_input_retries, 1);
        var named: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer named.deinit(allocator);
        try missingDigests(allocator, status_details, &named);
        logMissing(io, self.config.blob_store, action_digest, "re-uploading", options.status.?.message, status_details, named.items);
        self.forget(io, named.items);
        options.status.?.deinit(allocator);
        {
            var claimed: std.ArrayListUnmanaged(cas.Digest) = .empty;
            defer claimed.deinit(allocator);
            self.findMissing(io, allocator, options, named.items, &claimed) catch {};
            std.log.warn("upstream FindMissingBlobs reports {d} of the {d} named blobs missing", .{ claimed.items.len, named.items.len });
        }
        try self.ensureInputs(io, allocator, options, action_digest, action, .ignore_memo);
    }

    /// Diagnostic: after a second MISSING report, says whether the named
    /// blobs are local, whether FindMissingBlobs agrees, and whether a fresh
    /// walk of the input tree reaches them.
    fn diagnoseMissingAgain(self: *RemoteBackend, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, action_digest: cas.Digest, action: ?reapi.Action, status_details: []const u8) void {
        var named: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer named.deinit(allocator);
        missingDigests(allocator, status_details, &named) catch {};
        logMissing(io, self.config.blob_store, action_digest, "again after re-upload", options.status.?.message, status_details, named.items);
        var claimed: std.ArrayListUnmanaged(cas.Digest) = .empty;
        defer claimed.deinit(allocator);
        self.findMissing(io, allocator, options, named.items, &claimed) catch {};
        var walk = Walk{ .allocator = allocator };
        defer walk.deinit();
        var reached: usize = 0;
        if (action) |value| {
            if (value.input_root_digest) |root| {
                if (cas.Digest.fromReapi(root)) |root_digest| {
                    self.walkTree(io, allocator, &walk, root_digest, .ignore_memo, options) catch {};
                } else |_| {}
            }
        }
        for (named.items) |digest| {
            for (walk.candidates.items) |candidate| {
                if (candidate.eql(digest)) {
                    reached += 1;
                    break;
                }
            }
        }
        std.log.warn("missing again: FindMissingBlobs says {d} of {d} missing; a fresh walk ({d} blobs, incomplete={}) reaches {d}", .{ claimed.items.len, named.items.len, walk.candidates.items.len, walk.incomplete, reached });
    }

    // --- Memo ----------------------------------------------------------------

    fn memoFresh(self: *RemoteBackend, io: std.Io, digest: cas.Digest, now: i64) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const expires = self.memo.get(digest) orelse return false;
        if (expires > now) return true;
        _ = self.memo.remove(digest);
        return false;
    }

    fn remember(self: *RemoteBackend, io: std.Io, directories: []const cas.Digest) void {
        const now = self.config.clock.now(io);
        const expires = now +| @as(i64, @intCast(@min(self.config.memo_ttl_ns, std.math.maxInt(i64))));
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.memo.count() + directories.len > self.config.memo_max_entries) {
            var it = self.memo.iterator();
            var stale: std.ArrayListUnmanaged(cas.Digest) = .empty;
            defer stale.deinit(self.allocator);
            while (it.next()) |entry| {
                if (entry.value_ptr.* <= now) stale.append(self.allocator, entry.key_ptr.*) catch break;
            }
            for (stale.items) |digest| _ = self.memo.remove(digest);
            if (self.memo.count() + directories.len > self.config.memo_max_entries) self.memo.clearRetainingCapacity();
        }
        for (directories) |digest| self.memo.put(self.allocator, digest, expires) catch return;
    }

    fn forget(self: *RemoteBackend, io: std.Io, digests: []const cas.Digest) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        for (digests) |digest| _ = self.memo.remove(digest);
    }

    /// Number of memoised directories (for tests and stats).
    pub fn memoCount(self: *RemoteBackend, io: std.Io) usize {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.memo.count();
    }

    // --- Execute -------------------------------------------------------------

    /// Runs Execute (resuming with WaitExecution) until the upstream delivers
    /// the done Operation, returned as owned raw bytes.
    fn executeUpstream(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        options: upstream.CallOptions,
        job: *const scheduler.Job,
    ) ![]u8 {
        const status = options.status.?;
        var relay = Relay{ .allocator = allocator };
        defer relay.deinit();
        var hash: [64]u8 = undefined;
        const request = upstream.ExecuteRequest{
            .action_digest = job.action_digest.toReapi(&hash),
            .skip_cache_lookup = job.request.skip_cache_lookup,
        };
        var resumes: u32 = 0;
        var waiting = false;
        var result = self.config.upstream.execute(io, allocator, options, request, relay.sink());
        while (true) {
            if (result) |_| {
                if (relay.done) |bytes| {
                    relay.done = null;
                    return bytes;
                }
                // Ended without a done Operation: treat like a broken stream.
            } else |err| switch (err) {
                error.ExecutionCancelled => return error.ExecutionCancelled,
                error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
                error.UpstreamStatus => {
                    const code = status.code orelse .unknown;
                    if (relay.last_name == null and !waiting) {
                        if (hasMissingViolation(status.details_bin)) return error.UpstreamMissingInputs;
                        if (code == .unavailable) return error.RemoteUnavailable;
                        var action_hash: [64]u8 = undefined;
                        std.log.warn("upstream Execute for action {s}/{d} failed: code={t} message=\"{s}\"", .{ job.action_digest.formatHex(&action_hash), job.action_digest.size_bytes, code, status.message[0..@min(status.message.len, 300)] });
                        return error.RemoteRejected;
                    }
                    // NOT_FOUND: the upstream forgot the operation.
                    // UNIMPLEMENTED: it does not serve WaitExecution (REAPI
                    // allows that; a plain actiond is one). Either way,
                    // start it again with Execute.
                    if (!(waiting and (code == .not_found or code == .unimplemented))) return error.GrpcStatus;
                    status.deinit(allocator);
                    relay.forgetName();
                },
                error.UpstreamOffline, error.UpstreamUnavailable => {
                    if (relay.last_name == null and !waiting) return error.RemoteUnavailable;
                },
                else => return error.RemoteStreamLost,
            }
            if (resumes >= self.config.max_resumes) {
                try setStatus(allocator, status, .unavailable, "the upstream Execute stream broke {d} times", .{resumes + 1});
                return error.RemoteStreamLost;
            }
            resumes += 1;
            self.bump(io, .resumes, 1);
            try self.waitUntilOnline(io, options);
            if (relay.last_name) |current| {
                const name = try allocator.dupe(u8, current);
                defer allocator.free(name);
                waiting = true;
                result = self.config.upstream.waitExecution(io, allocator, options, name, relay.sink());
            } else {
                waiting = false;
                result = self.config.upstream.execute(io, allocator, options, request, relay.sink());
            }
        }
    }

    /// Waits for the upstream's offline backoff to pass before a resume.
    fn waitUntilOnline(self: *RemoteBackend, io: std.Io, options: upstream.CallOptions) !void {
        var waited_ms: u32 = 0;
        while (!self.config.upstream.isOnline(io) and waited_ms < self.config.resume_max_wait_ms) : (waited_ms += 10) {
            if (options.cancelled()) return error.ExecutionCancelled;
            io.sleep(.fromMilliseconds(10), .awake) catch return error.ExecutionCancelled;
        }
    }

    // --- Result --------------------------------------------------------------

    /// Records a successful remote result in the local ActionCache. Best
    /// effort: a failure only costs a later local hit.
    fn recordLocally(
        self: *RemoteBackend,
        io: std.Io,
        allocator: std.mem.Allocator,
        action_digest: cas.Digest,
        action: ?reapi.Action,
        done: []const u8,
        cancellation: *const std.atomic.Value(bool),
    ) void {
        const store = self.config.result_store orelse return;
        // Without the Action we cannot know whether it may be cached.
        const value = action orelse return;
        if (value.do_not_cache or cancellation.load(.acquire)) return;
        const parts = OperationParts.parse(done) catch return;
        const response = parts.executeResponse() orelse return;
        if (parts.err != null or response.status_code != .ok) return;
        const result_bytes = response.result orelse return;
        // Decoded only to check it; the upstream's bytes are stored as they
        // are, so fields this build does not know survive in the local copy.
        var reader = protobuf.Reader.init(result_bytes);
        var result = reapi.ActionResult.decodeOwned(allocator, &reader) catch return;
        defer result.deinit(allocator);
        if (result.exit_code != 0) return;
        store.putEncoded(io, allocator, action_digest, result_bytes) catch |err| {
            std.log.warn("recording a remote result in the local ActionCache failed: {s}", .{@errorName(err)});
            return;
        };
        self.bump(io, .local_ac_writes, 1);
    }

    fn bump(self: *RemoteBackend, io: std.Io, comptime field: std.meta.FieldEnum(Stats), amount: u64) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        @field(self.stats, @tagName(field)) += amount;
    }
};

fn elapsedNs(start: i64, end: i64) u64 {
    return if (end > start) @intCast(end - start) else 0;
}

fn freeContents(allocator: std.mem.Allocator, contents: []const ?[]u8) void {
    for (contents) |bytes| {
        if (bytes) |owned| allocator.free(owned);
    }
}

fn mapUpstreamError(err: upstream.Error) anyerror {
    return switch (err) {
        error.UpstreamOffline, error.UpstreamUnavailable => error.RemoteUnavailable,
        error.UpstreamStatus => error.RemoteRejected,
        error.ExecutionCancelled => error.ExecutionCancelled,
        error.OutOfMemory => error.OutOfMemory,
        error.NotFound, error.WriteFailed, error.ReadFailed => error.RemoteRejected,
    };
}

/// The blobs one walk has to check, without duplicates.
const Walk = struct {
    allocator: std.mem.Allocator,
    candidates: std.ArrayListUnmanaged(cas.Digest) = .empty,
    seen: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty,
    visited_directories: std.AutoHashMapUnmanaged(cas.Digest, void) = .empty,
    /// Directories checked by this walk (not memoised ones).
    directories: std.ArrayListUnmanaged(cas.Digest) = .empty,
    /// Some directory could not be read locally.
    incomplete: bool = false,

    fn deinit(self: *Walk) void {
        self.candidates.deinit(self.allocator);
        self.seen.deinit(self.allocator);
        self.visited_directories.deinit(self.allocator);
        self.directories.deinit(self.allocator);
    }

    fn add(self: *Walk, digest: cas.Digest) !void {
        if (digest.size_bytes == 0) return;
        const entry = try self.seen.getOrPut(self.allocator, digest);
        if (entry.found_existing) return;
        try self.candidates.append(self.allocator, digest);
    }

    /// False if the directory was already visited.
    fn visitDirectory(self: *Walk, digest: cas.Digest) !bool {
        const entry = try self.visited_directories.getOrPut(self.allocator, digest);
        return !entry.found_existing;
    }
};

const UploadBatch = struct {
    allocator: std.mem.Allocator,
    blobs: std.ArrayListUnmanaged(Entry) = .empty,
    bytes: u64 = 0,

    const Entry = struct {
        digest: cas.Digest,
        hash: *[64]u8,
        data: []u8,
    };

    fn append(self: *UploadBatch, digest: cas.Digest, data: []u8) !void {
        const hash = try self.allocator.create([64]u8);
        errdefer self.allocator.destroy(hash);
        try self.blobs.append(self.allocator, .{ .digest = digest, .hash = hash, .data = data });
        self.bytes += data.len;
    }

    fn clear(self: *UploadBatch) void {
        for (self.blobs.items) |entry| {
            self.allocator.free(entry.data);
            self.allocator.destroy(entry.hash);
        }
        self.blobs.clearRetainingCapacity();
        self.bytes = 0;
    }

    fn deinit(self: *UploadBatch) void {
        self.clear();
        self.blobs.deinit(self.allocator);
    }
};

/// Keeps the last operation name and the done Operation of an upstream
/// Execute/WaitExecution stream.
const Relay = struct {
    allocator: std.mem.Allocator,
    last_name: ?[]u8 = null,
    done: ?[]u8 = null,

    fn sink(self: *Relay) upstream.OperationSink {
        return .{ .ctx = self, .on_operation = onOperation };
    }

    fn onOperation(ctx: *anyopaque, _: std.Io, bytes: []const u8) anyerror!void {
        const self: *Relay = @ptrCast(@alignCast(ctx));
        const parts = try OperationParts.parse(bytes);
        if (parts.name.len != 0) {
            const name = try self.allocator.dupe(u8, parts.name);
            self.forgetName();
            self.last_name = name;
        }
        if (parts.done) {
            const copy = try self.allocator.dupe(u8, bytes);
            if (self.done) |old| self.allocator.free(old);
            self.done = copy;
        }
    }

    fn forgetName(self: *Relay) void {
        if (self.last_name) |name| self.allocator.free(name);
        self.last_name = null;
    }

    fn deinit(self: *Relay) void {
        self.forgetName();
        if (self.done) |bytes| self.allocator.free(bytes);
        self.* = undefined;
    }
};

// --- Wire-level views ---------------------------------------------------------

/// Raw fields of a `google.longrunning.Operation`, borrowed from its bytes.
const OperationParts = struct {
    name: []const u8 = "",
    done: bool = false,
    /// Encoded `google.rpc.Status`.
    err: ?[]const u8 = null,
    /// `Any.type_url` and `Any.value` of `response`.
    response_type_url: []const u8 = "",
    response_value: ?[]const u8 = null,

    fn parse(bytes: []const u8) !OperationParts {
        var out = OperationParts{};
        var reader = protobuf.Reader.init(bytes);
        while (try reader.next()) |tag| {
            switch (tag.field_number) {
                1 => out.name = try reader.readString(),
                3 => out.done = try reader.readBool(),
                4 => out.err = try reader.readBytes(),
                5 => {
                    var any = try reader.readMessage();
                    while (try any.next()) |inner| {
                        switch (inner.field_number) {
                            1 => out.response_type_url = try any.readString(),
                            2 => out.response_value = try any.readBytes(),
                            else => try any.skipField(inner.wire_type),
                        }
                    }
                    if (out.response_value == null) out.response_value = "";
                },
                else => try reader.skipField(tag.wire_type),
            }
        }
        return out;
    }

    fn executeResponse(self: OperationParts) ?ResponseParts {
        const value = self.response_value orelse return null;
        return ResponseParts.parse(value) catch null;
    }
};

/// Raw fields of an `ExecuteResponse`.
const ResponseParts = struct {
    /// Encoded `ActionResult`.
    result: ?[]const u8 = null,
    /// Encoded `google.rpc.Status`.
    status: ?[]const u8 = null,
    status_code: reapi.StatusCode = .ok,
    cached_result: bool = false,

    fn parse(bytes: []const u8) !ResponseParts {
        var out = ResponseParts{};
        var reader = protobuf.Reader.init(bytes);
        while (try reader.next()) |tag| {
            switch (tag.field_number) {
                1 => out.result = try reader.readBytes(),
                2 => out.cached_result = try reader.readBool(),
                3 => {
                    out.status = try reader.readBytes();
                    out.status_code = statusCode(out.status.?);
                },
                else => try reader.skipField(tag.wire_type),
            }
        }
        return out;
    }
};

fn statusCode(status_bytes: []const u8) reapi.StatusCode {
    var reader = protobuf.Reader.init(status_bytes);
    const status = reapi.Status.decode(&reader) catch return .unknown;
    return status.code;
}

fn statusMessage(status_bytes: []const u8) []const u8 {
    var reader = protobuf.Reader.init(status_bytes);
    const status = reapi.Status.decode(&reader) catch return "";
    return status.message;
}

/// Calls `visit` with the subject of every MISSING violation in the
/// `PreconditionFailure` details of an encoded `google.rpc.Status`.
fn forEachMissingSubject(status_bytes: []const u8, context: anytype, comptime visit: fn (@TypeOf(context), []const u8) anyerror!void) !void {
    var reader = protobuf.Reader.init(status_bytes);
    while (try reader.next()) |tag| {
        if (tag.field_number != 3) {
            try reader.skipField(tag.wire_type);
            continue;
        }
        var any = try reader.readMessage();
        var type_url: []const u8 = "";
        var value: []const u8 = "";
        while (try any.next()) |inner| {
            switch (inner.field_number) {
                1 => type_url = try any.readString(),
                2 => value = try any.readBytes(),
                else => try any.skipField(inner.wire_type),
            }
        }
        if (!std.mem.eql(u8, type_url, reapi.precondition_failure_type_url)) continue;
        var failure = protobuf.Reader.init(value);
        while (try failure.next()) |violation_tag| {
            if (violation_tag.field_number != 1) {
                try failure.skipField(violation_tag.wire_type);
                continue;
            }
            var violation = try failure.readMessage();
            var violation_type: []const u8 = "";
            var subject: []const u8 = "";
            while (try violation.next()) |field| {
                switch (field.field_number) {
                    1 => violation_type = try violation.readString(),
                    2 => subject = try violation.readString(),
                    else => try violation.skipField(field.wire_type),
                }
            }
            if (std.mem.eql(u8, violation_type, reapi.PreconditionFailure.missing)) try visit(context, subject);
        }
    }
}

fn hasMissingViolation(status_bytes: []const u8) bool {
    var found = false;
    forEachMissingSubject(status_bytes, &found, struct {
        fn visit(flag: *bool, _: []const u8) anyerror!void {
            flag.* = true;
        }
    }.visit) catch return false;
    return found;
}

/// Appends the digests named by MISSING violations (`blobs/<hash>/<size>`).
fn missingDigests(allocator: std.mem.Allocator, status_bytes: []const u8, out: *std.ArrayListUnmanaged(cas.Digest)) !void {
    const Context = struct { allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(cas.Digest) };
    forEachMissingSubject(status_bytes, Context{ .allocator = allocator, .out = out }, struct {
        fn visit(context: Context, subject: []const u8) anyerror!void {
            const digest = parseBlobSubject(subject) orelse return;
            try context.out.append(context.allocator, digest);
        }
    }.visit) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {},
    };
}

/// Logs an upstream MISSING report: its message, the first subjects as sent,
/// and whether the local CAS holds each named blob.
fn logMissing(io: std.Io, store: cas.Store, action_digest: cas.Digest, what: []const u8, message: []const u8, status_bytes: []const u8, named: []const cas.Digest) void {
    var action_hash: [64]u8 = undefined;
    var subjects_buffer: [512]u8 = undefined;
    var subjects = std.Io.Writer.fixed(&subjects_buffer);
    var shown: usize = 0;
    forEachMissingSubject(status_bytes, &subjects, struct {
        fn visit(writer: *std.Io.Writer, subject: []const u8) anyerror!void {
            try writer.print(" {s}", .{subject});
        }
    }.visit) catch {};
    var local: usize = 0;
    for (named) |digest| {
        if (store.has(io, digest) catch false) local += 1;
        shown += 1;
    }
    std.log.warn("upstream reported missing inputs for action {s}/{d}, {s}: {d} named, {d} in the local CAS; message=\"{s}\" subjects:{s}", .{
        action_digest.formatHex(&action_hash),
        action_digest.size_bytes,
        what,
        shown,
        local,
        message[0..@min(message.len, 300)],
        subjects.buffered(),
    });
}

fn parseBlobSubject(subject: []const u8) ?cas.Digest {
    var parts = std.mem.splitScalar(u8, subject, '/');
    if (!std.mem.eql(u8, parts.next() orelse return null, "blobs")) return null;
    const hash = cas.parseHexHash(parts.next() orelse return null) catch return null;
    const size = std.fmt.parseInt(u64, parts.next() orelse return null, 10) catch return null;
    return .{ .hash = hash, .size_bytes = size };
}

const Verdict = enum { success, missing, rejected, unavailable, infrastructure };

/// Status codes that, without an ActionResult, mean the upstream's executor
/// failed rather than the action.
const infrastructure_codes = [_]reapi.StatusCode{ .internal, .unknown, .aborted };

/// What a done Operation means for the scheduler. For `rejected`, `status`
/// is set from the upstream's status (its encoded form becomes the details).
fn classifyDone(allocator: std.mem.Allocator, done: []const u8, status: *grpc_call.ResponseStatus) !Verdict {
    const parts = OperationParts.parse(done) catch return error.InvalidUpstreamOperation;
    if (parts.err) |err_bytes| return classifyStatus(allocator, err_bytes, false, status);
    const response = parts.executeResponse() orelse return .success;
    const status_bytes = response.status orelse return .success;
    if (response.status_code == .ok) return .success;
    return classifyStatus(allocator, status_bytes, response.result != null, status);
}

fn classifyStatus(allocator: std.mem.Allocator, status_bytes: []const u8, has_result: bool, status: *grpc_call.ResponseStatus) !Verdict {
    const code = statusCode(status_bytes);
    const verdict: Verdict = verdict: {
        if (code == .failed_precondition and hasMissingViolation(status_bytes)) break :verdict .missing;
        if (has_result) return .success;
        if (code == .unavailable) break :verdict .unavailable;
        if (std.mem.indexOfScalar(reapi.StatusCode, &rejection_codes, code) != null) break :verdict .rejected;
        if (std.mem.indexOfScalar(reapi.StatusCode, &infrastructure_codes, code) != null) break :verdict .infrastructure;
        return .success;
    };
    try setRawStatus(allocator, status, code, status_bytes);
    return verdict;
}

/// Sets `status` to `code`, the message of `status_bytes`, and the encoded
/// status itself as details.
fn setRawStatus(allocator: std.mem.Allocator, status: *grpc_call.ResponseStatus, code: reapi.StatusCode, status_bytes: []const u8) !void {
    const message = try allocator.dupe(u8, statusMessage(status_bytes));
    errdefer allocator.free(message);
    const details = try allocator.dupe(u8, status_bytes);
    status.deinit(allocator);
    status.* = .{ .code = code, .message = message, .details_bin = details };
}

fn setStatus(allocator: std.mem.Allocator, status: *grpc_call.ResponseStatus, code: reapi.StatusCode, comptime fmt: []const u8, args: anytype) !void {
    const message = try std.fmt.allocPrint(allocator, fmt, args);
    defer allocator.free(message);
    try status.set(allocator, .{ .code = code, .message = message });
}

fn setMissingStatus(allocator: std.mem.Allocator, status: *grpc_call.ResponseStatus, digests: []const cas.Digest) !void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const violations = try arena.alloc(reapi.PreconditionFailure.Violation, digests.len);
    for (digests, violations) |digest, *violation| {
        var hash: [64]u8 = undefined;
        violation.* = .{
            .type = reapi.PreconditionFailure.missing,
            .subject = try std.fmt.allocPrint(arena, "blobs/{s}/{d}", .{ digest.formatHex(&hash), digest.size_bytes }),
        };
    }
    const failure = try (reapi.PreconditionFailure{ .violations = violations }).toAny(arena);
    const message = try std.fmt.allocPrint(arena, "{d} input blob(s) are missing locally and upstream", .{digests.len});
    try status.set(allocator, .{ .code = .failed_precondition, .message = message, .details = &.{failure} });
}

/// `operation` with its `name` (field 1) replaced by `name`. Every other
/// field is copied byte for byte, in order, including unknown fields.
pub fn rewriteOperationName(allocator: std.mem.Allocator, operation: []const u8, name: []const u8) ![]u8 {
    var writer = protobuf.Writer.init(allocator);
    errdefer writer.deinit();
    try writer.writeStringField(1, name);
    var reader = protobuf.Reader.init(operation);
    while (true) {
        const start = reader.offset;
        const tag = (reader.next() catch return error.InvalidUpstreamOperation) orelse break;
        reader.skipField(tag.wire_type) catch return error.InvalidUpstreamOperation;
        if (tag.field_number == 1) continue;
        try writer.bytes.appendSlice(allocator, operation[start..reader.offset]);
    }
    return writer.bytes.toOwnedSlice(allocator);
}

// --- Tests -------------------------------------------------------------------

const testing = std.testing;
const fake_upstream = @import("fake_upstream.zig");

const our_name = "operations/ours";
const small_bytes = "small input";
const large_bytes = "L" ** 1000;

/// A local CAS holding an action whose input root has a small file and a
/// subdirectory with a large file, a local ActionCache, a FakeUpstream and a
/// RemoteBackend over them.
const Fixture = struct {
    tmp: testing.TmpDir,
    cas_dir: std.Io.Dir,
    ac_dir: std.Io.Dir,
    store: cas.Store,
    results: action_cache.Store,
    fake: fake_upstream.FakeUpstream,
    now: std.atomic.Value(i64) = .init(1_000),
    remote: RemoteBackend = undefined,
    ctx: grpc_call.RequestContext = .{},
    action: cas.Digest = undefined,
    root: cas.Digest = undefined,
    sub: cas.Digest = undefined,
    sub2: cas.Digest = undefined,
    small: cas.Digest = undefined,
    large: cas.Digest = undefined,
    status: grpc_call.ResponseStatus = .{},
    cancellation: std.atomic.Value(bool) = .init(false),
    hash: [64]u8 = undefined,

    const Options = struct {
        do_not_cache: bool = false,
        store_large: bool = true,
        /// The `sub` Directory is only upstream, not in the local CAS (Bazel
        /// skips uploading what FindMissingBlobs says the upstream has), and
        /// so is a second one, `sub2`, holding the small file again.
        sub_upstream_only: bool = false,
        /// The Action and Command are only upstream: Bazel did not send them
        /// because FindMissingBlobs said the upstream has them.
        action_upstream_only: bool = false,
    };

    fn init(self: *Fixture, options: Options) !void {
        self.* = .{
            .tmp = testing.tmpDir(.{}),
            .cas_dir = undefined,
            .ac_dir = undefined,
            .store = undefined,
            .results = undefined,
            .fake = fake_upstream.FakeUpstream.init(testing.allocator),
        };
        self.cas_dir = try self.tmp.dir.createDirPathOpen(testing.io, "cas", .{});
        self.ac_dir = try self.tmp.dir.createDirPathOpen(testing.io, "ac", .{});
        self.store = cas.Store.init(self.cas_dir);
        try self.store.ensureLayout(testing.io);
        self.results = action_cache.Store.init(self.ac_dir);
        try self.ctx.capture(testing.allocator, grpc_call.authorization_header, "Bearer job");

        self.small = cas.Digest.fromBytes(small_bytes);
        self.large = cas.Digest.fromBytes(large_bytes);
        _ = try self.store.putBytes(testing.io, small_bytes);
        if (options.store_large) _ = try self.store.putBytes(testing.io, large_bytes);
        var hashes: [6][64]u8 = undefined;
        const sub_message = reapi.Directory{ .files = &.{.{ .name = "large", .digest = self.large.toReapi(&hashes[0]) }} };
        if (options.sub_upstream_only) {
            self.sub = try self.putUpstreamMessage(sub_message);
            self.sub2 = try self.putUpstreamMessage(reapi.Directory{ .files = &.{.{ .name = "again", .digest = self.small.toReapi(&hashes[4]) }} });
            self.root = try self.putMessage(reapi.Directory{
                .files = &.{.{ .name = "small", .digest = self.small.toReapi(&hashes[1]) }},
                .directories = &.{
                    .{ .name = "sub", .digest = self.sub.toReapi(&hashes[2]) },
                    .{ .name = "sub2", .digest = self.sub2.toReapi(&hashes[5]) },
                },
            });
        } else {
            self.sub = try self.putMessage(sub_message);
            self.root = try self.putMessage(reapi.Directory{
                .files = &.{.{ .name = "small", .digest = self.small.toReapi(&hashes[1]) }},
                .directories = &.{.{ .name = "sub", .digest = self.sub.toReapi(&hashes[2]) }},
            });
        }
        const command_message = reapi.Command{ .arguments = &.{"tool"} };
        const command = if (options.action_upstream_only) try self.putUpstreamMessage(command_message) else try self.putMessage(command_message);
        var root_hash: [64]u8 = undefined;
        const action_message = reapi.Action{
            .command_digest = command.toReapi(&hashes[3]),
            .input_root_digest = self.root.toReapi(&root_hash),
            .do_not_cache = options.do_not_cache,
        };
        self.action = if (options.action_upstream_only) try self.putUpstreamMessage(action_message) else try self.putMessage(action_message);

        self.fake.availability.backoff = .{ .initial_ns = 1, .max_ns = 1 };
        self.remote = RemoteBackend.init(testing.allocator, .{
            .upstream = self.fake.interface(),
            .blob_store = self.store,
            .result_store = self.results,
            .memo_ttl_ns = 1_000,
            .clock = .{ .manual = &self.now },
            .small_blob_max_bytes = 512,
            .max_resumes = 2,
            .resume_max_wait_ms = 1_000,
        });
    }

    fn deinit(self: *Fixture) void {
        self.remote.deinit();
        self.status.deinit(testing.allocator);
        self.ctx.deinit(testing.allocator);
        self.fake.deinit();
        self.ac_dir.close(testing.io);
        self.cas_dir.close(testing.io);
        self.tmp.cleanup();
    }

    fn putUpstreamMessage(self: *Fixture, message: anytype) !cas.Digest {
        const bytes = try reapi.encodeAlloc(testing.allocator, message);
        defer testing.allocator.free(bytes);
        var hash: [64]u8 = undefined;
        return cas.Digest.fromReapi(try self.fake.putBlob(testing.io, bytes, &hash));
    }

    fn putMessage(self: *Fixture, message: anytype) !cas.Digest {
        const bytes = try reapi.encodeAlloc(testing.allocator, message);
        defer testing.allocator.free(bytes);
        return self.store.putBytes(testing.io, bytes);
    }

    fn job(self: *Fixture) scheduler.Job {
        return .{
            .request = .{ .instance_name = "main", .action_digest = self.action.toReapi(&self.hash) },
            .action_digest = self.action,
            .operation_name = our_name,
            .ctx = &self.ctx,
        };
    }

    /// Runs the backend once. Caller frees the result.
    fn run(self: *Fixture) ![]u8 {
        self.status.deinit(testing.allocator);
        const value = self.job();
        return self.remote.backend().execute(testing.io, testing.allocator, &value, &self.cancellation, &self.status);
    }

    fn runThread(self: *Fixture, result: *anyerror![]u8) void {
        result.* = self.run();
    }

    fn scriptSuccess(self: *Fixture, exit_code: i32) !void {
        const done = try doneWithResult(exit_code);
        defer testing.allocator.free(done);
        try self.fake.scriptExecute(testing.io, .{ .operations = &.{done} });
    }
};

fn doneWithResult(exit_code: i32) ![]u8 {
    const response = try reapi.encodeAlloc(testing.allocator, reapi.ExecuteResponse{ .result = .{ .exit_code = exit_code }, .message = "ran upstream" });
    defer testing.allocator.free(response);
    return fake_upstream.doneOperation(testing.allocator, "upstream/op-1", response);
}

fn doneWithStatus(status: reapi.Status, with_result: bool) ![]u8 {
    const response = try reapi.encodeAlloc(testing.allocator, reapi.ExecuteResponse{
        .result = if (with_result) .{ .exit_code = 1 } else null,
        .status = status,
    });
    defer testing.allocator.free(response);
    return fake_upstream.doneOperation(testing.allocator, "upstream/op-1", response);
}

/// The response bytes of an encoded Operation.
fn responseValue(operation: []const u8) ![]const u8 {
    return (try OperationParts.parse(operation)).response_value.?;
}

test "remote execution uploads only what the upstream lacks and relays the result under our name" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();
    // The upstream already has the small file.
    var small_hash: [64]u8 = undefined;
    _ = try f.fake.putBlob(testing.io, small_bytes, &small_hash);
    try f.scriptSuccess(0);

    const operation = try f.run();
    defer testing.allocator.free(operation);

    // Action, Command, two Directories and the large file were uploaded;
    // only the tree (two Directories and two files) was checked first.
    const stats = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(@as(u64, 4), stats.blobs_checked);
    try testing.expectEqual(@as(u64, 5), stats.blobs_uploaded);
    try testing.expectEqual(@as(u32, 1), f.fake.callCount(.find_missing_blobs));
    try testing.expectEqual(@as(u64, 0), stats.find_missing_skipped);
    try testing.expectEqual(@as(u32, 1), f.fake.callCount(.write_blob));
    try testing.expect(f.fake.callCount(.batch_update_blobs) >= 1);
    var hash: [64]u8 = undefined;
    try testing.expect(f.fake.hasBlob(testing.io, f.large.toReapi(&hash)));
    try testing.expect(f.fake.hasBlob(testing.io, f.root.toReapi(&hash)));
    try testing.expect(f.fake.hasBlob(testing.io, f.action.toReapi(&hash)));

    // Our name, the upstream's response bytes untouched, the job's credentials.
    const parts = try OperationParts.parse(operation);
    try testing.expectEqualStrings(our_name, parts.name);
    try testing.expect(parts.done);
    const upstream_done = try doneWithResult(0);
    defer testing.allocator.free(upstream_done);
    try testing.expectEqualSlices(u8, try responseValue(upstream_done), parts.response_value.?);
    try testing.expectEqualStrings("Bearer job", f.fake.last_ctx.authorization.?);
    try testing.expectEqualStrings("main", f.fake.last_instance_name);
    try testing.expectEqualStrings(f.action.toReapi(&hash).hash, f.fake.last_execute.?.action_digest.hash);
}

test "remembered upstream answers replace the FindMissingBlobs call" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();
    const presence = try testing.allocator.create(upstream.BlobPresence);
    defer testing.allocator.destroy(presence);
    presence.* = .{};
    f.remote.config.upstream.blob_presence = presence;
    // What the union FindMissingBlobs learned while Bazel checked its
    // inputs: the upstream has the small file and lacks the rest.
    var small_hash: [64]u8 = undefined;
    _ = try f.fake.putBlob(testing.io, small_bytes, &small_hash);
    presence.record(testing.io, "main", f.small, false);
    for ([_]cas.Digest{ f.root, f.sub, f.large }) |digest| presence.record(testing.io, "main", digest, true);
    try f.scriptSuccess(0);

    const operation = try f.run();
    defer testing.allocator.free(operation);

    const stats = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(@as(u32, 0), f.fake.callCount(.find_missing_blobs));
    try testing.expectEqual(@as(u64, 1), stats.find_missing_skipped);
    try testing.expectEqual(@as(u64, 4), stats.presence_answers);
    // Action, Command, both Directories and the large file.
    try testing.expectEqual(@as(u64, 5), stats.blobs_uploaded);
    var hash: [64]u8 = undefined;
    try testing.expect(f.fake.hasBlob(testing.io, f.large.toReapi(&hash)));
    try testing.expect(f.fake.hasBlob(testing.io, f.sub.toReapi(&hash)));
    // Uploads are remembered as present.
    try testing.expectEqual(upstream.BlobPresence.Answer.present, presence.lookup(testing.io, "main", f.root));
    try testing.expectEqual(upstream.BlobPresence.Answer.present, presence.lookup(testing.io, "main", f.large));
}

test "a remembered miss for a blob we lack is asked again, not reported missing" {
    var f: Fixture = undefined;
    try f.init(.{ .store_large = false });
    defer f.deinit();
    const presence = try testing.allocator.create(upstream.BlobPresence);
    defer testing.allocator.destroy(presence);
    presence.* = .{};
    f.remote.config.upstream.blob_presence = presence;
    // The upstream gained the large file since it last said it lacked it.
    var large_hash: [64]u8 = undefined;
    _ = try f.fake.putBlob(testing.io, large_bytes, &large_hash);
    for ([_]cas.Digest{ f.root, f.sub, f.small, f.large }) |digest| presence.record(testing.io, "main", digest, true);
    try f.scriptSuccess(0);

    const operation = try f.run();
    defer testing.allocator.free(operation);

    const stats = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(@as(u32, 1), f.fake.callCount(.find_missing_blobs));
    try testing.expectEqual(@as(u64, 3), stats.presence_answers);
    try testing.expectEqual(@as(u64, 0), stats.find_missing_skipped);
    // The fresh answer replaced the stale one.
    try testing.expectEqual(upstream.BlobPresence.Answer.present, presence.lookup(testing.io, "main", f.large));
}

test "a directory only the upstream has is trusted first, then read on a MISSING retry" {
    // BuildBuddy has `sub` (an earlier partial upload, or eviction of its
    // children) but not the large file under it, which only Bazel uploaded
    // to us. The first attempt trusts `sub` without reading it; Execute then
    // fails with MISSING for the file, and the retry descends into `sub`
    // and uploads it.
    var f: Fixture = undefined;
    try f.init(.{ .sub_upstream_only = true });
    defer f.deinit();
    var evicting = EvictingUpstream{ .inner = f.fake.interface(), .target = f.large, .missing_answers = 1 };
    f.remote.config.upstream = evicting.interface();

    const operation = try f.run();
    defer testing.allocator.free(operation);

    try testing.expectEqual(@as(u32, 2), evicting.executes);
    var hash: [64]u8 = undefined;
    try testing.expect(f.fake.hasBlob(testing.io, f.large.toReapi(&hash)));
    try testing.expect(f.fake.hasBlob(testing.io, f.small.toReapi(&hash)));
    const stats = f.remote.snapshotStats(testing.io);
    // First attempt: sub and sub2 trusted, nothing read from the upstream.
    try testing.expectEqual(@as(u64, 2), stats.upstream_directories_trusted);
    // Retry: both upstream-only siblings came in one read.
    try testing.expectEqual(@as(u64, 2), stats.upstream_directory_reads);
    try testing.expectEqual(@as(u32, 1), f.fake.callCount(.batch_read_blobs));
    try testing.expectEqual(@as(u32, 1), f.fake.callCount(.write_blob));
    try testing.expectEqual(@as(u64, 1), stats.missing_input_retries);
}

test "a directory trusted upstream costs no upstream reads when the upstream has its subtree" {
    var f: Fixture = undefined;
    try f.init(.{ .sub_upstream_only = true });
    defer f.deinit();
    var hash: [64]u8 = undefined;
    _ = try f.fake.putBlob(testing.io, large_bytes, &hash);
    try f.scriptSuccess(0);

    testing.allocator.free(try f.run());

    const stats = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(@as(u64, 2), stats.upstream_directories_trusted);
    try testing.expectEqual(@as(u64, 0), stats.upstream_directory_reads);
    try testing.expectEqual(@as(u32, 0), f.fake.callCount(.batch_read_blobs));
    // Only the root and the small file were checked.
    try testing.expectEqual(@as(u64, 2), stats.blobs_checked);
    try testing.expectEqual(@as(u64, 0), stats.missing_input_retries);
}

test "a directory missing locally and upstream fails with MISSING for it" {
    var f: Fixture = undefined;
    try f.init(.{ .sub_upstream_only = true });
    defer f.deinit();
    // Forget `sub` upstream too: nobody can supply its subtree. The first
    // attempt trusts it; the upstream answers MISSING for it.
    f.fake.deinit();
    f.fake = fake_upstream.FakeUpstream.init(testing.allocator);
    f.fake.availability.backoff = .{ .initial_ns = 1, .max_ns = 1 };
    var evicting = EvictingUpstream{ .inner = f.fake.interface(), .target = f.sub, .missing_answers = 1 };
    f.remote.config.upstream = evicting.interface();

    try testing.expectError(error.MissingInputs, f.run());
    var named: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer named.deinit(testing.allocator);
    try missingDigests(testing.allocator, f.status.details_bin, &named);
    try testing.expectEqual(@as(usize, 2), named.items.len);
    try testing.expect(named.items[0].eql(f.sub) or named.items[1].eql(f.sub));
    try testing.expect(named.items[0].eql(f.sub2) or named.items[1].eql(f.sub2));
    try testing.expectEqual(@as(u32, 1), evicting.executes);
    // Only the root, from the first attempt (its subtree was trusted); the
    // retry's walk was incomplete and memoised nothing.
    try testing.expectEqual(@as(usize, 1), f.remote.memoCount(testing.io));
}

test "the upload memo skips known subtrees until it expires" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();
    try f.scriptSuccess(0);

    testing.allocator.free(try f.run());
    try testing.expectEqual(@as(usize, 2), f.remote.memoCount(testing.io));
    var stats = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(@as(u64, 4), stats.blobs_checked);
    try testing.expectEqual(@as(u32, 1), f.fake.callCount(.find_missing_blobs));

    // Within the TTL nothing is checked: the Action and Command are
    // uploaded blind and FindMissingBlobs is not called.
    f.now.store(1_500, .release);
    testing.allocator.free(try f.run());
    stats = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(@as(u64, 4), stats.blobs_checked);
    try testing.expectEqual(@as(u64, 1), stats.memo_hits);
    try testing.expectEqual(@as(u64, 1), stats.find_missing_skipped);
    try testing.expectEqual(@as(u32, 1), f.fake.callCount(.find_missing_blobs));
    try testing.expectEqual(@as(u64, 6 + 2), stats.blobs_uploaded);

    // After it the whole tree is checked again.
    f.now.store(2_001, .release);
    testing.allocator.free(try f.run());
    stats = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(@as(u64, 8), stats.blobs_checked);
    try testing.expectEqual(@as(u64, 1), stats.memo_hits);
    try testing.expectEqual(@as(u64, 1), stats.find_missing_skipped);
    try testing.expectEqual(@as(u32, 2), f.fake.callCount(.find_missing_blobs));
    try testing.expectEqual(@as(u64, 6 + 2 + 2), stats.blobs_uploaded);
}

test "an Action only the upstream has is executed without checking or uploading it" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();
    try f.scriptSuccess(0);
    testing.allocator.free(try f.run());

    // A second action the local CAS does not have (Bazel skipped uploading
    // it because the union FindMissingBlobs found it upstream).
    const other = try f.putUpstreamMessage(reapi.Action{ .command_digest = null, .input_root_digest = null, .do_not_cache = true });
    f.action = other;
    try f.scriptSuccess(0);
    const before = f.remote.snapshotStats(testing.io);
    const calls_before = f.fake.callCount(.find_missing_blobs);
    testing.allocator.free(try f.run());
    const after = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(before.blobs_checked, after.blobs_checked);
    try testing.expectEqual(before.blobs_uploaded, after.blobs_uploaded);
    try testing.expectEqual(before.find_missing_skipped + 1, after.find_missing_skipped);
    try testing.expectEqual(calls_before, f.fake.callCount(.find_missing_blobs));
}

test "an upstream-only Action the upstream lost is checked on the retry and reported missing" {
    var f: Fixture = undefined;
    try f.init(.{ .action_upstream_only = true });
    defer f.deinit();
    // Execute answers MISSING for the Action itself, which FindMissingBlobs
    // then also reports missing; the local CAS never had it.
    var evicting = EvictingUpstream{ .inner = f.fake.interface(), .target = f.action, .missing_answers = 1 };
    f.remote.config.upstream = evicting.interface();

    try testing.expectError(error.MissingInputs, f.run());
    try testing.expectEqual(@as(u32, 1), evicting.executes);
    try testing.expectEqual(@as(u64, 1), f.remote.snapshotStats(testing.io).missing_input_retries);
    var named: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer named.deinit(testing.allocator);
    try missingDigests(testing.allocator, f.status.details_bin, &named);
    try testing.expectEqual(@as(usize, 1), named.items.len);
    try testing.expect(named.items[0].eql(f.action));
}

/// Delegates to a FakeUpstream, except that Execute answers the first
/// `missing_answers` calls with FAILED_PRECONDITION/MISSING for `target` and
/// evicts it (FindMissingBlobs reports it missing until it is uploaded again).
const EvictingUpstream = struct {
    inner: upstream.Upstream,
    target: cas.Digest,
    missing_answers: u32,
    executes: u32 = 0,
    evicted: bool = false,
    reuploads: u32 = 0,

    fn interface(self: *EvictingUpstream) upstream.Upstream {
        return .{ .ptr = self, .vtable = &vtable, .availability = self.inner.availability };
    }

    const vtable: upstream.Upstream.VTable = .{
        .getActionResult = getActionResult,
        .findMissingBlobs = findMissingBlobs,
        .batchReadBlobs = batchReadBlobs,
        .readBlob = readBlob,
        .batchUpdateBlobs = batchUpdateBlobs,
        .writeBlob = writeBlob,
        .execute = execute,
        .waitExecution = waitExecution,
    };

    fn cast(ptr: *anyopaque) *EvictingUpstream {
        return @ptrCast(@alignCast(ptr));
    }

    fn getActionResult(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, request: upstream.GetActionResultRequest) upstream.Error!?[]u8 {
        const self = cast(ptr);
        return self.inner.vtable.getActionResult(self.inner.ptr, io, allocator, options, request);
    }

    fn findMissingBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digests: []const reapi.Digest, missing_out: []bool) upstream.Error!void {
        const self = cast(ptr);
        try self.inner.vtable.findMissingBlobs(self.inner.ptr, io, allocator, options, digests, missing_out);
        var hash: [64]u8 = undefined;
        const target = self.target.toReapi(&hash);
        for (digests, missing_out) |digest, *missing| {
            if (self.evicted and digest.eql(target)) missing.* = true;
        }
    }

    fn batchReadBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digests: []const reapi.Digest) upstream.Error![]upstream.BlobRead {
        const self = cast(ptr);
        return self.inner.vtable.batchReadBlobs(self.inner.ptr, io, allocator, options, digests);
    }

    fn readBlob(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digest: reapi.Digest, sink: @import("body_sink.zig").Writer) upstream.Error!void {
        const self = cast(ptr);
        return self.inner.vtable.readBlob(self.inner.ptr, io, allocator, options, digest, sink);
    }

    fn batchUpdateBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, blobs: []const upstream.UploadBlob, status_out: []reapi.StatusCode) upstream.Error!void {
        const self = cast(ptr);
        var hash: [64]u8 = undefined;
        const target = self.target.toReapi(&hash);
        for (blobs) |blob| {
            if (self.evicted and blob.digest.eql(target)) {
                self.evicted = false;
                self.reuploads += 1;
            }
        }
        return self.inner.vtable.batchUpdateBlobs(self.inner.ptr, io, allocator, options, blobs, status_out);
    }

    fn writeBlob(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digest: reapi.Digest, source: *std.Io.Reader) upstream.Error!void {
        const self = cast(ptr);
        return self.inner.vtable.writeBlob(self.inner.ptr, io, allocator, options, digest, source);
    }

    fn execute(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, request: upstream.ExecuteRequest, sink: upstream.OperationSink) upstream.Error!void {
        const self = cast(ptr);
        self.executes += 1;
        if (self.executes > self.missing_answers) {
            const done = doneWithResult(0) catch return error.OutOfMemory;
            defer testing.allocator.free(done);
            return sink.emit(io, done) catch error.WriteFailed;
        }
        _ = allocator;
        _ = options;
        _ = request;
        self.evicted = true;
        var hash: [64]u8 = undefined;
        const subject = std.fmt.allocPrint(testing.allocator, "blobs/{s}/{d}", .{ self.target.formatHex(&hash), self.target.size_bytes }) catch return error.OutOfMemory;
        defer testing.allocator.free(subject);
        const failure = (reapi.PreconditionFailure{ .violations = &.{.{ .type = reapi.PreconditionFailure.missing, .subject = subject }} }).toAny(testing.allocator) catch return error.OutOfMemory;
        defer testing.allocator.free(failure.value);
        const done = doneWithStatus(.{ .code = .failed_precondition, .message = "missing input", .details = &.{failure} }, false) catch return error.OutOfMemory;
        defer testing.allocator.free(done);
        return sink.emit(io, done) catch error.WriteFailed;
    }

    fn waitExecution(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, operation_name: []const u8, sink: upstream.OperationSink) upstream.Error!void {
        const self = cast(ptr);
        return self.inner.vtable.waitExecution(self.inner.ptr, io, allocator, options, operation_name, sink);
    }
};

test "an upstream missing-input failure drops the memo, re-uploads and retries once" {
    inline for (.{ 1, 2 }) |missing_answers| {
        var f: Fixture = undefined;
        try f.init(.{});
        defer f.deinit();
        var evicting = EvictingUpstream{ .inner = f.fake.interface(), .target = f.small, .missing_answers = missing_answers };
        f.remote.config.upstream = evicting.interface();

        const result = f.run();
        try testing.expectEqual(@as(u32, 1), evicting.reuploads);
        try testing.expectEqual(@as(u64, 1), f.remote.snapshotStats(testing.io).missing_input_retries);
        try testing.expectEqual(@as(u32, 2), evicting.executes);
        if (missing_answers == 1) {
            const operation = try result;
            defer testing.allocator.free(operation);
            try testing.expectEqualStrings(our_name, (try OperationParts.parse(operation)).name);
        } else {
            // Only one retry: the second MISSING answer is a rejection.
            try testing.expectError(error.RemoteRejected, result);
            try testing.expectEqual(reapi.StatusCode.failed_precondition, f.status.code.?);
            try testing.expect(hasMissingViolation(f.status.details_bin));
        }
    }
}

test "missing-input recovery reads an upstream-only Action to re-upload inputs only we have" {
    // Seen on a large monorepo against BuildBuddy: path-mapped actions are shared
    // across builds, so BuildBuddy had the Action (Bazel skipped sending it
    // to us) but not a small Directory below its input root, which Bazel had
    // sent to us. Without the Action the retry walked nothing, failed again
    // and fell back to local.
    var f: Fixture = undefined;
    try f.init(.{ .action_upstream_only = true });
    defer f.deinit();
    var evicting = EvictingUpstream{ .inner = f.fake.interface(), .target = f.sub, .missing_answers = 1 };
    f.remote.config.upstream = evicting.interface();

    const operation = try f.run();
    defer testing.allocator.free(operation);

    try testing.expectEqual(@as(u32, 2), evicting.executes);
    try testing.expectEqual(@as(u32, 1), evicting.reuploads);
    var hash: [64]u8 = undefined;
    try testing.expect(f.fake.hasBlob(testing.io, f.sub.toReapi(&hash)));
    try testing.expect(f.fake.hasBlob(testing.io, f.large.toReapi(&hash)));
    try testing.expect(f.fake.hasBlob(testing.io, f.root.toReapi(&hash)));
}

test "a broken Operation stream resumes with WaitExecution under the last name" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();
    const queued = try fake_upstream.pendingOperation(testing.allocator, "upstream/op-9");
    defer testing.allocator.free(queued);
    const done = try doneWithResult(0);
    defer testing.allocator.free(done);
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{queued}, .end = .{ .err = error.UpstreamUnavailable } });
    try f.fake.scriptWaitExecution(testing.io, .{ .operations = &.{done} });

    const operation = try f.run();
    defer testing.allocator.free(operation);
    try testing.expectEqualStrings(our_name, (try OperationParts.parse(operation)).name);
    try testing.expectEqualStrings("upstream/op-9", f.fake.last_wait_operation);
    try testing.expectEqual(@as(u64, 1), f.remote.snapshotStats(testing.io).resumes);

    // A stream that keeps breaking gives up after max_resumes.
    try f.fake.scriptWaitExecution(testing.io, .{ .operations = &.{queued}, .end = .{ .err = error.UpstreamUnavailable } });
    try testing.expectError(error.RemoteStreamLost, f.run());
    try testing.expectEqual(reapi.StatusCode.unavailable, f.status.code.?);
    try testing.expectEqual(@as(u32, 3), f.fake.callCount(.wait_execution));
}

/// Delegates to `inner`, except that the first Execute stream names the
/// operation and then breaks.
const BreakOnceUpstream = struct {
    inner: upstream.Upstream,
    executes: u32 = 0,

    fn interface(self: *BreakOnceUpstream) upstream.Upstream {
        return .{ .ptr = self, .vtable = &vtable, .availability = self.inner.availability };
    }

    const vtable: upstream.Upstream.VTable = .{
        .getActionResult = getActionResult,
        .findMissingBlobs = findMissingBlobs,
        .batchReadBlobs = batchReadBlobs,
        .readBlob = readBlob,
        .batchUpdateBlobs = batchUpdateBlobs,
        .writeBlob = writeBlob,
        .execute = execute,
        .waitExecution = waitExecution,
    };

    fn cast(ptr: *anyopaque) *BreakOnceUpstream {
        return @ptrCast(@alignCast(ptr));
    }

    fn getActionResult(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, request: upstream.GetActionResultRequest) upstream.Error!?[]u8 {
        const inner = cast(ptr).inner;
        return inner.vtable.getActionResult(inner.ptr, io, allocator, options, request);
    }

    fn findMissingBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digests: []const reapi.Digest, missing_out: []bool) upstream.Error!void {
        const inner = cast(ptr).inner;
        return inner.vtable.findMissingBlobs(inner.ptr, io, allocator, options, digests, missing_out);
    }

    fn batchReadBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digests: []const reapi.Digest) upstream.Error![]upstream.BlobRead {
        const inner = cast(ptr).inner;
        return inner.vtable.batchReadBlobs(inner.ptr, io, allocator, options, digests);
    }

    fn readBlob(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digest: reapi.Digest, sink: @import("body_sink.zig").Writer) upstream.Error!void {
        const inner = cast(ptr).inner;
        return inner.vtable.readBlob(inner.ptr, io, allocator, options, digest, sink);
    }

    fn batchUpdateBlobs(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, blobs: []const upstream.UploadBlob, status_out: []reapi.StatusCode) upstream.Error!void {
        const inner = cast(ptr).inner;
        return inner.vtable.batchUpdateBlobs(inner.ptr, io, allocator, options, blobs, status_out);
    }

    fn writeBlob(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, digest: reapi.Digest, source: *std.Io.Reader) upstream.Error!void {
        const inner = cast(ptr).inner;
        return inner.vtable.writeBlob(inner.ptr, io, allocator, options, digest, source);
    }

    fn waitExecution(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, operation_name: []const u8, sink: upstream.OperationSink) upstream.Error!void {
        const inner = cast(ptr).inner;
        return inner.vtable.waitExecution(inner.ptr, io, allocator, options, operation_name, sink);
    }

    fn execute(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, options: upstream.CallOptions, request: upstream.ExecuteRequest, sink: upstream.OperationSink) upstream.Error!void {
        const self = cast(ptr);
        self.executes += 1;
        if (self.executes > 1) return self.inner.vtable.execute(self.inner.ptr, io, allocator, options, request, sink);
        const queued = fake_upstream.pendingOperation(testing.allocator, "upstream/op-1") catch return error.OutOfMemory;
        defer testing.allocator.free(queued);
        sink.emit(io, queued) catch return error.WriteFailed;
        return error.UpstreamUnavailable;
    }
};

test "a resume the upstream cannot serve (NOT_FOUND, UNIMPLEMENTED) starts the operation again" {
    inline for (.{ reapi.StatusCode.not_found, reapi.StatusCode.unimplemented }) |code| {
        var f: Fixture = undefined;
        try f.init(.{});
        defer f.deinit();
        var breaking = BreakOnceUpstream{ .inner = f.fake.interface() };
        f.remote.config.upstream = breaking.interface();
        try f.scriptSuccess(0);
        f.fake.injectFailure(testing.io, .wait_execution, .{ .status = .{ .code = code, .message = "no such operation" } }, 1);

        const operation = try f.run();
        defer testing.allocator.free(operation);
        try testing.expectEqualStrings(our_name, (try OperationParts.parse(operation)).name);
        try testing.expectEqual(@as(u32, 1), f.fake.callCount(.wait_execution));
        try testing.expectEqual(@as(u32, 2), breaking.executes);
    }

    // Any other status on the resume is final.
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();
    var breaking = BreakOnceUpstream{ .inner = f.fake.interface() };
    f.remote.config.upstream = breaking.interface();
    try f.scriptSuccess(0);
    f.fake.injectFailure(testing.io, .wait_execution, .{ .status = .{ .code = .permission_denied, .message = "no" } }, 1);
    try testing.expectError(error.GrpcStatus, f.run());
    try testing.expectEqual(@as(u32, 1), breaking.executes);
}

test "upstream unavailability and rejection are reported as typed errors" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();

    // Offline before anything is sent.
    f.fake.availability.markOffline(upstream.nowNs(testing.io), std.time.ns_per_s * 3600);
    try testing.expectError(error.RemoteUnavailable, f.run());
    try testing.expectEqual(@as(u32, 0), f.fake.callCount(.find_missing_blobs));
    f.fake.availability.recordSuccess();

    // The stream breaks before the upstream named the operation.
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{}, .end = .{ .err = error.UpstreamUnavailable } });
    try testing.expectError(error.RemoteUnavailable, f.run());
    try testing.expectEqual(@as(u32, 0), f.fake.callCount(.wait_execution));
    f.fake.availability.recordSuccess();

    // Refused on the call.
    try f.scriptSuccess(0);
    f.fake.injectFailure(testing.io, .execute, .{ .status = .{ .code = .permission_denied, .message = "no RBE for this key" } }, 1);
    try testing.expectError(error.RemoteRejected, f.run());
    try testing.expectEqual(reapi.StatusCode.permission_denied, f.status.code.?);
    try testing.expectEqualStrings("no RBE for this key", f.status.message);

    // Refused in the done Operation, without a result.
    const refused = try doneWithStatus(.{ .code = .invalid_argument, .message = "unknown platform property" }, false);
    defer testing.allocator.free(refused);
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{refused} });
    try testing.expectError(error.RemoteRejected, f.run());
    try testing.expectEqual(reapi.StatusCode.invalid_argument, f.status.code.?);

    // A status after running (with a result) is relayed as is.
    const timed_out = try doneWithStatus(.{ .code = .deadline_exceeded, .message = "timeout" }, true);
    defer testing.allocator.free(timed_out);
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{timed_out} });
    const relayed = try f.run();
    defer testing.allocator.free(relayed);
    try testing.expectEqualSlices(u8, try responseValue(timed_out), try responseValue(relayed));

    // Upload refused (the tree is memoised by now, so the only call before
    // Execute is the blind upload of the Action and Command).
    f.fake.injectFailure(testing.io, .batch_update_blobs, .{ .err = error.UpstreamUnavailable }, 1);
    try testing.expectError(error.RemoteUnavailable, f.run());

    // The check refused, with the memo expired.
    f.now.store(1_000_000, .release);
    f.fake.injectFailure(testing.io, .find_missing_blobs, .{ .err = error.UpstreamUnavailable }, 1);
    try testing.expectError(error.RemoteUnavailable, f.run());
}

test "an executor failure without a result is an infrastructure error; the action's own outcomes are not" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();

    for ([_]reapi.StatusCode{ .internal, .unknown, .aborted }) |code| {
        const broken = try doneWithStatus(.{ .code = code, .message = "executor lost" }, false);
        defer testing.allocator.free(broken);
        try f.fake.scriptExecute(testing.io, .{ .operations = &.{broken} });
        try testing.expectError(error.RemoteInfrastructure, f.run());
        try testing.expectEqual(code, f.status.code.?);
        try testing.expectEqualStrings("executor lost", f.status.message);
    }

    // With a result, the same codes are the action's outcome and relayed.
    const with_result = try doneWithStatus(.{ .code = .internal, .message = "partial" }, true);
    defer testing.allocator.free(with_result);
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{with_result} });
    const relayed = try f.run();
    defer testing.allocator.free(relayed);
    try testing.expectEqualSlices(u8, try responseValue(with_result), try responseValue(relayed));

    // An action timeout without a result is not re-run elsewhere either.
    const timed_out = try doneWithStatus(.{ .code = .deadline_exceeded, .message = "timeout" }, false);
    defer testing.allocator.free(timed_out);
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{timed_out} });
    const timeout_relayed = try f.run();
    defer testing.allocator.free(timeout_relayed);
    try testing.expectEqualSlices(u8, try responseValue(timed_out), try responseValue(timeout_relayed));

    // A non-zero exit is a result, relayed as is.
    try f.scriptSuccess(3);
    const failed = try f.run();
    defer testing.allocator.free(failed);
    var reader = protobuf.Reader.init(try responseValue(failed));
    try testing.expectEqual(@as(i32, 3), (try reapi.ExecuteResponse.decode(&reader)).result.?.exit_code);
}

test "remote results are recorded in the local ActionCache only on cacheable success" {
    inline for (.{
        .{ .exit_code = 0, .do_not_cache = false, .recorded = true },
        .{ .exit_code = 3, .do_not_cache = false, .recorded = false },
        .{ .exit_code = 0, .do_not_cache = true, .recorded = false },
    }) |case| {
        var f: Fixture = undefined;
        try f.init(.{ .do_not_cache = case.do_not_cache });
        defer f.deinit();
        try f.scriptSuccess(case.exit_code);
        testing.allocator.free(try f.run());
        if (case.recorded) {
            var entry = try f.results.get(testing.io, testing.allocator, f.action);
            defer entry.deinit(testing.allocator);
            try testing.expectEqual(@as(i32, 0), entry.result.exit_code);
        } else {
            try testing.expectError(error.FileNotFound, f.results.get(testing.io, testing.allocator, f.action));
        }
        try testing.expectEqual(@as(u64, if (case.recorded) 1 else 0), f.remote.snapshotStats(testing.io).local_ac_writes);
        // Never written upstream.
        try testing.expectEqual(@as(usize, 0), f.fake.action_results.count());
    }
}

test "the local ActionCache keeps the upstream's ActionResult bytes, unknown fields included" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();
    // Known fields plus ones this build does not keep: stdout_raw (5) and a
    // field from a newer REAPI.
    var result_writer = protobuf.Writer.init(testing.allocator);
    defer result_writer.deinit();
    var stdout_hash: [64]u8 = undefined;
    try (reapi.ActionResult{ .stdout_digest = cas.Digest.fromBytes("out").toReapi(&stdout_hash) }).encode(&result_writer);
    try result_writer.writeBytesField(5, "out");
    try result_writer.writeStringField(4242, "field from a newer REAPI");
    const result_bytes = result_writer.writtenBytes();
    var result_reader = protobuf.Reader.init(result_bytes);
    const reencoded = try reapi.encodeAlloc(testing.allocator, try reapi.ActionResult.decode(&result_reader));
    defer testing.allocator.free(reencoded);
    // A re-encode would drop the unknown field.
    try testing.expect(!std.mem.eql(u8, reencoded, result_bytes));

    var response_writer = protobuf.Writer.init(testing.allocator);
    defer response_writer.deinit();
    try response_writer.writeBytesField(1, result_bytes);
    try (reapi.ExecuteResponse{ .status = .{} }).encode(&response_writer);
    const done = try fake_upstream.doneOperation(testing.allocator, "upstream/op-1", response_writer.writtenBytes());
    defer testing.allocator.free(done);
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{done} });

    testing.allocator.free(try f.run());
    var entry = try f.results.get(testing.io, testing.allocator, f.action);
    defer entry.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, result_bytes, entry.bytes);
    try testing.expectEqual(@as(u64, 1), f.remote.snapshotStats(testing.io).local_ac_writes);
    try testing.expectEqual(@as(usize, 0), f.fake.action_results.count());
}

test "an input missing locally and upstream fails with MISSING violations" {
    var f: Fixture = undefined;
    try f.init(.{ .store_large = false });
    defer f.deinit();
    try f.scriptSuccess(0);
    try testing.expectError(error.MissingInputs, f.run());
    try testing.expectEqual(reapi.StatusCode.failed_precondition, f.status.code.?);
    var named: std.ArrayListUnmanaged(cas.Digest) = .empty;
    defer named.deinit(testing.allocator);
    try missingDigests(testing.allocator, f.status.details_bin, &named);
    try testing.expectEqual(@as(usize, 1), named.items.len);
    try testing.expect(named.items[0].eql(f.large));
    try testing.expectEqual(@as(u32, 0), f.fake.callCount(.execute));
    try testing.expectEqual(@as(usize, 0), f.remote.memoCount(testing.io));
}

test "cancellation reaches the upstream while uploading and while running" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();

    f.fake.setBlocked(.find_missing_blobs, true);
    var result: anyerror![]u8 = error.Unset;
    var thread = try std.Thread.spawn(.{}, Fixture.runThread, .{ &f, &result });
    try f.fake.waitForInFlight(testing.io, .find_missing_blobs, 1);
    f.cancellation.store(true, .release);
    thread.join();
    try testing.expectError(error.ExecutionCancelled, result);
    f.fake.setBlocked(.find_missing_blobs, false);

    f.cancellation.store(false, .release);
    const queued = try fake_upstream.pendingOperation(testing.allocator, "upstream/op-2");
    defer testing.allocator.free(queued);
    const done = try doneWithResult(0);
    defer testing.allocator.free(done);
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{ queued, done }, .pause_after = 1 });
    f.fake.holdOperations(true);
    thread = try std.Thread.spawn(.{}, Fixture.runThread, .{ &f, &result });
    try f.fake.waitForInFlight(testing.io, .execute, 1);
    f.cancellation.store(true, .release);
    thread.join();
    try testing.expectError(error.ExecutionCancelled, result);
    try testing.expectEqual(@as(u32, 0), f.fake.inFlight(.execute));
}

test "the stats split each execution's time into inputs, Execute and recording" {
    var f: Fixture = undefined;
    try f.init(.{});
    defer f.deinit();
    const queued = try fake_upstream.pendingOperation(testing.allocator, "upstream/op-1");
    defer testing.allocator.free(queued);
    const done = try doneWithResult(0);
    defer testing.allocator.free(done);
    try f.fake.scriptExecute(testing.io, .{ .operations = &.{ queued, done }, .pause_after = 1 });
    f.fake.holdOperations(true);
    f.fake.setBlocked(.find_missing_blobs, true);

    var result: anyerror![]u8 = error.Unset;
    var thread = try std.Thread.spawn(.{}, Fixture.runThread, .{ &f, &result });
    try f.fake.waitForInFlight(testing.io, .find_missing_blobs, 1);
    _ = f.now.fetchAdd(300, .acq_rel);
    f.fake.setBlocked(.find_missing_blobs, false);
    try f.fake.waitForInFlight(testing.io, .execute, 1);
    _ = f.now.fetchAdd(500, .acq_rel);
    f.fake.holdOperations(false);
    thread.join();
    const operation = try result;
    defer testing.allocator.free(operation);

    const stats = f.remote.snapshotStats(testing.io);
    try testing.expectEqual(@as(u64, 300), stats.inputs_ns);
    try testing.expectEqual(@as(u64, 500), stats.execute_ns);
    try testing.expectEqual(@as(u64, 0), stats.record_ns);
    try testing.expectEqual(@as(u64, 1), stats.local_ac_writes);
}

test "rewriting the operation name keeps every other byte" {
    var rest = protobuf.Writer.init(testing.allocator);
    defer rest.deinit();
    try rest.writeBoolField(3, true);
    // A response whose value carries an unknown field (99) of its own.
    var value = protobuf.Writer.init(testing.allocator);
    defer value.deinit();
    try value.writeInt64Field(99, 42);
    try value.writeBoolField(2, true);
    try rest.writeMessageField(5, reapi.Any{ .type_url = reapi.execute_response_type_url, .value = value.writtenBytes() });
    // Unknown Operation fields.
    try rest.writeInt64Field(99, 7);
    try rest.writeBytesField(100, "zz");

    var metadata = protobuf.Writer.init(testing.allocator);
    defer metadata.deinit();
    try metadata.writeMessageField(2, reapi.Any{ .type_url = "type.googleapis.com/x", .value = "m" });
    var name = protobuf.Writer.init(testing.allocator);
    defer name.deinit();
    try name.writeStringField(1, "upstream/a-long-upstream-name");
    var ours = protobuf.Writer.init(testing.allocator);
    defer ours.deinit();
    try ours.writeStringField(1, our_name);

    // Name in the middle: metadata, name, rest.
    const original = try std.mem.concat(testing.allocator, u8, &.{ metadata.writtenBytes(), name.writtenBytes(), rest.writtenBytes() });
    defer testing.allocator.free(original);
    const rewritten = try rewriteOperationName(testing.allocator, original, our_name);
    defer testing.allocator.free(rewritten);
    const expected = try std.mem.concat(testing.allocator, u8, &.{ ours.writtenBytes(), metadata.writtenBytes(), rest.writtenBytes() });
    defer testing.allocator.free(expected);
    try testing.expectEqualSlices(u8, expected, rewritten);
    try testing.expectEqualSlices(u8, value.writtenBytes(), try responseValue(rewritten));

    try testing.expectError(error.InvalidUpstreamOperation, rewriteOperationName(testing.allocator, &.{ 0x0a, 0x05, 'a' }, our_name));
}
