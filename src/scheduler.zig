//! Execution scheduler: in-flight merging, scheduler-owned tasks, per-waiter
//! cancellation and server-side WaitExecution (hybrid tasks 3.2 and 3.4).
//!
//! Several Bazel servers (one per git worktree) share one daemon, and remote
//! execution uses relative paths, so identical Execute requests from different
//! clients are common. The scheduler turns them into one `Execution` with
//! several waiters:
//!
//! - Each Execute or WaitExecution call is a *waiter*. It runs on its own
//!   HTTP/2 response task, attaches to an `Execution`, and parks on the
//!   execution's done event (waking every `waiter_poll_ms` to poll its own
//!   stream cancellation, since cancellation in this codebase is polled, not
//!   signalled). A waiter never owns the work.
//! - The work runs on a task in the scheduler's own `std.Io.Group`, so a
//!   waiter leaving cannot tear it down. Each execution has its own
//!   cancellation flag, set only when its last waiter leaves.
//! - The finished result (an encoded, done `google.longrunning.Operation`,
//!   or a failure) is stored once in the refcounted `Execution` and written to
//!   every waiter.
//! - An execution is removed from the in-flight map before its waiters are
//!   woken, and as soon as its last waiter leaves, so a failed or cancelled
//!   execution is never joined by a later request: that request starts fresh.
//!   Failed results are not cached (the local backend keeps today's rules).
//!
//! Routing (hybrid task 3.1 wired in): the waiter that creates an execution
//! asks the `Router` where it may run (`Placement`) before anything else
//! happens to it, on its own response task. `PolicyRouter` builds the
//! `routing_policy.Input` from the Action and Command in the local CAS and the
//! creating waiter's RequestMetadata. The four policy routes map onto sides:
//! `local_only` and `either` run locally, `remote_only` and
//! `remote_preferred` run on the `remote` backend (`remote_preferred` runs
//! locally when no remote backend is configured; `remote_only` then fails
//! with FAILED_PRECONDITION naming the policy's reason).
//!
//! Local slots (hybrid task 4.1 wired in): with `Config.slots`, a local
//! execution first takes a slot from its invocation's FIFO (served
//! round-robin across `tool_invocation_id`s). A queued execution owns only a
//! `slot_pool.Ticket` inside the `Execution`, no task: whoever makes the pool
//! grant a ticket (an execution finishing, a new one queueing) starts the
//! granted executions under the scheduler lock. Persistent-worker actions are
//! admitted without a slot, since the worker pool already throttles them.
//!
//! Thread cost: one scheduler task per *running* execution (not per waiter
//! or queued execution) on top of the waiters' existing response tasks.
const std = @import("std");
const action_cache = @import("action_cache.zig");
const action_executor = @import("action_executor.zig");
const action_runner = @import("action_runner.zig");
const cas = @import("cas.zig");
const cas_eviction = @import("cas_eviction.zig");
const execution_service = @import("execution_service.zig");
const grpc_call = @import("grpc_call.zig");
const grpc_record = @import("grpc_record.zig");
const invocation_stats = @import("invocation_stats.zig");
const persistent_worker = @import("persistent_worker.zig");
const protobuf = @import("protobuf_wire.zig");
const reapi = @import("reapi.zig");
const request_metadata = @import("request_metadata.zig");
const routing_policy = @import("routing_policy.zig");
const slot_pool = @import("slot_pool.zig");
const upstream = @import("upstream.zig");

pub const Error = error{
    MissingActionDigest,
    MissingResponseWriter,
};

/// Kernel command-line token that turns the scheduler on in the guest
/// (`serve-vm --scheduler=on`). Off by default.
pub const cmdline_token = "actiond.scheduler=1";

pub fn enabledByCmdline(cmdline: []const u8) bool {
    var tokens = std.mem.tokenizeAny(u8, cmdline, " \n\t");
    while (tokens.next()) |token| {
        if (std.mem.eql(u8, token, cmdline_token)) return true;
    }
    return false;
}

/// Scheduler options on the guest kernel command line, written by
/// `vm_host.guestKernelArgs` from serve-vm flags. Each is optional; a
/// malformed value keeps the default (the host validates them first).
pub const CmdlineOptions = struct {
    /// `--routing-policy`: policy text (see `routing_policy.Policy.parse`),
    /// base64url without padding because the command line splits on spaces.
    routing_policy_base64: ?[]const u8 = null,
    /// `--local-slots`; 0 means one per guest CPU.
    local_slots: u32 = 0,
    /// `--spill-queue-wait-ms`; 0 disables wait-based spill.
    spill_wait_ms: u64 = Spill.default_max_queue_wait_ns / std.time.ns_per_ms,
    /// `--spill-queue-depth`; null means twice the slot count, 0 disables.
    spill_depth: ?usize = null,
    /// `--remote-memo-ttl-s`.
    remote_memo_ttl_s: u64 = 30 * 60,
    /// `--execution-mode`: what actions no policy rule places get.
    execution_mode: routing_policy.ExecutionMode = .default,

    pub const routing_policy_key = "actiond.routing_policy";
    pub const execution_mode_key = "actiond.execution_mode";
    pub const local_slots_key = "actiond.local_slots";
    pub const spill_wait_ms_key = "actiond.spill_wait_ms";
    pub const spill_depth_key = "actiond.spill_depth";
    pub const remote_memo_ttl_s_key = "actiond.remote_memo_ttl_s";

    /// Longest encoded policy accepted: the arm64 kernel command line is
    /// 2048 bytes in all, shared with the host's own boot arguments.
    pub const max_routing_policy_base64_len = 1024;
    pub const base64 = std.base64.url_safe_no_pad;

    pub fn parse(cmdline: []const u8) CmdlineOptions {
        var options = CmdlineOptions{};
        var tokens = std.mem.tokenizeAny(u8, cmdline, " \n\t");
        while (tokens.next()) |token| {
            const equals = std.mem.indexOfScalar(u8, token, '=') orelse continue;
            const key = token[0..equals];
            const value = token[equals + 1 ..];
            if (std.mem.eql(u8, key, routing_policy_key)) {
                options.routing_policy_base64 = value;
            } else if (std.mem.eql(u8, key, local_slots_key)) {
                options.local_slots = std.fmt.parseInt(u32, value, 10) catch options.local_slots;
            } else if (std.mem.eql(u8, key, spill_wait_ms_key)) {
                options.spill_wait_ms = std.fmt.parseInt(u64, value, 10) catch options.spill_wait_ms;
            } else if (std.mem.eql(u8, key, spill_depth_key)) {
                options.spill_depth = std.fmt.parseInt(usize, value, 10) catch options.spill_depth;
            } else if (std.mem.eql(u8, key, remote_memo_ttl_s_key)) {
                options.remote_memo_ttl_s = std.fmt.parseInt(u64, value, 10) catch options.remote_memo_ttl_s;
            } else if (std.mem.eql(u8, key, execution_mode_key)) {
                options.execution_mode = routing_policy.ExecutionMode.parse(value) orelse options.execution_mode;
            }
        }
        return options;
    }

    /// The configured policy (the default one without `--routing-policy`)
    /// with the configured execution mode.
    pub fn policy(self: CmdlineOptions, allocator: std.mem.Allocator) !routing_policy.Policy {
        var out = try self.parsedPolicy(allocator);
        out.mode = self.execution_mode;
        return out;
    }

    fn parsedPolicy(self: CmdlineOptions, allocator: std.mem.Allocator) !routing_policy.Policy {
        const encoded = self.routing_policy_base64 orelse return routing_policy.Policy.default();
        const text = try allocator.alloc(u8, try base64.Decoder.calcSizeForSlice(encoded));
        defer allocator.free(text);
        try base64.Decoder.decode(text, encoded);
        return routing_policy.Policy.parse(allocator, text, null);
    }

    pub fn slotCount(self: CmdlineOptions, cpu_count: usize) u32 {
        if (self.local_slots != 0) return self.local_slots;
        return @intCast(std.math.clamp(cpu_count, 1, std.math.maxInt(u32)));
    }

    pub fn spill(self: CmdlineOptions, slots: u32) Spill {
        return .{
            .max_queue_wait_ns = std.math.mul(u64, self.spill_wait_ms, std.time.ns_per_ms) catch std.math.maxInt(u64),
            .max_queue_depth = self.spill_depth orelse @as(usize, slots) * 2,
        };
    }

    pub fn memoTtlNs(self: CmdlineOptions) u64 {
        return std.math.mul(u64, self.remote_memo_ttl_s, std.time.ns_per_s) catch std.math.maxInt(u64);
    }
};

pub const operation_name_prefix = "operations/";
pub const execute_operation_metadata_type_url = "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteOperationMetadata";

/// What a backend needs to run one execution. Every slice points into memory
/// owned by the execution, valid until the backend's `execute` returns.
pub const Job = struct {
    request: reapi.ExecuteRequest,
    action_digest: cas.Digest,
    operation_name: []const u8,
    /// Copied from the waiter that created the execution. Merged waiters may
    /// carry different credentials or RequestMetadata; the execution uses the
    /// first waiter's for its whole lifetime (including later upstream calls),
    /// because one daemon serves one user (see hybrid-execution-design.md,
    /// "Tenancy"). Per-invocation accounting that needs every waiter's
    /// metadata must record it at attach time instead.
    ctx: *const grpc_call.RequestContext,
};

/// How an execution is carried out. The scheduler does not know whether the
/// work runs in this VM or upstream.
pub const Backend = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Runs `job` to completion on a scheduler-owned task and returns the
        /// encoded, done `Operation` (allocated with `allocator`, owned by the
        /// caller). `cancellation` is the execution's own flag; it is set when
        /// the last waiter leaves and must be polled. A backend that needs a
        /// rich gRPC status (with details) sets `status` and returns an error;
        /// the status is then sent to every waiter.
        execute: *const fn (
            ptr: *anyopaque,
            io: std.Io,
            allocator: std.mem.Allocator,
            job: *const Job,
            cancellation: *const std.atomic.Value(bool),
            status: *grpc_call.ResponseStatus,
        ) anyerror![]u8,
    };

    pub fn execute(
        self: Backend,
        io: std.Io,
        allocator: std.mem.Allocator,
        job: *const Job,
        cancellation: *const std.atomic.Value(bool),
        status: *grpc_call.ResponseStatus,
    ) anyerror![]u8 {
        return self.vtable.execute(self.ptr, io, allocator, job, cancellation, status);
    }
};

/// Which backend runs (or is running) an execution.
pub const Side = enum { local, remote };

/// Where an execution may run, decided once by the `Router` when the
/// execution is created. Self-contained (the detail is copied), so it can
/// outlive the Action/Command bytes it was derived from.
pub const Placement = struct {
    route: routing_policy.Route = .local_only,
    /// Static text for logs and error messages.
    reason: []const u8 = "",
    /// The action can only run remotely and no usable upstream exists: it
    /// fails with FAILED_PRECONDITION naming `reason` and `detail`.
    remote_unavailable: bool = false,
    /// A local run uses a persistent worker, which has its own capacity
    /// (`persistent_worker.Pool`): it is admitted without a local slot.
    own_capacity: bool = false,
    /// A local-only rule matched: never sent to the remote backend, not even
    /// when it cannot start locally.
    pinned_local: bool = false,
    detail_buffer: [max_detail_len]u8 = undefined,
    detail_len: usize = 0,

    pub const max_detail_len = 128;

    pub fn fromDecision(decision: routing_policy.Decision) Placement {
        var out = Placement{
            .route = decision.route,
            .reason = decision.reason,
            .remote_unavailable = decision.remote_unavailable,
            .pinned_local = decision.pinned_local,
        };
        out.setDetail(decision.detail);
        return out;
    }

    pub fn setDetail(self: *Placement, text: []const u8) void {
        const len = @min(text.len, max_detail_len);
        @memcpy(self.detail_buffer[0..len], text[0..len]);
        self.detail_len = len;
    }

    pub fn detail(self: *const Placement) []const u8 {
        return self.detail_buffer[0..self.detail_len];
    }
};

/// The route decision. Runs once per execution, on the creating waiter's
/// response task, before the execution is queued or started; it may read the
/// local CAS but must not block on the network.
pub const Router = struct {
    context: ?*anyopaque = null,
    place: *const fn (context: ?*anyopaque, io: std.Io, allocator: std.mem.Allocator, job: *const Job) Placement = alwaysLocal,

    pub const always_local: Router = .{};
};

fn alwaysLocal(_: ?*anyopaque, _: std.Io, _: std.mem.Allocator, _: *const Job) Placement {
    return .{ .route = .local_only, .reason = "no routing policy" };
}

/// Routes with `routing_policy.decide`, built from the Action and Command in
/// the local CAS, the creating waiter's RequestMetadata, the local
/// architecture and the upstream's state.
///
/// When the Action or Command is not in the local CAS (Bazel's union
/// FindMissingBlobs may have reported it present because only the upstream
/// has it), the policy still runs on what is known: the RequestMetadata and,
/// if the Action is local, its platform. A result that may run on either side
/// (or prefers remote) then goes remote first while the upstream is online,
/// since that is where the definition lives, and falls back to local like
/// `remote_preferred`; with no usable upstream it runs locally (and the local
/// executor reports the missing blob as it does today).
pub const PolicyRouter = struct {
    policy: *const routing_policy.Policy,
    blob_store: cas.Store,
    upstream: ?*upstream.Upstream = null,
    /// Decides `Placement.own_capacity`; null or disabled means no action
    /// uses a persistent worker.
    worker_pool: ?*persistent_worker.Pool = null,
    local_arch: routing_policy.Arch = routing_policy.Arch.native(),

    pub fn router(self: *PolicyRouter) Router {
        return .{ .context = self, .place = place };
    }

    fn place(context: ?*anyopaque, io: std.Io, allocator: std.mem.Allocator, job: *const Job) Placement {
        const self: *PolicyRouter = @ptrCast(@alignCast(context.?));
        var decoded = request_metadata.fromContext(allocator, job.ctx);
        defer decoded.deinit(allocator);
        var definition = ActionDefinition.load(io, allocator, self.blob_store, job.action_digest);
        defer definition.deinit(allocator);

        const input = routing_policy.Input{
            .properties = definition.properties(),
            .metadata = decoded.metadata,
            .argv0 = definition.argv0(),
            .local_arch = self.local_arch,
            .upstream = routing_policy.UpstreamState.of(self.upstream, io),
        };
        var placement = Placement.fromDecision(routing_policy.decide(self.policy, input));
        if (definition.command == null) {
            if (input.upstream == .online and (placement.route == .either or placement.route == .remote_preferred)) {
                placement.route = .remote_preferred;
                placement.reason = "action definition is not in the local CAS";
                placement.setDetail(if (definition.action == null) "Action" else "Command");
            }
        } else {
            placement.own_capacity = self.usesPersistentWorker(allocator, &definition);
        }
        logPlacement(job, decoded.metadata, &placement);
        return placement;
    }

    fn usesPersistentWorker(self: *PolicyRouter, allocator: std.mem.Allocator, definition: *const ActionDefinition) bool {
        const pool = self.worker_pool orelse return false;
        if (!pool.enabled()) return false;
        var plan = (persistent_worker.Plan.fromCommand(allocator, definition.command.?.command, definition.platform()) catch return false) orelse return false;
        plan.deinit(allocator);
        return true;
    }
};

fn logPlacement(job: *const Job, metadata: request_metadata.RequestMetadata, placement: *const Placement) void {
    var hash: [64]u8 = undefined;
    std.log.debug("route {s}/{d} mnemonic={s} target={s}: {s} ({s}{s}{s}) own_capacity={}", .{
        job.action_digest.formatHex(&hash),
        job.action_digest.size_bytes,
        metadata.action_mnemonic,
        metadata.target_id,
        @tagName(placement.route),
        placement.reason,
        if (placement.detail_len != 0) ": " else "",
        placement.detail(),
        placement.own_capacity,
    });
}

/// The Action and Command of an execution as far as the local CAS has them.
const ActionDefinition = struct {
    action: ?action_executor.LoadedAction = null,
    command: ?LoadedCommand = null,

    const LoadedCommand = struct {
        bytes: []u8,
        command: reapi.Command,
    };

    fn load(io: std.Io, allocator: std.mem.Allocator, store: cas.Store, action_digest: cas.Digest) ActionDefinition {
        var out = ActionDefinition{};
        out.action = action_executor.loadAction(io, allocator, store, action_digest) catch return out;
        const command_digest = cas.Digest.fromReapi(out.action.?.action.command_digest orelse return out) catch return out;
        const bytes = store.readAlloc(io, allocator, command_digest) catch return out;
        var reader = protobuf.Reader.init(bytes);
        const command = reapi.Command.decodeOwned(allocator, &reader) catch {
            allocator.free(bytes);
            return out;
        };
        out.command = .{ .bytes = bytes, .command = command };
        return out;
    }

    fn deinit(self: *ActionDefinition, allocator: std.mem.Allocator) void {
        if (self.command) |*command| {
            command.command.deinit(allocator);
            allocator.free(command.bytes);
        }
        if (self.action) |*action| action.deinit(allocator);
        self.* = undefined;
    }

    /// The Action's platform, else the Command's (Bazel copies it to both).
    fn platform(self: *const ActionDefinition) ?reapi.Platform {
        if (self.action) |loaded| {
            if (loaded.action.platform) |value| return value;
        }
        if (self.command) |loaded| return loaded.command.platform;
        return null;
    }

    fn properties(self: *const ActionDefinition) []const reapi.Platform.Property {
        const value = self.platform() orelse return &.{};
        return value.properties;
    }

    fn argv0(self: *const ActionDefinition) []const u8 {
        const loaded = self.command orelse return "";
        if (loaded.command.arguments.len == 0) return "";
        return loaded.command.arguments[0];
    }
};

/// Runs work through `execution_service.executeOperation`, i.e. the existing
/// local path (ActionCache check, sandboxed execution, ActionCache write).
///
/// Action failures come back as a done Operation, not an error: a program
/// that cannot start (`error.ActionExecutableUnavailable` from the runner,
/// also after a persistent-worker spawn falls back to the cold path) is an
/// uncached ExecuteResponse whose status is
/// `execution_service.executableUnavailableOperation`'s, and missing inputs
/// are `execution_service.missingInputsOperation`'s.
pub const LocalBackend = struct {
    executor: execution_service.Executor,

    pub fn backend(self: *LocalBackend) Backend {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: Backend.VTable = .{ .execute = execute };

    fn execute(
        ptr: *anyopaque,
        io: std.Io,
        allocator: std.mem.Allocator,
        job: *const Job,
        cancellation: *const std.atomic.Value(bool),
        status: *grpc_call.ResponseStatus,
    ) anyerror![]u8 {
        _ = status;
        const self: *LocalBackend = @ptrCast(@alignCast(ptr));
        var executor = self.executor;
        executor.scheduler = null;
        var operation = try execution_service.executeOperation(io, allocator, executor, job.ctx, job.request, cancellation);
        defer operation.deinit(allocator);
        return encode(allocator, &operation);
    }

    /// The bytes `execute` hands the scheduler for a completed operation.
    fn encode(allocator: std.mem.Allocator, operation: *const execution_service.CompletedOperation) ![]u8 {
        return reapi.encodeAlloc(allocator, operation.operation);
    }
};

pub const Config = struct {
    local: Backend,
    /// The upstream RBE backend (`remote_execute.RemoteBackend`). While null,
    /// `remote_preferred` runs locally and `remote_only` fails.
    remote: ?Backend = null,
    /// Local execution slots, one FIFO per `tool_invocation_id` served
    /// round-robin. Null runs every local execution at once (as before).
    /// Persistent-worker actions (`Placement.own_capacity`) are admitted
    /// without a slot: the worker pool throttles them.
    slots: ?*slot_pool.Pool = null,
    /// Whether the remote side is usable for fallbacks (and spill) is asked
    /// of this upstream's availability.
    upstream: ?*upstream.Upstream = null,
    /// When queued `either` work goes remote instead (needs `slots`).
    spill: Spill = .{},
    /// Where per-invocation counters go, shared with the rest of the guest.
    /// Null keeps them in the scheduler's own registry.
    invocations: ?*invocation_stats.Registry = null,
    router: Router = .always_local,
    /// Answers WaitExecution for operations that already finished.
    result_store: ?action_cache.Store = null,
    /// Each execution pins its action here from creation until its last
    /// waiter lets go of it.
    eviction: ?*cas_eviction.Tracker = null,
    /// How often a parked waiter wakes to poll its stream's cancellation. The
    /// waiter wakes at once when the execution finishes.
    waiter_poll_ms: u32 = 100,
};

/// Load-based spill thresholds, applied to the queue of the invocation an
/// execution waits in (`slot_pool.QueueInfo`).
pub const Spill = struct {
    /// Spill once the invocation's oldest queued execution has waited this
    /// long. 0 disables.
    max_queue_wait_ns: u64 = default_max_queue_wait_ns,
    /// Spill while the invocation has more than this many executions queued.
    /// 0 disables.
    max_queue_depth: usize = 0,

    pub const default_max_queue_wait_ns: u64 = 2 * std.time.ns_per_s;

    pub fn shouldSpill(self: Spill, info: slot_pool.QueueInfo) bool {
        if (self.max_queue_wait_ns != 0 and info.head_wait_ns >= self.max_queue_wait_ns) return true;
        return self.max_queue_depth != 0 and info.depth > self.max_queue_depth;
    }

    /// The same rule as a `slot_pool.AcquireOptions.give_up` hook.
    pub fn giveUp(self: *const Spill) slot_pool.GiveUp {
        return .{ .ctx = @constCast(self), .check = check };
    }

    fn check(ctx: *anyopaque, info: slot_pool.QueueInfo) bool {
        const self: *const Spill = @ptrCast(@alignCast(ctx));
        return self.shouldSpill(info);
    }
};

pub const Stats = struct {
    executions_started: u64 = 0,
    waiters_merged: u64 = 0,
    executions_abandoned: u64 = 0,
    /// Executions that left the slot queue for the remote backend.
    spilled: u64 = 0,
    /// Scheduler tasks alive now: one per running execution. Queued
    /// executions have none.
    tasks_running: u32 = 0,
    /// Executions running on the remote backend now.
    remote_running: u32 = 0,
    /// Most executions that ran on the remote backend at once.
    remote_running_peak: u32 = 0,
    /// Executions waiting for a local slot now.
    queued: usize = 0,
};

/// Per-invocation counters (hybrid task 4.3), keyed by the creating (or, for
/// `merged`, the joining) waiter's `tool_invocation_id`, kept in an
/// `invocation_stats.Registry` (bounded; see there).
pub const InvocationCounters = invocation_stats.ExecutionCounters;

pub const Scheduler = struct {
    allocator: std.mem.Allocator,
    config: Config,
    mutex: std.Io.Mutex = .init,
    /// In-flight executions by merge key (see `mergeKey`). Holds no reference;
    /// an entry is removed when the execution finishes or is abandoned.
    in_flight: std.StringHashMapUnmanaged(*Execution) = .empty,
    /// Executions whose ticket is queued in `config.slots`. They have no task
    /// until the ticket is granted (see `startGrantedLocked`).
    pending: std.ArrayListUnmanaged(*Execution) = .empty,
    tasks: std.Io.Group = .init,
    stats: Stats = .{},
    /// Used when `config.invocations` is null; see `invocationRegistry`.
    own_invocations: invocation_stats.Registry,
    /// Routing decisions counted by `<route> "<reason>"`. Reasons are static
    /// texts, so there are only a few keys. Keys are owned. Guarded by the
    /// mutex.
    routes: std.StringHashMapUnmanaged(u64) = .empty,

    pub fn init(allocator: std.mem.Allocator, config: Config) Scheduler {
        return .{
            .allocator = allocator,
            .config = config,
            .own_invocations = invocation_stats.Registry.init(allocator, .{}),
        };
    }

    fn invocationRegistry(self: *Scheduler) *invocation_stats.Registry {
        return self.config.invocations orelse &self.own_invocations;
    }

    /// Cancels every in-flight execution and waits for the scheduler's tasks.
    /// Callers must have stopped issuing requests and all waiters must have
    /// returned.
    pub fn deinit(self: *Scheduler, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        var it = self.in_flight.valueIterator();
        while (it.next()) |execution| execution.*.cancellation.store(true, .release);
        self.mutex.unlock(io);
        self.tasks.await(io) catch self.tasks.cancel(io);
        std.debug.assert(self.in_flight.count() == 0);
        std.debug.assert(self.pending.items.len == 0);
        self.in_flight.deinit(self.allocator);
        self.pending.deinit(self.allocator);
        self.own_invocations.deinit();
        var route_keys = self.routes.keyIterator();
        while (route_keys.next()) |key| self.allocator.free(key.*);
        self.routes.deinit(self.allocator);
        self.* = undefined;
    }

    /// The Execute RPC. Attaches to an identical in-flight execution or starts
    /// one, then writes the Operation stream to `call.writer`: first a
    /// not-done Operation carrying the operation name (so a client whose
    /// stream breaks can call WaitExecution), then the final, done Operation.
    /// `request` may borrow from the request body; it is copied as needed.
    pub fn execute(
        self: *Scheduler,
        io: std.Io,
        allocator: std.mem.Allocator,
        call: grpc_call.Call,
        request: reapi.ExecuteRequest,
    ) !void {
        const writer = call.writer orelse return error.MissingResponseWriter;
        const action_digest = try cas.Digest.fromReapi(request.action_digest orelse return error.MissingActionDigest);
        const attached = try self.attach(io, request, action_digest, call.ctx);
        const execution = attached.execution;
        defer self.leave(io, execution);
        // The creator routes and dispatches before anything that can fail, so
        // an execution never outlives its waiters undispatched.
        if (attached.created) self.route(io, execution);
        try writeAnnouncement(io, allocator, writer, execution);
        try self.waitAndDeliver(io, allocator, call, execution);
    }

    /// The WaitExecution RPC (REAPI `WaitExecutionRequest{name = 1}`).
    /// - In flight: attaches as one more waiter, exactly like Execute.
    /// - Finished, with a successful ActionCache entry: one done Operation
    ///   with that result (`cached_result = true`).
    /// - Anything else (unknown, malformed, failed or cancelled): NOT_FOUND,
    ///   which Bazel answers by sending Execute again.
    pub fn waitExecution(
        self: *Scheduler,
        io: std.Io,
        allocator: std.mem.Allocator,
        call: grpc_call.Call,
        request_payload: []const u8,
    ) !void {
        const writer = call.writer orelse return error.MissingResponseWriter;
        const name = try decodeWaitExecutionName(request_payload);
        const action_digest = parseOperationName(name) orelse return notFound(allocator, call, name);

        if (self.attachByDigest(io, action_digest)) |execution| {
            defer self.leave(io, execution);
            try writeAnnouncement(io, allocator, writer, execution);
            return self.waitAndDeliver(io, allocator, call, execution);
        }

        var entry = (try execution_service.lookupActionResult(io, allocator, self.config.result_store, action_digest)) orelse
            return notFound(allocator, call, name);
        defer entry.deinit(allocator);
        if (entry.result.exit_code != 0) return notFound(allocator, call, name);
        const response = try (reapi.ExecuteResponse{ .result = entry.result, .cached_result = true }).toAny(allocator);
        defer allocator.free(response.value);
        try writeOperation(io, allocator, writer, .{ .name = name, .done = true, .response = response });
    }

    /// Number of in-flight executions (for tests and stats).
    pub fn inFlightCount(self: *Scheduler, io: std.Io) usize {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.in_flight.count();
    }

    /// Waiters attached to the in-flight execution of `action_digest`, summed
    /// over merge keys (for tests and stats).
    pub fn waiterCount(self: *Scheduler, io: std.Io, action_digest: cas.Digest) u32 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var total: u32 = 0;
        var it = self.in_flight.valueIterator();
        while (it.next()) |execution| {
            if (execution.*.action_digest.eql(action_digest)) total += execution.*.waiters;
        }
        return total;
    }

    pub fn snapshotStats(self: *Scheduler, io: std.Io) Stats {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.stats;
    }

    /// The counters of one invocation ("" for requests without one), or
    /// null when it has none (never seen, or expired).
    pub fn invocationCounters(self: *Scheduler, io: std.Io, invocation: []const u8) ?InvocationCounters {
        return self.invocationRegistry().executionCounters(io, invocation);
    }

    /// Appends `scheduler_*` lines for the control stats call: totals, one
    /// `scheduler_route <route> "<reason>" N` line per routing decision seen,
    /// the slot pool, and one `scheduler_invocation <id> local=N ...` line per
    /// invocation the registry retains.
    pub fn appendStats(self: *Scheduler, io: std.Io, allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8)) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const stats = self.stats;
        try out.print(allocator,
            \\scheduler_executions_started {d}
            \\scheduler_waiters_merged {d}
            \\scheduler_executions_abandoned {d}
            \\scheduler_spilled {d}
            \\scheduler_tasks_running {d}
            \\scheduler_remote_running {d}
            \\scheduler_remote_running_peak {d}
            \\scheduler_queued {d}
            \\
        , .{ stats.executions_started, stats.waiters_merged, stats.executions_abandoned, stats.spilled, stats.tasks_running, stats.remote_running, stats.remote_running_peak, stats.queued });
        var routes = self.routes.iterator();
        while (routes.next()) |entry| try out.print(allocator, "scheduler_route {s} {d}\n", .{ entry.key_ptr.*, entry.value_ptr.* });
        if (self.config.slots) |pool| {
            const slots = pool.snapshot(io);
            try out.print(allocator,
                \\scheduler_slots_capacity {d}
                \\scheduler_slots_in_use {d}
                \\scheduler_slots_unslotted_in_use {d}
                \\scheduler_slots_waiting_invocations {d}
                \\
            , .{ slots.capacity, slots.in_use, slots.unslotted_in_use, slots.waiting_invocations });
        }
        try self.invocationRegistry().appendSchedulerLines(io, allocator, out);
    }

    /// Adds one to an invocation's counter. Best effort: without memory for
    /// a new invocation the event is not counted.
    fn countLocked(self: *Scheduler, io: std.Io, invocation: []const u8, comptime field: std.meta.FieldEnum(InvocationCounters)) void {
        self.invocationRegistry().countExecution(io, invocation, field);
    }

    /// Counts one routing decision. Best effort, like `countLocked`.
    fn countRouteLocked(self: *Scheduler, placement: Placement) void {
        var buffer: [256]u8 = undefined;
        const key = std.fmt.bufPrint(&buffer, "{t} \"{s}\"", .{ placement.route, placement.reason }) catch return;
        self.bumpRouteKeyLocked(key);
    }

    fn bumpRouteKeyLocked(self: *Scheduler, key: []const u8) void {
        if (self.routes.getPtr(key)) |count| {
            count.* += 1;
            return;
        }
        const owned = self.allocator.dupe(u8, key) catch return;
        self.routes.put(self.allocator, owned, 1) catch self.allocator.free(owned);
    }

    fn countOutcomeLocked(self: *Scheduler, io: std.Io, execution: *const Execution, outcome: Outcome) void {
        if (execution.cancellation.load(.acquire)) return;
        switch (outcome) {
            .failure => |failure| {
                if (failure.err == error.ExecutionCancelled) return;
                self.countLocked(io, execution.invocation_id, .failures);
            },
            .operation => |operation| {
                const summary = OperationSummary.parse(operation) orelse OperationSummary{};
                if (summary.cached_result) {
                    self.countLocked(io, execution.invocation_id, .cache_hits);
                } else switch (execution.side) {
                    .local => self.countLocked(io, execution.invocation_id, .local),
                    .remote => self.countLocked(io, execution.invocation_id, .remote),
                }
                if (summary.status_code != .ok or summary.exit_code != 0) self.countLocked(io, execution.invocation_id, .failures);
            },
        }
    }

    const Attached = struct {
        execution: *Execution,
        /// The caller created the execution and must `route` it.
        created: bool,
    };

    fn attach(
        self: *Scheduler,
        io: std.Io,
        request: reapi.ExecuteRequest,
        action_digest: cas.Digest,
        ctx: *const grpc_call.RequestContext,
    ) !Attached {
        var key_buffer: [max_key_prefix_len]u8 = undefined;
        var metadata = request_metadata.fromContext(self.allocator, ctx);
        defer metadata.deinit(self.allocator);
        const invocation = metadata.metadata.tool_invocation_id;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        // A request that accepts cached results may join a fresh execution
        // (skip_cache_lookup = true), but a skip_cache_lookup request must not
        // join one that may answer from the ActionCache.
        const candidates: []const bool = if (request.skip_cache_lookup) &.{true} else &.{ false, true };
        for (candidates) |skip| {
            const key = try mergeKey(&key_buffer, self.allocator, request.instance_name, action_digest, skip);
            defer if (key.owned) self.allocator.free(key.bytes);
            if (self.in_flight.get(key.bytes)) |execution| {
                execution.waiters += 1;
                execution.refs += 1;
                self.stats.waiters_merged += 1;
                // Counted for the joining waiter's invocation: it got a
                // result without running anything.
                self.countLocked(io, invocation, .merged);
                return .{ .execution = execution, .created = false };
            }
        }

        const execution = try Execution.create(self.allocator, request, action_digest, ctx, invocation);
        errdefer execution.destroy(self.allocator, io);
        // Queued, running locally or uploading inputs for a remote run: its
        // inputs stay until it finishes, whichever way it ends.
        execution.pin = try cas_eviction.acquire(self.config.eviction, io, .action, action_digest);
        try self.in_flight.put(self.allocator, execution.key, execution);
        self.stats.executions_started += 1;
        return .{ .execution = execution, .created = true };
    }

    /// Asks the router where `execution` may run and dispatches it. Called
    /// once, by the creating waiter, without the scheduler lock. Never fails:
    /// a dispatch failure finishes the execution with that error.
    fn route(self: *Scheduler, io: std.Io, execution: *Execution) void {
        const job = execution.job();
        const placement = self.config.router.place(self.config.router.context, io, self.allocator, &job);
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        defer self.startGrantedLocked(io);
        execution.placement = placement;
        self.countRouteLocked(placement);
        if (placement.remote_unavailable) return self.failLocked(io, execution, .failed_precondition, "{s}: {s}", .{ placement.reason, placement.detail() });
        switch (placement.route) {
            .local_only, .either => self.admitLocalLocked(io, execution),
            .remote_preferred => if (self.config.remote != null)
                self.startLocked(io, execution, .remote)
            else
                self.admitLocalLocked(io, execution),
            .remote_only => if (self.config.remote != null)
                self.startLocked(io, execution, .remote)
            else
                self.failLocked(io, execution, .failed_precondition, "needs remote execution but no remote backend is configured: {s}", .{placement.detail()}),
        }
    }

    /// Runs `execution` locally once it holds a slot: at once when one is
    /// free (or it needs none), else it waits in its invocation's queue
    /// without a task. Callers run `startGrantedLocked` afterwards.
    fn admitLocalLocked(self: *Scheduler, io: std.Io, execution: *Execution) void {
        const pool = self.config.slots orelse return self.startLocked(io, execution, .local);
        if (execution.placement.own_capacity) {
            execution.slot = pool.admitUnslotted(io);
            return self.startLocked(io, execution, .local);
        }
        self.pending.ensureUnusedCapacity(self.allocator, 1) catch |err| {
            return self.finishLocked(io, execution, .{ .failure = .{ .err = err, .status = .{} } });
        };
        execution.ticket = .{};
        pool.enqueue(io, &execution.ticket, execution.invocation_id) catch |err| {
            return self.finishLocked(io, execution, .{ .failure = .{ .err = err, .status = .{} } });
        };
        execution.side = .local;
        execution.phase = .queued;
        self.pending.appendAssumeCapacity(execution);
        self.stats.queued += 1;
        if (execution.placement.route == .either and !execution.remote_tried) execution.spill_candidate.store(true, .release);
        self.spillIfStarvedLocked(io, execution);
    }

    /// Load-based spill (hybrid task 4.2), decided per execution while it
    /// waits for a slot: when it is queued, may run on either side, has not
    /// been tried remotely, the remote side is usable, and its invocation's
    /// queue is over `Config.spill`'s limits, it leaves the queue and runs
    /// remotely. Checked when it queues and on every poll of its waiters.
    fn spillIfStarvedLocked(self: *Scheduler, io: std.Io, execution: *Execution) void {
        if (execution.phase != .queued) return;
        if (execution.placement.route != .either or execution.remote_tried) return;
        if (!self.remoteUsable(io)) return;
        const pool = self.config.slots.?;
        if (!self.config.spill.shouldSpill(pool.queueInfo(io, execution.invocation_id))) return;
        // Granted in the meantime: it runs locally.
        if (!pool.withdraw(io, &execution.ticket)) return;
        self.unqueueLocked(execution);
        execution.ticket = .{};
        execution.spilled = true;
        self.stats.spilled += 1;
        self.countLocked(io, execution.invocation_id, .spilled);
        self.startLocked(io, execution, .remote);
    }

    fn pollSpill(self: *Scheduler, io: std.Io, execution: *Execution) void {
        // Most waiters belong to running executions (all of them in
        // remote-first mode): skip the lock for those.
        if (!execution.spill_candidate.load(.acquire)) return;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.spillIfStarvedLocked(io, execution);
    }

    /// Starts every queued execution whose ticket the pool has granted. Any
    /// call that can make the pool grant (enqueue, release) is followed by
    /// this before the scheduler lock is released, so a granted ticket never
    /// waits for a poll and a queued execution never holds a thread.
    fn startGrantedLocked(self: *Scheduler, io: std.Io) void {
        var index: usize = 0;
        while (index < self.pending.items.len) {
            const execution = self.pending.items[index];
            if (!execution.ticket.isGranted()) {
                index += 1;
                continue;
            }
            self.unqueueLocked(execution);
            execution.ticket = .{};
            execution.slot = .{ .consumes_slot = true };
            self.startLocked(io, execution, .local);
            // A failed start released the slot, which may have granted an
            // earlier entry: scan again from the start.
            index = 0;
        }
    }

    fn unqueueLocked(self: *Scheduler, execution: *Execution) void {
        const index = std.mem.indexOfScalar(*Execution, self.pending.items, execution).?;
        _ = self.pending.swapRemove(index);
        self.stats.queued -= 1;
    }

    /// Starts the execution's task on `side`. On failure the execution
    /// finishes with the error (and gives back its slot).
    fn startLocked(self: *Scheduler, io: std.Io, execution: *Execution, side: Side) void {
        execution.side = side;
        execution.phase = .running;
        execution.spill_candidate.store(false, .release);
        switch (side) {
            .local => execution.local_tried = true,
            .remote => execution.remote_tried = true,
        }
        self.tasks.concurrent(io, runExecution, .{ self, io, execution }) catch |err| {
            self.releaseSlotLocked(io, execution);
            return self.finishLocked(io, execution, .{ .failure = .{ .err = err, .status = .{} } });
        };
        self.stats.tasks_running += 1;
        if (side == .remote) {
            self.stats.remote_running += 1;
            self.stats.remote_running_peak = @max(self.stats.remote_running_peak, self.stats.remote_running);
        }
    }

    /// Gives back the execution's slot, if it holds one. Callers run
    /// `startGrantedLocked` afterwards.
    fn releaseSlotLocked(self: *Scheduler, io: std.Io, execution: *Execution) void {
        const slot = execution.slot orelse return;
        execution.slot = null;
        self.config.slots.?.release(io, slot);
    }

    /// Finishes `execution` with a gRPC status built from `fmt`.
    fn failLocked(
        self: *Scheduler,
        io: std.Io,
        execution: *Execution,
        code: reapi.StatusCode,
        comptime fmt: []const u8,
        args: anytype,
    ) void {
        var status = grpc_call.ResponseStatus{};
        const outcome: Outcome = outcome: {
            const message = std.fmt.allocPrint(self.allocator, fmt, args) catch |err| break :outcome .{ .failure = .{ .err = err, .status = status } };
            defer self.allocator.free(message);
            status.set(self.allocator, .{ .code = code, .message = message }) catch |err| break :outcome .{ .failure = .{ .err = err, .status = status } };
            break :outcome .{ .failure = .{ .err = error.GrpcStatus, .status = status } };
        };
        self.finishLocked(io, execution, outcome);
    }

    fn attachByDigest(self: *Scheduler, io: std.Io, action_digest: cas.Digest) ?*Execution {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var it = self.in_flight.valueIterator();
        while (it.next()) |entry| {
            const execution = entry.*;
            if (!execution.action_digest.eql(action_digest)) continue;
            execution.waiters += 1;
            execution.refs += 1;
            self.stats.waiters_merged += 1;
            return execution;
        }
        return null;
    }

    /// Detaches one waiter. The last waiter leaving an unfinished execution
    /// cancels it and removes it from the map so new requests start fresh.
    fn leave(self: *Scheduler, io: std.Io, execution: *Execution) void {
        self.mutex.lockUncancelable(io);
        execution.waiters -= 1;
        if (execution.waiters == 0 and !execution.done.isSet()) {
            execution.cancellation.store(true, .release);
            self.removeLocked(execution);
            self.stats.executions_abandoned += 1;
            // A queued execution has no task to notice the cancellation: take
            // it out of the slot queue and finish it here.
            if (execution.phase == .queued) {
                self.unqueueLocked(execution);
                if (!self.config.slots.?.withdraw(io, &execution.ticket)) {
                    // Granted but not started cannot happen (see
                    // `startGrantedLocked`); give the slot back regardless.
                    self.config.slots.?.release(io, .{ .consumes_slot = true });
                    self.startGrantedLocked(io);
                }
                self.finishLocked(io, execution, .{ .failure = .{ .err = error.ExecutionCancelled, .status = .{} } });
            }
        }
        const destroy = self.releaseLocked(execution);
        self.mutex.unlock(io);
        if (destroy) execution.destroy(self.allocator, io);
    }

    fn removeLocked(self: *Scheduler, execution: *Execution) void {
        const current = self.in_flight.get(execution.key) orelse return;
        if (current == execution) _ = self.in_flight.remove(execution.key);
    }

    fn releaseLocked(_: *Scheduler, execution: *Execution) bool {
        execution.refs -= 1;
        return execution.refs == 0;
    }

    fn runExecution(self: *Scheduler, io: std.Io, execution: *Execution) void {
        const job = execution.job();
        const backend = switch (execution.side) {
            .local => self.config.local,
            .remote => self.config.remote.?,
        };
        const outcome = runBackend(backend, io, self.allocator, &job, &execution.cancellation);
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.stats.tasks_running -= 1;
        if (execution.side == .remote) self.stats.remote_running -= 1;
        self.releaseSlotLocked(io, execution);
        self.completeLocked(io, execution, outcome);
        self.startGrantedLocked(io);
    }

    /// Decides what a backend's outcome means: the final result, or a retry
    /// on the other side (fallback matrix):
    ///
    /// | Ran on | Route | Outcome | Next |
    /// | --- | --- | --- | --- |
    /// | local | either, local_only (not pinned by a rule) | executable cannot start (done Operation whose status `action_runner.ExecFailure.matches`), remote usable, not tried remotely | remote; if that fails for an infrastructure reason, the local failure is delivered |
    /// | local | after a remote fallback | executable cannot start | the remote failure is delivered (the local one would only confuse) |
    /// | remote | remote_preferred (remote-first default, remote-preferred mnemonic, definition only upstream), either (spilled) | infrastructure failure (`remoteFallbackReason`: unavailable, rejected, lost stream, executor error without a result), not tried locally | local, once, through the slot pool; the remote failure is held |
    /// | remote | remote_only | `RemoteUnavailable` | FAILED_PRECONDITION naming the policy's reason |
    /// | any | any | anything else, including a non-zero exit, an action timeout, a failed status with a result, missing inputs, cancellation | delivered as is, never re-run |
    fn completeLocked(self: *Scheduler, io: std.Io, execution: *Execution, outcome: Outcome) void {
        var result = outcome;
        if (!execution.cancellation.load(.acquire)) switch (execution.side) {
            .local => if (self.shouldRetryRemotely(io, execution, result)) {
                execution.held = result;
                self.countLocked(io, execution.invocation_id, .fallbacks_to_remote);
                return self.startLocked(io, execution, .remote);
            } else if (execution.held != null and executableUnavailable(result)) {
                // Fell back from a remote failure and cannot run here either:
                // the remote failure says why the action did not run.
                const held = execution.held.?;
                execution.held = null;
                return self.deliverRemoteFailureLocked(io, execution, held, result);
            },
            .remote => if (remoteFallbackReason(result)) |fallback_reason| {
                if (execution.held) |held| {
                    // The remote retry of a local start failure did not run:
                    // the local failure is the more useful answer.
                    execution.held = null;
                    execution.side = .local;
                    result.deinit(self.allocator);
                    result = held;
                } else if (!execution.local_tried and (execution.placement.route == .remote_preferred or execution.placement.route == .either)) {
                    execution.held = result;
                    self.countLocked(io, execution.invocation_id, .fallbacks_to_local);
                    self.countFallbackLocked(io, execution.invocation_id, fallback_reason);
                    logFallback(execution, result, fallback_reason);
                    return self.admitLocalLocked(io, execution);
                } else if (execution.placement.route == .remote_only and result.failure.err == error.RemoteUnavailable) {
                    result.deinit(self.allocator);
                    return self.failLocked(io, execution, .failed_precondition, "needs remote execution ({s}: {s}) but the upstream is unavailable", .{ execution.placement.reason, execution.placement.detail() });
                }
            },
        };
        if (execution.held) |*held| {
            held.deinit(self.allocator);
            execution.held = null;
        }
        self.finishLocked(io, execution, result);
    }

    /// Finishes with the held remote failure `remote` after the local
    /// fallback `local` could not start the executable. A failure without a
    /// gRPC status (the upstream was unreachable) gets UNAVAILABLE naming
    /// both sides.
    fn deliverRemoteFailureLocked(self: *Scheduler, io: std.Io, execution: *Execution, remote: Outcome, local: Outcome) void {
        var held = remote;
        var local_result = local;
        defer local_result.deinit(self.allocator);
        if (held.failure.status.code != null) return self.finishLocked(io, execution, held);
        const err = held.failure.err;
        held.deinit(self.allocator);
        const summary = OperationSummary.parse(local_result.operation) orelse OperationSummary{};
        self.failLocked(io, execution, .unavailable, "the upstream did not run the action ({s}) and it cannot run locally: {s}", .{ fallbackReasonText(err), summary.status_message });
    }

    /// Counts one fallback to local under `fallback_to_local "<reason>"` in
    /// the route stats. Best effort, like `countRouteLocked`.
    /// Also counts it for the invocation, by reason.
    fn countFallbackLocked(self: *Scheduler, io: std.Io, invocation: []const u8, reason: []const u8) void {
        if (fallbackReasonKind(reason)) |kind| self.invocationRegistry().countFallbackReason(io, invocation, kind);
        var buffer: [256]u8 = undefined;
        const key = std.fmt.bufPrint(&buffer, "fallback_to_local \"{s}\"", .{reason}) catch return;
        self.bumpRouteKeyLocked(key);
    }

    fn shouldRetryRemotely(self: *Scheduler, io: std.Io, execution: *const Execution, outcome: Outcome) bool {
        if (execution.remote_tried or execution.placement.pinned_local) return false;
        if (execution.placement.route != .either and execution.placement.route != .local_only) return false;
        if (!self.remoteUsable(io)) return false;
        // `LocalBackend` reports a program that cannot start as a done
        // Operation; an error from it means something else failed.
        return executableUnavailable(outcome);
    }

    /// A remote backend is configured and its upstream is online. Without an
    /// `upstream` to ask (tests), a configured remote backend counts as usable.
    fn remoteUsable(self: *Scheduler, io: std.Io) bool {
        if (self.config.remote == null) return false;
        const up = self.config.upstream orelse return true;
        return up.isOnline(io);
    }

    fn runBackend(
        backend: Backend,
        io: std.Io,
        allocator: std.mem.Allocator,
        job: *const Job,
        cancellation: *const std.atomic.Value(bool),
    ) Outcome {
        var status = grpc_call.ResponseStatus{};
        if (backend.execute(io, allocator, job, cancellation, &status)) |operation| {
            status.deinit(allocator);
            return .{ .operation = operation };
        } else |err| {
            return .{ .failure = .{ .err = err, .status = status } };
        }
    }

    /// Publishes the outcome and drops the execution's owner reference (held
    /// from creation by whoever is responsible for it: the router, the queue
    /// or the running task). Destroys the execution if no waiter remains.
    fn finishLocked(self: *Scheduler, io: std.Io, execution: *Execution, outcome: Outcome) void {
        self.countOutcomeLocked(io, execution, outcome);
        // Remove before waking anyone: a request arriving from now on starts
        // a new execution instead of receiving this result or failure.
        self.removeLocked(execution);
        execution.outcome = outcome;
        execution.done.set(io);
        if (self.releaseLocked(execution)) execution.destroy(self.allocator, io);
    }

    fn waitAndDeliver(
        self: *Scheduler,
        io: std.Io,
        allocator: std.mem.Allocator,
        call: grpc_call.Call,
        execution: *Execution,
    ) !void {
        const poll: std.Io.Timeout = .{ .duration = .{
            .raw = .fromMilliseconds(self.config.waiter_poll_ms),
            .clock = .awake,
        } };
        while (!execution.done.isSet()) {
            if (call.cancellation) |token| {
                if (token.load(.acquire)) return error.ExecutionCancelled;
            }
            execution.done.waitTimeout(io, poll) catch |err| switch (err) {
                error.Timeout => if (self.config.slots != null) self.pollSpill(io, execution),
                error.Canceled => return error.Canceled,
            };
        }
        switch (execution.outcome) {
            .operation => |operation| {
                const record = try grpc_record.encodeAlloc(allocator, .{ .payload = operation });
                defer allocator.free(record);
                try call.writer.?.writeAll(io, allocator, record);
            },
            .failure => |failure| return deliverFailure(allocator, call, failure),
        }
    }
};

const Outcome = union(enum) {
    /// Encoded, done `Operation`.
    operation: []u8,
    failure: Failure,

    fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .operation => |operation| allocator.free(operation),
            .failure => |*failure| failure.status.deinit(allocator),
        }
        self.* = undefined;
    }
};

/// Why a remote attempt failed for an infrastructure reason (static text,
/// also the `fallback_to_local` stats key), or null when the outcome is the
/// action's own result (see `remote_execute.zig` for the errors):
/// - `RemoteUnavailable`: the upstream was offline or unreachable, or said
///   UNAVAILABLE before accepting the action;
/// - `RemoteRejected`: it refused the action before running it;
/// - `RemoteStreamLost`, `RemoteInfrastructure`: it accepted the action but
///   lost the operation, or its executor failed without producing a result.
fn remoteFallbackReason(outcome: Outcome) ?[]const u8 {
    return switch (outcome) {
        .operation => null,
        .failure => |failure| fallbackReasonOf(failure.err),
    };
}

pub const fallback_reasons = struct {
    pub const unavailable = "upstream unavailable";
    pub const rejected = "upstream rejected";
    pub const infrastructure = "upstream infrastructure error";
};

fn fallbackReasonKind(reason: []const u8) ?invocation_stats.FallbackReason {
    inline for (@typeInfo(invocation_stats.FallbackReason).@"enum".fields) |field| {
        if (std.mem.eql(u8, reason, @field(fallback_reasons, field.name))) return @field(invocation_stats.FallbackReason, field.name);
    }
    return null;
}

fn fallbackReasonOf(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.RemoteUnavailable => fallback_reasons.unavailable,
        error.RemoteRejected => fallback_reasons.rejected,
        error.RemoteStreamLost, error.RemoteInfrastructure => fallback_reasons.infrastructure,
        else => null,
    };
}

fn fallbackReasonText(err: anyerror) []const u8 {
    return fallbackReasonOf(err) orelse @errorName(err);
}

/// A done Operation from the local backend saying the executable could not
/// start (nothing ran).
fn executableUnavailable(outcome: Outcome) bool {
    return switch (outcome) {
        .failure => false,
        .operation => |operation| summary: {
            const summary = OperationSummary.parse(operation) orelse break :summary false;
            break :summary summary.executable_unavailable;
        },
    };
}

fn logFallback(execution: *const Execution, remote: Outcome, reason: []const u8) void {
    const failure = remote.failure;
    std.log.info("remote attempt of {s}/{d} failed ({s}: {s} code={s} \"{s}\"); running it locally", .{
        execution.action_hash_hex[0..],
        execution.action_digest.size_bytes,
        reason,
        @errorName(failure.err),
        if (failure.status.code) |code| @tagName(code) else "none",
        failure.status.message[0..@min(failure.status.message.len, 200)],
    });
}

/// Writes a client-supplied invocation id as one stats token.
const appendInvocationId = invocation_stats.appendId;

/// What the scheduler reads from a done Operation, borrowed from its bytes.
/// Best effort: null when the bytes do not parse.
pub const OperationSummary = struct {
    status_code: reapi.StatusCode = .ok,
    status_message: []const u8 = "",
    has_result: bool = false,
    exit_code: i32 = 0,
    cached_result: bool = false,
    /// The status is the executor's "cannot execute" failure
    /// (`action_runner.ExecFailure`): nothing ran.
    executable_unavailable: bool = false,

    pub fn parse(bytes: []const u8) ?OperationSummary {
        var reader = protobuf.Reader.init(bytes);
        const operation = reapi.Operation.decode(&reader) catch return null;
        var out = OperationSummary{};
        if (operation.err) |status| {
            out.setStatus(status);
            return out;
        }
        const response = operation.response orelse return out;
        var response_reader = protobuf.Reader.init(response.value);
        const decoded = reapi.ExecuteResponse.decode(&response_reader) catch return null;
        if (decoded.status) |status| out.setStatus(status);
        if (decoded.result) |result| {
            out.has_result = true;
            out.exit_code = result.exit_code;
        }
        out.cached_result = decoded.cached_result;
        return out;
    }

    fn setStatus(self: *OperationSummary, status: reapi.Status) void {
        self.status_code = status.code;
        self.status_message = status.message;
        self.executable_unavailable = action_runner.ExecFailure.matches(status);
    }
};

const Failure = struct {
    err: anyerror,
    status: grpc_call.ResponseStatus,
};

const Execution = struct {
    /// Merge key; also the in-flight map key.
    key: []u8,
    action_digest: cas.Digest,
    action_hash_hex: [64]u8,
    instance_name: []u8,
    skip_cache_lookup: bool,
    operation_name: []u8,
    ctx: grpc_call.RequestContext,
    cancellation: std.atomic.Value(bool) = .init(false),
    done: std.Io.Event = .unset,
    /// Attached waiters; guarded by the scheduler mutex.
    waiters: u32 = 1,
    /// Waiters plus the running task; guarded by the scheduler mutex.
    refs: u32 = 2,
    /// Valid once `done` is set.
    outcome: Outcome = undefined,
    /// Set by `Scheduler.route`, under the scheduler mutex.
    placement: Placement = .{},
    /// The backend running (or about to run) it; guarded by the scheduler
    /// mutex, read by the running task.
    side: Side = .local,
    /// Guarded by the scheduler mutex.
    phase: Phase = .routing,
    /// Queue entry in `Config.slots` while `phase == .queued`; lives here so
    /// that no thread has to wait on it.
    ticket: slot_pool.Ticket = .{},
    /// The local admission held while running locally.
    slot: ?slot_pool.Slot = null,
    /// `tool_invocation_id` of the creating waiter ("" when absent): the
    /// slot queue it waits in.
    invocation_id: []u8,
    /// Sides it has been started on; guarded by the scheduler mutex.
    local_tried: bool = false,
    remote_tried: bool = false,
    /// Left the slot queue for the remote backend (load-based spill).
    spilled: bool = false,
    /// Set while it waits for a slot and could still spill, so waiter polls
    /// take the scheduler lock only then. Read without the lock.
    spill_candidate: std.atomic.Value(bool) = .init(false),
    /// A local failure kept while the execution is retried remotely.
    held: ?Outcome = null,
    /// Eviction pin on the action, from creation until `destroy`.
    pin: cas_eviction.Pin = .none,

    const Phase = enum { routing, queued, running };

    fn create(
        allocator: std.mem.Allocator,
        request: reapi.ExecuteRequest,
        action_digest: cas.Digest,
        ctx: *const grpc_call.RequestContext,
        invocation: []const u8,
    ) !*Execution {
        const self = try allocator.create(Execution);
        errdefer allocator.destroy(self);
        var key_buffer: [max_key_prefix_len]u8 = undefined;
        const key = try mergeKey(&key_buffer, allocator, request.instance_name, action_digest, request.skip_cache_lookup);
        const owned_key = if (key.owned) key.bytes else try allocator.dupe(u8, key.bytes);
        errdefer allocator.free(owned_key);
        const instance_name = try allocator.dupe(u8, request.instance_name);
        errdefer allocator.free(instance_name);
        const operation_name = try operationName(allocator, action_digest);
        errdefer allocator.free(operation_name);
        var owned_ctx = try cloneContext(allocator, ctx);
        errdefer owned_ctx.deinit(allocator);
        const invocation_id = try allocator.dupe(u8, invocation);
        errdefer allocator.free(invocation_id);

        self.* = .{
            .key = owned_key,
            .action_digest = action_digest,
            .action_hash_hex = undefined,
            .instance_name = instance_name,
            .skip_cache_lookup = request.skip_cache_lookup,
            .operation_name = operation_name,
            .ctx = owned_ctx,
            .invocation_id = invocation_id,
        };
        _ = action_digest.formatHex(&self.action_hash_hex);
        return self;
    }

    fn executeRequest(self: *const Execution) reapi.ExecuteRequest {
        return .{
            .instance_name = self.instance_name,
            .skip_cache_lookup = self.skip_cache_lookup,
            .action_digest = .{ .hash = &self.action_hash_hex, .size_bytes = @intCast(self.action_digest.size_bytes) },
        };
    }

    fn job(self: *const Execution) Job {
        return .{
            .request = self.executeRequest(),
            .action_digest = self.action_digest,
            .operation_name = self.operation_name,
            .ctx = &self.ctx,
        };
    }

    fn destroy(self: *Execution, allocator: std.mem.Allocator, io: std.Io) void {
        self.pin.release(io);
        if (self.done.isSet()) self.outcome.deinit(allocator);
        if (self.held) |*held| held.deinit(allocator);
        self.ctx.deinit(allocator);
        allocator.free(self.invocation_id);
        allocator.free(self.operation_name);
        allocator.free(self.instance_name);
        allocator.free(self.key);
        allocator.destroy(self);
    }
};

const max_key_prefix_len = 128;

const MergeKey = struct {
    bytes: []u8,
    owned: bool,
};

/// Two Execute requests are the same execution when they name the same
/// action digest (which covers the command, inputs, platform, timeout and
/// do_not_cache), the same instance name (upstream may treat instances as
/// separate namespaces), and the same skip_cache_lookup (see `attach`).
/// Priorities and cache/execution policies do not change the result and are
/// ignored.
fn mergeKey(
    buffer: *[max_key_prefix_len]u8,
    allocator: std.mem.Allocator,
    instance_name: []const u8,
    action_digest: cas.Digest,
    skip_cache_lookup: bool,
) !MergeKey {
    var hash: [64]u8 = undefined;
    const prefix = std.fmt.bufPrint(buffer, "{c}{s}-{d}/", .{
        @as(u8, if (skip_cache_lookup) 's' else 'c'),
        action_digest.formatHex(&hash),
        action_digest.size_bytes,
    }) catch unreachable;
    if (prefix.len + instance_name.len <= buffer.len) {
        @memcpy(buffer[prefix.len..][0..instance_name.len], instance_name);
        return .{ .bytes = buffer[0 .. prefix.len + instance_name.len], .owned = false };
    }
    const owned = try std.mem.concat(allocator, u8, &.{ prefix, instance_name });
    return .{ .bytes = owned, .owned = true };
}

/// `operations/<hash>-<size>`, as `execution_service` names completed
/// operations.
fn operationName(allocator: std.mem.Allocator, action_digest: cas.Digest) ![]u8 {
    var hash: [64]u8 = undefined;
    return std.fmt.allocPrint(allocator, operation_name_prefix ++ "{s}-{d}", .{
        action_digest.formatHex(&hash),
        action_digest.size_bytes,
    });
}

fn parseOperationName(name: []const u8) ?cas.Digest {
    if (!std.mem.startsWith(u8, name, operation_name_prefix)) return null;
    const rest = name[operation_name_prefix.len..];
    const dash = std.mem.indexOfScalar(u8, rest, '-') orelse return null;
    const size = std.fmt.parseInt(u64, rest[dash + 1 ..], 10) catch return null;
    const hash = cas.parseHexHash(rest[0..dash]) catch return null;
    return .{ .hash = hash, .size_bytes = size };
}

fn decodeWaitExecutionName(payload: []const u8) ![]const u8 {
    var reader = protobuf.Reader.init(payload);
    var name: []const u8 = "";
    while (try reader.next()) |tag| {
        switch (tag.field_number) {
            1 => name = try reader.readString(),
            else => try reader.skipField(tag.wire_type),
        }
    }
    return name;
}

fn notFound(allocator: std.mem.Allocator, call: grpc_call.Call, name: []const u8) !void {
    const message = try std.fmt.allocPrint(allocator, "operation {s} is not in flight and has no cached result", .{name});
    defer allocator.free(message);
    return call.fail(allocator, .{ .code = .not_found, .message = message });
}

fn deliverFailure(allocator: std.mem.Allocator, call: grpc_call.Call, failure: Failure) !void {
    const code = failure.status.code orelse return failure.err;
    const out = call.status orelse return error.GrpcStatus;
    // No errdefer: this function always returns an error.
    const message = try allocator.dupe(u8, failure.status.message);
    const details_bin = allocator.dupe(u8, failure.status.details_bin) catch |err| {
        allocator.free(message);
        return err;
    };
    out.deinit(allocator);
    out.* = .{ .code = code, .message = message, .details_bin = details_bin };
    return error.GrpcStatus;
}

fn cloneContext(allocator: std.mem.Allocator, source: *const grpc_call.RequestContext) !grpc_call.RequestContext {
    var out = grpc_call.RequestContext{};
    errdefer out.deinit(allocator);
    inline for (@typeInfo(grpc_call.RequestContext).@"struct".fields) |field| {
        if (@field(source, field.name)) |value| @field(out, field.name) = try allocator.dupe(u8, value);
    }
    return out;
}

/// `ExecuteOperationMetadata{stage = 1, action_digest = 2}`.
const ExecuteOperationMetadata = struct {
    const executing: i32 = 3;

    stage: i32,
    action_digest: reapi.Digest,

    pub fn encode(self: ExecuteOperationMetadata, writer: *protobuf.Writer) !void {
        try writer.writeInt32Field(1, self.stage);
        try writer.writeMessageField(2, self.action_digest);
    }
};

fn writeAnnouncement(io: std.Io, allocator: std.mem.Allocator, writer: anytype, execution: *const Execution) !void {
    const metadata = try reapi.encodeAlloc(allocator, ExecuteOperationMetadata{
        .stage = ExecuteOperationMetadata.executing,
        .action_digest = .{ .hash = &execution.action_hash_hex, .size_bytes = @intCast(execution.action_digest.size_bytes) },
    });
    defer allocator.free(metadata);
    try writeOperation(io, allocator, writer, .{
        .name = execution.operation_name,
        .metadata = .{ .type_url = execute_operation_metadata_type_url, .value = metadata },
    });
}

fn writeOperation(io: std.Io, allocator: std.mem.Allocator, writer: anytype, operation: reapi.Operation) !void {
    const payload = try reapi.encodeAlloc(allocator, operation);
    defer allocator.free(payload);
    const record = try grpc_record.encodeAlloc(allocator, .{ .payload = payload });
    defer allocator.free(record);
    try writer.writeAll(io, allocator, record);
}

// ---------------------------------------------------------------------------
// Tests

const testing = std.testing;

/// A backend whose executions block until the test opens `gate` (or the
/// execution is cancelled), then succeed with `exit_code` or fail.
const FakeBackend = struct {
    gate: std.Io.Event = .unset,
    calls: std.atomic.Value(u32) = .init(0),
    running: std.atomic.Value(u32) = .init(0),
    max_running: std.atomic.Value(u32) = .init(0),
    cancelled: std.atomic.Value(u32) = .init(0),
    fail_with: ?anyerror = null,
    fail_status: ?reapi.StatusCode = null,
    fail_message: []const u8 = "fake backend failure",
    /// A done Operation whose ExecuteResponse carries this status (and no
    /// result), as the local executor reports setup failures.
    done_status: ?reapi.StatusCode = null,
    /// Answer with these encoded Operation bytes (see `localOperation`).
    operation: ?[]const u8 = null,
    exit_code: i32 = 7,
    /// Answer as an ActionCache hit.
    cached: bool = false,

    fn backend(self: *FakeBackend) Backend {
        return .{ .ptr = self, .vtable = &.{ .execute = execute } };
    }

    fn execute(
        ptr: *anyopaque,
        io: std.Io,
        allocator: std.mem.Allocator,
        job: *const Job,
        cancellation: *const std.atomic.Value(bool),
        status: *grpc_call.ResponseStatus,
    ) anyerror![]u8 {
        const self: *FakeBackend = @ptrCast(@alignCast(ptr));
        _ = self.calls.fetchAdd(1, .acq_rel);
        const running = self.running.fetchAdd(1, .acq_rel) + 1;
        _ = self.max_running.fetchMax(running, .acq_rel);
        defer _ = self.running.fetchSub(1, .acq_rel);
        while (!self.gate.isSet()) {
            if (cancellation.load(.acquire)) {
                _ = self.cancelled.fetchAdd(1, .acq_rel);
                return error.ExecutionCancelled;
            }
            self.gate.waitTimeout(io, .{ .duration = .{ .raw = .fromMilliseconds(2), .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => {},
                else => return err,
            };
        }
        if (self.fail_status) |code| {
            try status.set(allocator, .{ .code = code, .message = self.fail_message });
            // `fail_with` names the error the status comes with.
            return self.fail_with orelse error.GrpcStatus;
        }
        if (self.fail_with) |err| return err;
        if (self.operation) |bytes| return allocator.dupe(u8, bytes);
        const execute_response: reapi.ExecuteResponse = if (self.done_status) |code|
            .{ .status = .{ .code = code, .message = self.fail_message } }
        else
            .{ .result = .{ .exit_code = self.exit_code }, .cached_result = self.cached };
        const response = try execute_response.toAny(allocator);
        defer allocator.free(response.value);
        return reapi.encodeAlloc(allocator, reapi.Operation{ .name = job.operation_name, .done = true, .response = response });
    }
};

/// One client stream: its own cancellation flag, response bytes and status.
const TestWaiter = struct {
    cancellation: std.atomic.Value(bool) = .init(false),
    finished: std.atomic.Value(bool) = .init(false),
    mutex: std.Io.Mutex = .init,
    output: std.ArrayListUnmanaged(u8) = .empty,
    status: grpc_call.ResponseStatus = .{},
    result: anyerror!void = {},
    /// Backs the hex hash of this waiter's request until the task reads it.
    hash: [64]u8 = undefined,
    /// Owned by the waiter (testing allocator).
    ctx: grpc_call.RequestContext = .{},

    fn deinit(self: *TestWaiter) void {
        self.output.deinit(testing.allocator);
        self.status.deinit(testing.allocator);
        self.ctx.deinit(testing.allocator);
    }

    fn call(self: *TestWaiter) grpc_call.Call {
        return .{
            .method = "/test",
            .ctx = &self.ctx,
            .writer = .{ .ctx = self, .write_all = writeAll },
            .cancellation = &self.cancellation,
            .status = &self.status,
        };
    }

    fn writeAll(ptr: *anyopaque, io: std.Io, allocator: std.mem.Allocator, bytes: []const u8) anyerror!void {
        const self: *TestWaiter = @ptrCast(@alignCast(ptr));
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        try self.output.appendSlice(allocator, bytes);
    }

    fn runExecute(self: *TestWaiter, scheduler: *Scheduler, request: reapi.ExecuteRequest) void {
        self.result = scheduler.execute(testing.io, testing.allocator, self.call(), request);
        self.finished.store(true, .release);
    }

    fn runWait(self: *TestWaiter, scheduler: *Scheduler, payload: []const u8) void {
        self.result = scheduler.waitExecution(testing.io, testing.allocator, self.call(), payload);
        self.finished.store(true, .release);
    }

    /// The Operations written to this stream, decoded (borrowing `output`).
    fn operations(self: *TestWaiter, out: []reapi.Operation) ![]reapi.Operation {
        var it = grpc_record.Iterator.init(self.output.items);
        var count: usize = 0;
        while (try it.next()) |message| : (count += 1) {
            var reader = protobuf.Reader.init(message.payload);
            out[count] = try reapi.Operation.decode(&reader);
        }
        return out[0..count];
    }

    fn finalExitCode(self: *TestWaiter) !i32 {
        var buffer: [4]reapi.Operation = undefined;
        const ops = try self.operations(&buffer);
        const last = ops[ops.len - 1];
        try testing.expect(last.done);
        var reader = protobuf.Reader.init(last.response.?.value);
        const response = try reapi.ExecuteResponse.decode(&reader);
        return response.result.?.exit_code;
    }
};

fn waitUntil(comptime what: []const u8, context: anytype, comptime predicate: fn (@TypeOf(context)) bool) !void {
    var attempts: usize = 0;
    while (!predicate(context)) : (attempts += 1) {
        if (attempts > 10_000) {
            std.debug.print("timed out waiting for {s}\n", .{what});
            return error.TestTimedOut;
        }
        try testing.io.sleep(.fromMilliseconds(1), .awake);
    }
}

/// Places every execution as `placement` says.
const FixedRouter = struct {
    placement: Placement = .{ .route = .local_only, .reason = "test" },

    fn router(self: *FixedRouter) Router {
        return .{ .context = self, .place = place };
    }

    fn place(context: ?*anyopaque, _: std.Io, _: std.mem.Allocator, _: *const Job) Placement {
        const self: *FixedRouter = @ptrCast(@alignCast(context.?));
        return self.placement;
    }
};

const Harness = struct {
    /// The local backend.
    fake: FakeBackend = .{},
    /// The remote backend, configured when `with_remote` is set.
    remote: FakeBackend = .{},
    with_remote: bool = false,
    /// Asked whether the remote side is usable; null counts as usable.
    up: ?*upstream.Upstream = null,
    slots: ?*slot_pool.Pool = null,
    routes: FixedRouter = .{},
    eviction: ?*cas_eviction.Tracker = null,
    scheduler: Scheduler = undefined,
    group: std.Io.Group = .init,

    fn start(self: *Harness) void {
        self.scheduler = Scheduler.init(testing.allocator, .{
            .local = self.fake.backend(),
            .remote = if (self.with_remote) self.remote.backend() else null,
            .upstream = self.up,
            .slots = self.slots,
            .router = self.routes.router(),
            .waiter_poll_ms = 5,
            .eviction = self.eviction,
        });
    }

    fn finish(self: *Harness) void {
        self.fake.gate.set(testing.io);
        self.remote.gate.set(testing.io);
        self.group.await(testing.io) catch {};
        self.scheduler.deinit(testing.io);
    }

    fn spawnExecute(self: *Harness, waiter: *TestWaiter, digest: cas.Digest) !void {
        const request: reapi.ExecuteRequest = .{ .action_digest = digest.toReapi(&waiter.hash) };
        try self.group.concurrent(testing.io, TestWaiter.runExecute, .{ waiter, &self.scheduler, request });
    }

    fn waitForWaiters(self: *Harness, digest: cas.Digest, count: u32) !void {
        const Context = struct { h: *Harness, d: cas.Digest, n: u32 };
        try waitUntil("waiters", Context{ .h = self, .d = digest, .n = count }, struct {
            fn f(c: Context) bool {
                return c.h.scheduler.waiterCount(testing.io, c.d) == c.n;
            }
        }.f);
    }
};

fn waitFinished(waiter: *TestWaiter) !void {
    try waitUntil("waiter to finish", waiter, struct {
        fn f(w: *TestWaiter) bool {
            return w.finished.load(.acquire);
        }
    }.f);
}

test "N waiters on one digest share one execution and the same result" {
    inline for (.{ 2, 5 }) |n| {
        var h = Harness{};
        h.start();
        defer h.finish();
        var waiters: [n]TestWaiter = @splat(.{});
        defer for (&waiters) |*w| w.deinit();
        const digest = cas.Digest.fromBytes("shared action");

        for (&waiters) |*w| try h.spawnExecute(w, digest);
        try h.waitForWaiters(digest, n);
        try testing.expectEqual(@as(usize, 1), h.scheduler.inFlightCount(testing.io));

        h.fake.gate.set(testing.io);
        try h.group.await(testing.io);

        try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
        for (&waiters) |*w| {
            try w.result;
            try testing.expectEqual(@as(i32, 7), try w.finalExitCode());
            var buffer: [4]reapi.Operation = undefined;
            const ops = try w.operations(&buffer);
            try testing.expectEqual(@as(usize, 2), ops.len);
            try testing.expect(!ops[0].done);
            try testing.expectEqualStrings(execute_operation_metadata_type_url, ops[0].metadata.?.type_url);
            var name_hash: [64]u8 = undefined;
            const expected_name = try std.fmt.allocPrint(testing.allocator, "operations/{s}-{d}", .{ digest.formatHex(&name_hash), digest.size_bytes });
            defer testing.allocator.free(expected_name);
            try testing.expectEqualStrings(expected_name, ops[0].name);
            try testing.expectEqualStrings(expected_name, ops[1].name);
            try testing.expectEqualSlices(u8, waiters[0].output.items, w.output.items);
        }
        const stats = h.scheduler.snapshotStats(testing.io);
        try testing.expectEqual(@as(u64, 1), stats.executions_started);
        try testing.expectEqual(@as(u64, n - 1), stats.waiters_merged);
        try testing.expectEqual(@as(usize, 0), h.scheduler.inFlightCount(testing.io));
        try testing.expectEqual(InvocationCounters{ .local = 1, .merged = n - 1, .failures = 1 }, h.scheduler.invocationCounters(testing.io, "").?);
    }
}

test "first waiter cancelling leaves the execution running for the second" {
    var h = Harness{};
    h.start();
    defer h.finish();
    var first = TestWaiter{};
    defer first.deinit();
    var second = TestWaiter{};
    defer second.deinit();
    const digest = cas.Digest.fromBytes("cancel first");

    try h.spawnExecute(&first, digest);
    try h.waitForWaiters(digest, 1);
    try h.spawnExecute(&second, digest);
    try h.waitForWaiters(digest, 2);

    first.cancellation.store(true, .release);
    try waitFinished(&first);
    try testing.expectError(error.ExecutionCancelled, first.result);
    try testing.expectEqual(@as(u32, 1), h.scheduler.waiterCount(testing.io, digest));
    try testing.expectEqual(@as(u32, 0), h.fake.cancelled.load(.acquire));

    h.fake.gate.set(testing.io);
    try h.group.await(testing.io);
    try second.result;
    try testing.expectEqual(@as(i32, 7), try second.finalExitCode());
    try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
    try testing.expectEqual(@as(u32, 0), h.fake.cancelled.load(.acquire));
}

test "an execution pins its action until it finishes, however it ends" {
    var tracker = cas_eviction.Tracker.init(testing.allocator);
    defer tracker.deinit();
    const Held = struct {
        fn zero(t: *cas_eviction.Tracker) bool {
            return t.pins.heldCount() == 0;
        }
    };

    // Success, with merged waiters: one pin, gone once delivered.
    {
        var h = Harness{ .eviction = &tracker };
        h.start();
        defer h.finish();
        var waiters: [3]TestWaiter = @splat(.{});
        defer for (&waiters) |*w| w.deinit();
        const digest = cas.Digest.fromBytes("pinned action");
        for (&waiters) |*w| try h.spawnExecute(w, digest);
        try h.waitForWaiters(digest, 3);
        try testing.expectEqual(@as(u64, 1), tracker.pins.heldCount());
        h.fake.gate.set(testing.io);
        try h.group.await(testing.io);
        for (&waiters) |*w| try w.result;
        try testing.expectEqual(@as(u64, 0), tracker.pins.heldCount());
    }
    // A backend error.
    {
        var h = Harness{ .eviction = &tracker };
        h.fake.fail_with = error.SandboxSetupFailed;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        const digest = cas.Digest.fromBytes("failing pinned action");
        try h.spawnExecute(&waiter, digest);
        try h.waitForWaiters(digest, 1);
        try testing.expectEqual(@as(u64, 1), tracker.pins.heldCount());
        h.fake.gate.set(testing.io);
        try h.group.await(testing.io);
        try testing.expectError(error.SandboxSetupFailed, waiter.result);
        try testing.expectEqual(@as(u64, 0), tracker.pins.heldCount());
    }
    // Every waiter leaves a running execution: released once it stops.
    {
        var h = Harness{ .eviction = &tracker };
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        const digest = cas.Digest.fromBytes("abandoned pinned action");
        try h.spawnExecute(&waiter, digest);
        try h.waitForWaiters(digest, 1);
        try testing.expectEqual(@as(u64, 1), tracker.pins.heldCount());
        waiter.cancellation.store(true, .release);
        try waitFinished(&waiter);
        try testing.expectError(error.ExecutionCancelled, waiter.result);
        try waitUntil("the cancelled run to release its pin", &tracker, Held.zero);
    }
}

test "last waiter cancelling cancels the execution and a new request starts fresh" {
    var h = Harness{};
    h.start();
    defer h.finish();
    var first = TestWaiter{};
    defer first.deinit();
    var second = TestWaiter{};
    defer second.deinit();
    var third = TestWaiter{};
    defer third.deinit();
    const digest = cas.Digest.fromBytes("cancel all");

    try h.spawnExecute(&first, digest);
    try h.spawnExecute(&second, digest);
    try h.waitForWaiters(digest, 2);

    first.cancellation.store(true, .release);
    second.cancellation.store(true, .release);
    try waitFinished(&first);
    try waitFinished(&second);
    try testing.expectError(error.ExecutionCancelled, first.result);
    try testing.expectError(error.ExecutionCancelled, second.result);
    try testing.expectEqual(@as(usize, 0), h.scheduler.inFlightCount(testing.io));
    try waitUntil("backend to see cancellation", &h.fake, struct {
        fn f(fake: *FakeBackend) bool {
            return fake.cancelled.load(.acquire) == 1;
        }
    }.f);

    try h.spawnExecute(&third, digest);
    h.fake.gate.set(testing.io);
    try h.group.await(testing.io);
    try third.result;
    try testing.expectEqual(@as(i32, 7), try third.finalExitCode());
    try testing.expectEqual(@as(u32, 2), h.fake.calls.load(.acquire));
}

test "a failure reaches every attached waiter but not a later request" {
    var h = Harness{};
    h.start();
    defer h.finish();
    h.fake.fail_with = error.SandboxSetupFailed;
    var waiters: [3]TestWaiter = @splat(.{});
    defer for (&waiters) |*w| w.deinit();
    const digest = cas.Digest.fromBytes("failing action");

    for (&waiters) |*w| try h.spawnExecute(w, digest);
    try h.waitForWaiters(digest, 3);
    h.fake.gate.set(testing.io);
    try h.group.await(testing.io);
    for (&waiters) |*w| try testing.expectError(error.SandboxSetupFailed, w.result);
    try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));

    h.fake.fail_with = null;
    var later = TestWaiter{};
    defer later.deinit();
    try h.spawnExecute(&later, digest);
    try h.group.await(testing.io);
    try later.result;
    try testing.expectEqual(@as(i32, 7), try later.finalExitCode());
    try testing.expectEqual(@as(u32, 2), h.fake.calls.load(.acquire));
}

test "a rich status from the backend is sent to every waiter" {
    var h = Harness{};
    h.start();
    defer h.finish();
    h.fake.fail_status = .failed_precondition;
    var waiters: [2]TestWaiter = @splat(.{});
    defer for (&waiters) |*w| w.deinit();
    const digest = cas.Digest.fromBytes("missing inputs");

    for (&waiters) |*w| try h.spawnExecute(w, digest);
    try h.waitForWaiters(digest, 2);
    h.fake.gate.set(testing.io);
    try h.group.await(testing.io);
    for (&waiters) |*w| {
        try testing.expectError(error.GrpcStatus, w.result);
        try testing.expectEqual(reapi.StatusCode.failed_precondition, w.status.code.?);
        try testing.expectEqualStrings("fake backend failure", w.status.message);
    }
}

test "different digests run concurrently" {
    var h = Harness{};
    h.start();
    defer h.finish();
    var a = TestWaiter{};
    defer a.deinit();
    var b = TestWaiter{};
    defer b.deinit();
    const digest_a = cas.Digest.fromBytes("action a");
    const digest_b = cas.Digest.fromBytes("action b");

    try h.spawnExecute(&a, digest_a);
    try h.spawnExecute(&b, digest_b);
    try waitUntil("both executions running", &h.fake, struct {
        fn f(fake: *FakeBackend) bool {
            return fake.running.load(.acquire) == 2;
        }
    }.f);
    try testing.expectEqual(@as(usize, 2), h.scheduler.inFlightCount(testing.io));
    h.fake.gate.set(testing.io);
    try h.group.await(testing.io);
    try a.result;
    try b.result;
    try testing.expectEqual(@as(u32, 2), h.fake.max_running.load(.acquire));
}

test "the stats count remote executions running now and at most at once" {
    var h = Harness{ .with_remote = true };
    h.routes.placement = .{ .route = .remote_preferred, .reason = "test" };
    h.start();
    defer h.finish();
    var waiters: [3]TestWaiter = @splat(.{});
    defer for (&waiters) |*w| w.deinit();
    const names = [_][]const u8{ "remote a", "remote b", "remote c" };
    for (&waiters, names) |*w, name| try h.spawnExecute(w, cas.Digest.fromBytes(name));
    try waitUntil("three remote executions running", &h.remote, struct {
        fn f(fake: *FakeBackend) bool {
            return fake.running.load(.acquire) == 3;
        }
    }.f);
    const during = h.scheduler.snapshotStats(testing.io);
    try testing.expectEqual(@as(u32, 3), during.remote_running);
    try testing.expectEqual(@as(u32, 3), during.remote_running_peak);

    h.remote.gate.set(testing.io);
    try h.group.await(testing.io);
    for (&waiters) |*w| try w.result;
    const after = h.scheduler.snapshotStats(testing.io);
    try testing.expectEqual(@as(u32, 0), after.remote_running);
    try testing.expectEqual(@as(u32, 3), after.remote_running_peak);
    try testing.expectEqual(@as(u32, 0), h.fake.calls.load(.acquire));

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(testing.allocator);
    try h.scheduler.appendStats(testing.io, testing.allocator, &out);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_remote_running 0\nscheduler_remote_running_peak 3\n") != null);
}

test "skip_cache_lookup requests do not join executions that may answer from the cache" {
    var h = Harness{};
    h.start();
    defer h.finish();
    var normal = TestWaiter{};
    defer normal.deinit();
    var skipping = TestWaiter{};
    defer skipping.deinit();
    var joins_skip = TestWaiter{};
    defer joins_skip.deinit();
    const digest = cas.Digest.fromBytes("skip cache");

    try h.spawnExecute(&normal, digest);
    try h.waitForWaiters(digest, 1);
    try h.group.concurrent(testing.io, TestWaiter.runExecute, .{ &skipping, &h.scheduler, reapi.ExecuteRequest{
        .action_digest = digest.toReapi(&skipping.hash),
        .skip_cache_lookup = true,
    } });
    try h.waitForWaiters(digest, 2);
    try testing.expectEqual(@as(usize, 2), h.scheduler.inFlightCount(testing.io));

    try h.spawnExecute(&joins_skip, digest);
    try h.waitForWaiters(digest, 3);
    try testing.expectEqual(@as(usize, 2), h.scheduler.inFlightCount(testing.io));

    h.fake.gate.set(testing.io);
    try h.group.await(testing.io);
    try normal.result;
    try skipping.result;
    try joins_skip.result;
    try testing.expectEqual(@as(u32, 2), h.fake.calls.load(.acquire));
}

fn waitExecutionPayload(name: []const u8) ![]u8 {
    var writer = protobuf.Writer.init(testing.allocator);
    errdefer writer.deinit();
    try writer.writeStringField(1, name);
    return writer.bytes.toOwnedSlice(testing.allocator);
}

test "WaitExecution attaches to an in-flight execution" {
    var h = Harness{};
    h.start();
    defer h.finish();
    var executing = TestWaiter{};
    defer executing.deinit();
    var reattached = TestWaiter{};
    defer reattached.deinit();
    const digest = cas.Digest.fromBytes("reattach");

    try h.spawnExecute(&executing, digest);
    try h.waitForWaiters(digest, 1);
    var ops_buffer: [4]reapi.Operation = undefined;
    try waitUntil("announcement", &executing, struct {
        fn f(w: *TestWaiter) bool {
            w.mutex.lockUncancelable(testing.io);
            defer w.mutex.unlock(testing.io);
            return w.output.items.len != 0;
        }
    }.f);
    // The client's stream breaks after it learned the operation name.
    const name = try testing.allocator.dupe(u8, (try executing.operations(&ops_buffer))[0].name);
    defer testing.allocator.free(name);
    // Keep the execution alive across the gap with a second client.
    var other = TestWaiter{};
    defer other.deinit();
    try h.spawnExecute(&other, digest);
    try h.waitForWaiters(digest, 2);
    executing.cancellation.store(true, .release);
    try waitFinished(&executing);
    try h.waitForWaiters(digest, 1);

    const payload = try waitExecutionPayload(name);
    defer testing.allocator.free(payload);
    try h.group.concurrent(testing.io, TestWaiter.runWait, .{ &reattached, &h.scheduler, payload });
    try h.waitForWaiters(digest, 2);
    h.fake.gate.set(testing.io);
    try h.group.await(testing.io);

    try reattached.result;
    try testing.expectEqual(@as(i32, 7), try reattached.finalExitCode());
    try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
}

test "WaitExecution answers unknown and malformed names with NOT_FOUND" {
    var h = Harness{};
    h.start();
    defer h.finish();
    const unknown = try operationName(testing.allocator, cas.Digest.fromBytes("never ran"));
    defer testing.allocator.free(unknown);
    for ([_][]const u8{ unknown, "operations/zz-1", "elsewhere/abc" }) |name| {
        var waiter = TestWaiter{};
        defer waiter.deinit();
        const payload = try waitExecutionPayload(name);
        defer testing.allocator.free(payload);
        waiter.runWait(&h.scheduler, payload);
        try testing.expectError(error.GrpcStatus, waiter.result);
        try testing.expectEqual(reapi.StatusCode.not_found, waiter.status.code.?);
        try testing.expectEqual(@as(usize, 0), waiter.output.items.len);
    }
}

test "WaitExecution answers a finished operation from the ActionCache" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = action_cache.Store.init(tmp.dir);
    var fake = FakeBackend{};
    var scheduler = Scheduler.init(testing.allocator, .{ .local = fake.backend(), .result_store = store });
    defer scheduler.deinit(testing.io);

    const finished = cas.Digest.fromBytes("finished action");
    try store.put(testing.io, testing.allocator, finished, .{ .exit_code = 0 });
    const failed = cas.Digest.fromBytes("failed action");
    try store.put(testing.io, testing.allocator, failed, .{ .exit_code = 1 });

    const finished_name = try operationName(testing.allocator, finished);
    defer testing.allocator.free(finished_name);
    var waiter = TestWaiter{};
    defer waiter.deinit();
    const payload = try waitExecutionPayload(finished_name);
    defer testing.allocator.free(payload);
    waiter.runWait(&scheduler, payload);
    try waiter.result;
    var ops_buffer: [4]reapi.Operation = undefined;
    const ops = try waiter.operations(&ops_buffer);
    try testing.expectEqual(@as(usize, 1), ops.len);
    try testing.expect(ops[0].done);
    try testing.expectEqualStrings(finished_name, ops[0].name);
    var reader = protobuf.Reader.init(ops[0].response.?.value);
    const response = try reapi.ExecuteResponse.decode(&reader);
    try testing.expect(response.cached_result);
    try testing.expectEqual(@as(i32, 0), response.result.?.exit_code);

    const failed_name = try operationName(testing.allocator, failed);
    defer testing.allocator.free(failed_name);
    var failed_waiter = TestWaiter{};
    defer failed_waiter.deinit();
    const failed_payload = try waitExecutionPayload(failed_name);
    defer testing.allocator.free(failed_payload);
    failed_waiter.runWait(&scheduler, failed_payload);
    try testing.expectError(error.GrpcStatus, failed_waiter.result);
    try testing.expectEqual(reapi.StatusCode.not_found, failed_waiter.status.code.?);
    try testing.expectEqual(@as(u32, 0), fake.calls.load(.acquire));
}

test "the execution keeps its own copy of the first waiter's request context" {
    var context = grpc_call.RequestContext{};
    try context.capture(testing.allocator, grpc_call.authorization_header, "Bearer first");
    try context.capture(testing.allocator, grpc_call.request_metadata_header, "CgQ");
    var copy = try cloneContext(testing.allocator, &context);
    defer copy.deinit(testing.allocator);
    context.deinit(testing.allocator);
    try testing.expectEqualStrings("Bearer first", copy.authorization.?);
    try testing.expectEqualStrings("CgQ", copy.request_metadata_bin.?);
    try testing.expect(copy.buildbuddy_api_key == null);
}

test "the scheduler is enabled only by its exact kernel command-line token" {
    try testing.expect(enabledByCmdline("console=hvc0 actiond.scheduler=1 quiet\n"));
    try testing.expect(enabledByCmdline("actiond.scheduler=1"));
    try testing.expect(!enabledByCmdline(""));
    try testing.expect(!enabledByCmdline("console=hvc0 quiet"));
    try testing.expect(!enabledByCmdline("actiond.scheduler=0"));
    try testing.expect(!enabledByCmdline("actiond.scheduler=10"));
}

test "operation names round-trip and reject malformed names" {
    const digest = cas.Digest.fromBytes("round trip");
    const name = try operationName(testing.allocator, digest);
    defer testing.allocator.free(name);
    try testing.expect(parseOperationName(name).?.eql(digest));
    try testing.expect(parseOperationName("operations/abc-1") == null);
    try testing.expect(parseOperationName("operations/") == null);
    var hash: [64]u8 = undefined;
    const bad_size = try std.fmt.allocPrint(testing.allocator, "operations/{s}-x", .{digest.formatHex(&hash)});
    defer testing.allocator.free(bad_size);
    try testing.expect(parseOperationName(bad_size) == null);
}

test "merge keys separate instance names and skip_cache_lookup" {
    const digest = cas.Digest.fromBytes("keyed");
    var buffers: [3][max_key_prefix_len]u8 = undefined;
    const a = try mergeKey(&buffers[0], testing.allocator, "", digest, false);
    const b = try mergeKey(&buffers[1], testing.allocator, "other", digest, false);
    const c = try mergeKey(&buffers[2], testing.allocator, "", digest, true);
    try testing.expect(!std.mem.eql(u8, a.bytes, b.bytes));
    try testing.expect(!std.mem.eql(u8, a.bytes, c.bytes));
    const long_name = "i" ** 200;
    var buffer: [max_key_prefix_len]u8 = undefined;
    const long = try mergeKey(&buffer, testing.allocator, long_name, digest, false);
    defer if (long.owned) testing.allocator.free(long.bytes);
    try testing.expect(long.owned);
    try testing.expect(std.mem.endsWith(u8, long.bytes, long_name));
}

test "reapi_dispatch routes Execute and WaitExecution through the scheduler only when one is set" {
    const reapi_dispatch = @import("reapi_dispatch.zig");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var work_dir = try tmp.dir.createDirPathOpen(testing.io, "work", .{});
    defer work_dir.close(testing.io);

    var fake = FakeBackend{};
    fake.gate.set(testing.io);
    var scheduler = Scheduler.init(testing.allocator, .{ .local = fake.backend() });
    defer scheduler.deinit(testing.io);
    var server = reapi_dispatch.Server.init(cas.Store.init(tmp.dir));
    server.work_root = work_dir;

    const digest = cas.Digest.fromBytes("dispatched");
    var hash: [64]u8 = undefined;
    const execute_payload = try reapi.encodeAlloc(testing.allocator, reapi.ExecuteRequest{ .action_digest = digest.toReapi(&hash) });
    defer testing.allocator.free(execute_payload);
    const execute_body = try grpc_record.encodeAlloc(testing.allocator, .{ .payload = execute_payload });
    defer testing.allocator.free(execute_body);
    const name = try operationName(testing.allocator, digest);
    defer testing.allocator.free(name);
    const wait_payload = try waitExecutionPayload(name);
    defer testing.allocator.free(wait_payload);
    const wait_body = try grpc_record.encodeAlloc(testing.allocator, .{ .payload = wait_payload });
    defer testing.allocator.free(wait_body);

    // No scheduler: WaitExecution stays unimplemented.
    var without = TestWaiter{};
    defer without.deinit();
    var call = without.call();
    call.method = reapi_dispatch.execution_wait_execution;
    call.body = wait_body;
    try testing.expectError(error.UnsupportedMethod, server.handleServerStreamingResponse(testing.io, testing.allocator, call));

    server.scheduler = &scheduler;
    var executed = TestWaiter{};
    defer executed.deinit();
    call = executed.call();
    call.method = reapi_dispatch.execution_execute;
    call.body = execute_body;
    try server.handleServerStreamingResponse(testing.io, testing.allocator, call);
    try testing.expectEqual(@as(i32, 7), try executed.finalExitCode());
    try testing.expectEqual(@as(u32, 1), fake.calls.load(.acquire));

    // Finished, not in the ActionCache (no store): NOT_FOUND.
    var waited = TestWaiter{};
    defer waited.deinit();
    call = waited.call();
    call.method = reapi_dispatch.execution_wait_execution;
    call.body = wait_body;
    try testing.expectError(error.GrpcStatus, server.handleServerStreamingResponse(testing.io, testing.allocator, call));
    try testing.expectEqual(reapi.StatusCode.not_found, waited.status.code.?);
}

test "the local backend serves Execute through the existing path" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var cas_dir = try tmp.dir.createDirPathOpen(testing.io, "cas", .{});
    defer cas_dir.close(testing.io);
    var ac_dir = try tmp.dir.createDirPathOpen(testing.io, "ac", .{});
    defer ac_dir.close(testing.io);
    var work_dir = try tmp.dir.createDirPathOpen(testing.io, "work", .{});
    defer work_dir.close(testing.io);
    const result_store = action_cache.Store.init(ac_dir);
    const digest = cas.Digest.fromBytes("cached through scheduler");
    try result_store.put(testing.io, testing.allocator, digest, .{ .exit_code = 0 });

    var local = LocalBackend{ .executor = .{
        .blob_store = cas.Store.init(cas_dir),
        .result_store = result_store,
        .work_root = work_dir,
    } };
    var scheduler = Scheduler.init(testing.allocator, .{ .local = local.backend(), .result_store = result_store });
    defer scheduler.deinit(testing.io);

    var waiter = TestWaiter{};
    defer waiter.deinit();
    var hash: [64]u8 = undefined;
    waiter.runExecute(&scheduler, .{ .action_digest = digest.toReapi(&hash) });
    try waiter.result;
    var ops_buffer: [4]reapi.Operation = undefined;
    const ops = try waiter.operations(&ops_buffer);
    try testing.expectEqual(@as(usize, 2), ops.len);
    var reader = protobuf.Reader.init(ops[1].response.?.value);
    const response = try reapi.ExecuteResponse.decode(&reader);
    try testing.expect(response.cached_result);
    try testing.expectEqual(@as(i32, 0), response.result.?.exit_code);
}

// --- Routing ---------------------------------------------------------------

/// Base64 `RequestMetadata{tool_invocation_id = 3, action_mnemonic = 5}`, as
/// Bazel sends it in `requestmetadata-bin`. Caller frees.
fn metadataHeader(allocator: std.mem.Allocator, mnemonic: []const u8, invocation: []const u8) ![]u8 {
    var writer = protobuf.Writer.init(allocator);
    defer writer.deinit();
    if (invocation.len != 0) try writer.writeStringField(3, invocation);
    if (mnemonic.len != 0) try writer.writeStringField(5, mnemonic);
    const bytes = writer.writtenBytes();
    const out = try allocator.alloc(u8, std.base64.standard.Encoder.calcSize(bytes.len));
    _ = std.base64.standard.Encoder.encode(out, bytes);
    return out;
}

fn setMetadata(ctx: *grpc_call.RequestContext, mnemonic: []const u8, invocation: []const u8) !void {
    const header = try metadataHeader(testing.allocator, mnemonic, invocation);
    defer testing.allocator.free(header);
    try ctx.capture(testing.allocator, grpc_call.request_metadata_header, header);
}

const linux_arm64 = [_]reapi.Platform.Property{
    .{ .name = "OSFamily", .value = "Linux" },
    .{ .name = "Arch", .value = "arm64" },
};

/// Stores a Command running `arguments` and an Action for it with an empty
/// input root, both carrying `properties`. Returns the Action digest.
fn putTestAction(store: cas.Store, arguments: []const []const u8, properties: []const reapi.Platform.Property) !cas.Digest {
    const command_bytes = try reapi.encodeAlloc(testing.allocator, reapi.Command{
        .arguments = arguments,
        .platform = .{ .properties = properties },
    });
    defer testing.allocator.free(command_bytes);
    const command_digest = try store.putBytes(testing.io, command_bytes);
    var command_hash: [64]u8 = undefined;
    var root_hash: [64]u8 = undefined;
    const action_bytes = try reapi.encodeAlloc(testing.allocator, reapi.Action{
        .command_digest = command_digest.toReapi(&command_hash),
        .input_root_digest = cas.Digest.empty().toReapi(&root_hash),
        .platform = .{ .properties = properties },
    });
    defer testing.allocator.free(action_bytes);
    return store.putBytes(testing.io, action_bytes);
}

fn placeWith(router: Router, digest: cas.Digest, ctx: *const grpc_call.RequestContext) Placement {
    const job = Job{ .request = .{}, .action_digest = digest, .operation_name = "", .ctx = ctx };
    return router.place(router.context, testing.io, testing.allocator, &job);
}

test "the policy router routes by argv[0], mnemonic and what the local CAS holds" {
    const fake_upstream = @import("fake_upstream.zig");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = cas.Store.init(tmp.dir);
    try store.ensureLayout(testing.io);
    var policy = try routing_policy.Policy.parse(testing.allocator, "remote-only-argv0-prefix=/usr/bin/", null);
    defer policy.deinit();
    var fake = fake_upstream.FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    var up = fake.interface();

    const gcc = try putTestAction(store, &.{ "/usr/bin/gcc", "-c", "a.c" }, &linux_arm64);
    const tool = try putTestAction(store, &.{ "bazel-out/bin/tool", "--x" }, &linux_arm64);
    const absent = cas.Digest.fromBytes("action only upstream has");

    var online = PolicyRouter{ .policy = &policy, .blob_store = store, .upstream = &up, .local_arch = .aarch64 };
    var javac = grpc_call.RequestContext{};
    defer javac.deinit(testing.allocator);
    try setMetadata(&javac, "Javac", "inv");
    var test_runner = grpc_call.RequestContext{};
    defer test_runner.deinit(testing.allocator);
    try setMetadata(&test_runner, "TestRunner", "inv");

    const by_argv0 = placeWith(online.router(), gcc, &javac);
    try testing.expectEqual(routing_policy.Route.remote_only, by_argv0.route);
    try testing.expectEqualStrings("/usr/bin/", by_argv0.detail());
    try testing.expect(!by_argv0.remote_unavailable);
    // Remote-first (the default): an un-ruled action prefers the upstream.
    const default_tool = placeWith(online.router(), tool, &javac);
    try testing.expectEqual(routing_policy.Route.remote_preferred, default_tool.route);
    try testing.expectEqualStrings(routing_policy.reasons.remote_first_default, default_tool.reason);
    try testing.expectEqual(routing_policy.Route.remote_preferred, placeWith(online.router(), tool, &test_runner).route);
    // Local-first: the same action may run on either side.
    policy.mode = .local_first;
    try testing.expectEqual(routing_policy.Route.either, placeWith(online.router(), tool, &javac).route);
    policy.mode = .remote_first;

    // Only upstream has the definition: remote first while it is online.
    const upstream_only = placeWith(online.router(), absent, &javac);
    try testing.expectEqual(routing_policy.Route.remote_preferred, upstream_only.route);
    try testing.expectEqualStrings("action definition is not in the local CAS", upstream_only.reason);
    try testing.expectEqualStrings("Action", upstream_only.detail());

    // No upstream: the same unknown action runs locally, gcc cannot run at all.
    var offline = PolicyRouter{ .policy = &policy, .blob_store = store, .local_arch = .aarch64 };
    try testing.expectEqual(routing_policy.Route.local_only, placeWith(offline.router(), absent, &javac).route);
    const stuck = placeWith(offline.router(), gcc, &javac);
    try testing.expectEqual(routing_policy.Route.remote_only, stuck.route);
    try testing.expect(stuck.remote_unavailable);
    try testing.expectEqualStrings("needs remote execution but no upstream is configured", stuck.reason);

    // Wrong architecture from the Action's platform.
    const x86 = [_]reapi.Platform.Property{.{ .name = "Arch", .value = "x86_64" }};
    const amd64 = try putTestAction(store, &.{"bazel-out/bin/tool"}, &x86);
    try testing.expectEqual(routing_policy.Route.remote_only, placeWith(online.router(), amd64, &javac).route);
}

test "the policy router keeps a local-only action local even when only the upstream has its definition" {
    const fake_upstream = @import("fake_upstream.zig");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = cas.Store.init(tmp.dir);
    try store.ensureLayout(testing.io);
    var policy = try routing_policy.Policy.parse(testing.allocator, "local-only-mnemonic=Javac", null);
    defer policy.deinit();
    var fake = fake_upstream.FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    var up = fake.interface();
    var router = PolicyRouter{ .policy = &policy, .blob_store = store, .upstream = &up, .local_arch = .aarch64 };
    var javac = grpc_call.RequestContext{};
    defer javac.deinit(testing.allocator);
    try setMetadata(&javac, "Javac", "inv");

    const tool = try putTestAction(store, &.{"bazel-out/bin/javac"}, &linux_arm64);
    const local = placeWith(router.router(), tool, &javac);
    try testing.expectEqual(routing_policy.Route.local_only, local.route);
    try testing.expect(local.pinned_local);
    try testing.expectEqualStrings("Javac", local.detail());

    const absent = placeWith(router.router(), cas.Digest.fromBytes("only upstream"), &javac);
    try testing.expectEqual(routing_policy.Route.local_only, absent.route);
    try testing.expect(absent.pinned_local);
}

const NoDestroy = struct {
    fn destroy(_: *anyopaque, _: *persistent_worker.Pool.Worker) void {}
};

test "the policy router marks persistent-worker actions as having their own capacity" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = cas.Store.init(tmp.dir);
    try store.ensureLayout(testing.io);
    var policy = routing_policy.Policy.default();
    var destroy_context: u8 = 0;
    var pool = persistent_worker.Pool.init(.{ .max_workers = 2 }, &destroy_context, NoDestroy.destroy);
    defer pool.deinit(testing.allocator);

    const keyed = linux_arm64 ++ [_]reapi.Platform.Property{.{ .name = persistent_worker.key_property, .value = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" }};
    const worker_action = try putTestAction(store, &.{ "bazel-out/bin/kotlin-builder", "--flagfile=bazel-out/bin/lib.params" }, &keyed);
    const plain_action = try putTestAction(store, &.{ "bazel-out/bin/kotlin-builder", "--flagfile=bazel-out/bin/lib.params" }, &linux_arm64);
    const ctx = grpc_call.RequestContext{};

    var with_pool = PolicyRouter{ .policy = &policy, .blob_store = store, .worker_pool = &pool, .local_arch = .aarch64 };
    try testing.expect(placeWith(with_pool.router(), worker_action, &ctx).own_capacity);
    try testing.expect(!placeWith(with_pool.router(), plain_action, &ctx).own_capacity);
    var without_pool = PolicyRouter{ .policy = &policy, .blob_store = store, .local_arch = .aarch64 };
    try testing.expect(!placeWith(without_pool.router(), worker_action, &ctx).own_capacity);
}

fn expectFailedPrecondition(waiter: *TestWaiter, message: []const u8) !void {
    try testing.expectError(error.GrpcStatus, waiter.result);
    try testing.expectEqual(reapi.StatusCode.failed_precondition, waiter.status.code.?);
    try testing.expectEqualStrings(message, waiter.status.message);
}

test "each policy route runs on the side it maps to" {
    const Case = struct {
        route: routing_policy.Route,
        with_remote: bool,
        local_calls: u32,
        remote_calls: u32,
    };
    const cases = [_]Case{
        .{ .route = .either, .with_remote = true, .local_calls = 1, .remote_calls = 0 },
        .{ .route = .local_only, .with_remote = true, .local_calls = 1, .remote_calls = 0 },
        .{ .route = .remote_only, .with_remote = true, .local_calls = 0, .remote_calls = 1 },
        .{ .route = .remote_preferred, .with_remote = true, .local_calls = 0, .remote_calls = 1 },
        // Without a remote backend, remote-preferred work runs locally.
        .{ .route = .remote_preferred, .with_remote = false, .local_calls = 1, .remote_calls = 0 },
    };
    for (cases) |case| {
        var h = Harness{ .with_remote = case.with_remote };
        h.routes.placement = .{ .route = case.route, .reason = "test" };
        h.fake.gate.set(testing.io);
        h.remote.gate.set(testing.io);
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        var hash: [64]u8 = undefined;
        waiter.runExecute(&h.scheduler, .{ .action_digest = cas.Digest.fromBytes("routed").toReapi(&hash) });
        try waiter.result;
        try testing.expectEqual(case.local_calls, h.fake.calls.load(.acquire));
        try testing.expectEqual(case.remote_calls, h.remote.calls.load(.acquire));
    }
}

test "remote-only work without a usable upstream fails with the policy's reason" {
    var h = Harness{};
    var placement = Placement{ .route = .remote_only, .reason = "needs remote execution but the upstream is offline", .remote_unavailable = true };
    placement.setDetail("CppCompile");
    h.routes.placement = placement;
    h.start();
    defer h.finish();
    var waiter = TestWaiter{};
    defer waiter.deinit();
    var hash: [64]u8 = undefined;
    waiter.runExecute(&h.scheduler, .{ .action_digest = cas.Digest.fromBytes("gcc").toReapi(&hash) });
    try expectFailedPrecondition(&waiter, "needs remote execution but the upstream is offline: CppCompile");
    try testing.expectEqual(@as(u32, 0), h.fake.calls.load(.acquire));

    // Remote-only with an online upstream but no remote backend wired.
    var no_backend = Harness{};
    no_backend.routes.placement = .{ .route = .remote_only, .reason = "remote-only mnemonic" };
    no_backend.routes.placement.setDetail("CppLink");
    no_backend.start();
    defer no_backend.finish();
    var second = TestWaiter{};
    defer second.deinit();
    second.runExecute(&no_backend.scheduler, .{ .action_digest = cas.Digest.fromBytes("link").toReapi(&hash) });
    try expectFailedPrecondition(&second, "needs remote execution but no remote backend is configured: CppLink");
    try testing.expectEqual(@as(usize, 0), no_backend.scheduler.inFlightCount(testing.io));
}

// --- Local slots -------------------------------------------------------------

/// Records the order executions start in and lets exactly one finish per
/// `step`.
const SteppedBackend = struct {
    mutex: std.Io.Mutex = .init,
    started: std.ArrayListUnmanaged(cas.Digest) = .empty,
    permits: std.atomic.Value(u32) = .init(0),
    running: std.atomic.Value(u32) = .init(0),

    fn backend(self: *SteppedBackend) Backend {
        return .{ .ptr = self, .vtable = &.{ .execute = execute } };
    }

    fn deinit(self: *SteppedBackend) void {
        self.started.deinit(testing.allocator);
    }

    fn startedCount(self: *SteppedBackend) usize {
        self.mutex.lockUncancelable(testing.io);
        defer self.mutex.unlock(testing.io);
        return self.started.items.len;
    }

    /// Lets one running execution finish and waits for the next to start
    /// (when `expect_next`).
    fn step(self: *SteppedBackend, expect_next: bool) !void {
        const before = self.startedCount();
        _ = self.permits.fetchAdd(1, .acq_rel);
        if (!expect_next) return;
        const Context = struct { s: *SteppedBackend, n: usize };
        try waitUntil("next execution to start", Context{ .s = self, .n = before + 1 }, struct {
            fn f(c: Context) bool {
                return c.s.startedCount() >= c.n;
            }
        }.f);
    }

    fn execute(
        ptr: *anyopaque,
        io: std.Io,
        allocator: std.mem.Allocator,
        job: *const Job,
        cancellation: *const std.atomic.Value(bool),
        _: *grpc_call.ResponseStatus,
    ) anyerror![]u8 {
        const self: *SteppedBackend = @ptrCast(@alignCast(ptr));
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            try self.started.append(testing.allocator, job.action_digest);
        }
        _ = self.running.fetchAdd(1, .acq_rel);
        defer _ = self.running.fetchSub(1, .acq_rel);
        while (true) {
            if (cancellation.load(.acquire)) return error.ExecutionCancelled;
            const permits = self.permits.load(.acquire);
            if (permits != 0 and self.permits.cmpxchgStrong(permits, permits - 1, .acq_rel, .acquire) == null) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        const response = try (reapi.ExecuteResponse{ .result = .{ .exit_code = 0 } }).toAny(allocator);
        defer allocator.free(response.value);
        return reapi.encodeAlloc(allocator, reapi.Operation{ .name = job.operation_name, .done = true, .response = response });
    }
};

/// Places one digest on a persistent worker, everything else locally.
const WorkerRouter = struct {
    worker_digest: cas.Digest,

    fn router(self: *WorkerRouter) Router {
        return .{ .context = self, .place = place };
    }

    fn place(context: ?*anyopaque, _: std.Io, _: std.mem.Allocator, job: *const Job) Placement {
        const self: *WorkerRouter = @ptrCast(@alignCast(context.?));
        return .{ .route = .either, .reason = "test", .own_capacity = job.action_digest.eql(self.worker_digest) };
    }
};

/// A scheduler with a slot pool and a stepped local backend.
const SlotHarness = struct {
    backend: SteppedBackend = .{},
    /// Remote side for spill tests; answers at once with exit code 42.
    remote: FakeBackend = .{ .exit_code = 42 },
    /// The pool's clock.
    now: std.atomic.Value(i64) = .init(0),
    pool: slot_pool.Pool = undefined,
    scheduler: Scheduler = undefined,
    group: std.Io.Group = .init,

    const Extra = struct {
        with_remote: bool = false,
        up: ?*upstream.Upstream = null,
        spill: Spill = .{ .max_queue_wait_ns = 0 },
        eviction: ?*cas_eviction.Tracker = null,
    };

    fn start(self: *SlotHarness, capacity: u32, router: Router) void {
        self.startWith(capacity, router, .{});
    }

    fn startWith(self: *SlotHarness, capacity: u32, router: Router, extra: Extra) void {
        self.pool = slot_pool.Pool.init(testing.allocator, capacity);
        self.pool.clock = .{ .manual = &self.now };
        self.remote.gate.set(testing.io);
        self.scheduler = Scheduler.init(testing.allocator, .{
            .local = self.backend.backend(),
            .remote = if (extra.with_remote) self.remote.backend() else null,
            .upstream = extra.up,
            .slots = &self.pool,
            .spill = extra.spill,
            .router = router,
            .waiter_poll_ms = 2,
            .eviction = extra.eviction,
        });
    }

    fn finish(self: *SlotHarness) void {
        self.backend.permits.store(1_000_000, .release);
        self.group.await(testing.io) catch {};
        self.scheduler.deinit(testing.io);
        self.pool.deinit();
        self.backend.deinit();
    }

    fn submit(self: *SlotHarness, waiter: *TestWaiter, name: []const u8, invocation: []const u8) !void {
        try setMetadata(&waiter.ctx, "Javac", invocation);
        const request: reapi.ExecuteRequest = .{ .action_digest = cas.Digest.fromBytes(name).toReapi(&waiter.hash) };
        try self.group.concurrent(testing.io, TestWaiter.runExecute, .{ waiter, &self.scheduler, request });
        // Wait until it is running or queued, so submission order is queue order.
        // A spilled execution can finish before this looks.
        const Context = struct { h: *SlotHarness, d: cas.Digest, w: *TestWaiter };
        try waitUntil("submission", Context{ .h = self, .d = cas.Digest.fromBytes(name), .w = waiter }, struct {
            fn f(c: Context) bool {
                if (c.w.finished.load(.acquire)) return true;
                c.h.scheduler.mutex.lockUncancelable(testing.io);
                defer c.h.scheduler.mutex.unlock(testing.io);
                var it = c.h.scheduler.in_flight.valueIterator();
                while (it.next()) |execution| {
                    if (execution.*.action_digest.eql(c.d)) return execution.*.phase != .routing;
                }
                return false;
            }
        }.f);
    }
};

test "queued executions hold no task and slots go round-robin across invocations" {
    var h = SlotHarness{};
    h.start(1, .always_local);
    defer h.finish();
    var waiters: [6]TestWaiter = @splat(.{});
    defer for (&waiters) |*w| w.deinit();

    // A cold build queues four actions, then a small edit in another worktree two.
    const names = [_][]const u8{ "a0", "a1", "a2", "a3", "b0", "b1" };
    for (&waiters, names) |*w, name| try h.submit(w, name, if (name[0] == 'a') "invocation-a" else "invocation-b");

    const stats = h.scheduler.snapshotStats(testing.io);
    try testing.expectEqual(@as(u32, 1), stats.tasks_running);
    try testing.expectEqual(@as(usize, 5), stats.queued);
    try testing.expectEqual(@as(u32, 1), h.backend.running.load(.acquire));
    try testing.expectEqual(@as(usize, 5), h.pool.snapshot(testing.io).queued);

    for (0..names.len - 1) |_| try h.backend.step(true);
    try h.backend.step(false);
    try h.group.await(testing.io);
    for (&waiters) |*w| try w.result;

    const expected = [_][]const u8{ "a0", "a1", "b0", "a2", "b1", "a3" };
    try testing.expectEqual(expected.len, h.backend.started.items.len);
    for (expected, h.backend.started.items) |name, digest| {
        try testing.expect(cas.Digest.fromBytes(name).eql(digest));
    }
    const after = h.pool.snapshot(testing.io);
    try testing.expectEqual(@as(u32, 0), after.in_use);
    try testing.expectEqual(@as(usize, 0), after.queued);
    try testing.expectEqual(@as(u32, 0), h.scheduler.snapshotStats(testing.io).tasks_running);
}

test "cancelling a queued execution takes it out of the slot queue" {
    var tracker = cas_eviction.Tracker.init(testing.allocator);
    defer tracker.deinit();
    var h = SlotHarness{};
    h.startWith(1, .always_local, .{ .eviction = &tracker });
    defer h.finish();
    var running = TestWaiter{};
    defer running.deinit();
    var queued = TestWaiter{};
    defer queued.deinit();
    var merged = TestWaiter{};
    defer merged.deinit();

    try h.submit(&running, "first", "inv");
    try h.submit(&queued, "second", "inv");
    // A second waiter on the queued execution: one leaving keeps it queued.
    try setMetadata(&merged.ctx, "Javac", "other");
    try h.group.concurrent(testing.io, TestWaiter.runExecute, .{ &merged, &h.scheduler, reapi.ExecuteRequest{ .action_digest = cas.Digest.fromBytes("second").toReapi(&merged.hash) } });
    const Context = struct { h: *SlotHarness };
    try waitUntil("merge", Context{ .h = &h }, struct {
        fn f(c: Context) bool {
            return c.h.scheduler.waiterCount(testing.io, cas.Digest.fromBytes("second")) == 2;
        }
    }.f);
    // One eviction pin per execution, running or queued, not per waiter.
    try testing.expectEqual(@as(u64, 2), tracker.pins.heldCount());

    queued.cancellation.store(true, .release);
    try waitFinished(&queued);
    try testing.expectError(error.ExecutionCancelled, queued.result);
    try testing.expectEqual(@as(usize, 1), h.pool.snapshot(testing.io).queued);
    try testing.expectEqual(@as(u64, 2), tracker.pins.heldCount());

    merged.cancellation.store(true, .release);
    try waitFinished(&merged);
    try testing.expectError(error.ExecutionCancelled, merged.result);
    // The abandoned queued execution let go of its inputs.
    try testing.expectEqual(@as(u64, 1), tracker.pins.heldCount());
    const pool_after = h.pool.snapshot(testing.io);
    try testing.expectEqual(@as(usize, 0), pool_after.queued);
    try testing.expectEqual(@as(u32, 1), pool_after.in_use);
    const stats = h.scheduler.snapshotStats(testing.io);
    try testing.expectEqual(@as(usize, 0), stats.queued);
    try testing.expectEqual(@as(u64, 1), stats.executions_abandoned);
    try testing.expectEqual(@as(usize, 1), h.scheduler.inFlightCount(testing.io));

    try h.backend.step(false);
    try waitFinished(&running);
    try running.result;
    try testing.expectEqual(@as(usize, 1), h.backend.startedCount());

    // The cancelled action starts fresh for a later request.
    var later = TestWaiter{};
    defer later.deinit();
    try h.submit(&later, "second", "inv");
    try h.backend.step(false);
    try waitFinished(&later);
    try later.result;
    try testing.expectEqual(@as(u32, 0), h.pool.snapshot(testing.io).in_use);
    try testing.expectEqual(@as(u64, 0), tracker.pins.heldCount());
}

test "persistent-worker actions are admitted without a slot" {
    var routes = WorkerRouter{ .worker_digest = cas.Digest.fromBytes("warm") };
    var h = SlotHarness{};
    h.start(1, routes.router());
    defer h.finish();
    var cold = TestWaiter{};
    defer cold.deinit();
    var warm = TestWaiter{};
    defer warm.deinit();

    try h.submit(&cold, "cold", "inv");
    try h.submit(&warm, "warm", "inv");
    try waitUntil("both running", &h.backend, struct {
        fn f(b: *SteppedBackend) bool {
            return b.running.load(.acquire) == 2;
        }
    }.f);
    const snapshot = h.pool.snapshot(testing.io);
    try testing.expectEqual(@as(u32, 1), snapshot.in_use);
    try testing.expectEqual(@as(u32, 1), snapshot.unslotted_in_use);
    try testing.expectEqual(@as(usize, 0), snapshot.queued);
    try h.backend.step(false);
    try h.backend.step(false);
    try h.group.await(testing.io);
    try cold.result;
    try warm.result;
    try testing.expectEqual(@as(u32, 0), h.pool.snapshot(testing.io).unslotted_in_use);
}

// --- Fallbacks ---------------------------------------------------------------

/// Runs one Execute for `name` to completion with both gates open.
fn executeOnce(h: *Harness, waiter: *TestWaiter, name: []const u8) void {
    h.fake.gate.set(testing.io);
    h.remote.gate.set(testing.io);
    waiter.runExecute(&h.scheduler, .{ .action_digest = cas.Digest.fromBytes(name).toReapi(&waiter.hash) });
}

test "remote-preferred work runs locally once when the upstream fails for an infrastructure reason" {
    const Case = struct { err: anyerror, reason: []const u8, by_reason: invocation_stats.RequestCounters };
    const cases = [_]Case{
        .{ .err = error.RemoteUnavailable, .reason = fallback_reasons.unavailable, .by_reason = .{ .fallback_unavailable = 1 } },
        .{ .err = error.RemoteRejected, .reason = fallback_reasons.rejected, .by_reason = .{ .fallback_rejected = 1 } },
        .{ .err = error.RemoteStreamLost, .reason = fallback_reasons.infrastructure, .by_reason = .{ .fallback_infrastructure = 1 } },
        .{ .err = error.RemoteInfrastructure, .reason = fallback_reasons.infrastructure, .by_reason = .{ .fallback_infrastructure = 1 } },
    };
    for (cases) |case| {
        for ([_][]const u8{ routing_policy.reasons.remote_first_default, routing_policy.reasons.remote_preferred_mnemonic }) |route_reason| {
            var h = Harness{ .with_remote = true };
            h.routes.placement = .{ .route = .remote_preferred, .reason = route_reason };
            h.remote.fail_with = case.err;
            h.start();
            defer h.finish();
            var waiter = TestWaiter{};
            defer waiter.deinit();
            executeOnce(&h, &waiter, "test action");
            try waiter.result;
            try testing.expectEqual(@as(i32, 7), try waiter.finalExitCode());
            try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
            try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
            // Exit 7 is a genuine failure of a local run.
            try testing.expectEqual(InvocationCounters{ .local = 1, .fallbacks_to_local = 1, .failures = 1 }, h.scheduler.invocationCounters(testing.io, "").?);
            // ... and by reason, for the invocation's build summary.
            try testing.expectEqual(case.by_reason, h.scheduler.invocationRegistry().counters(testing.io, "").?.requests);

            var stats: std.ArrayListUnmanaged(u8) = .empty;
            defer stats.deinit(testing.allocator);
            try h.scheduler.appendStats(testing.io, testing.allocator, &stats);
            var expected_route: [128]u8 = undefined;
            try testing.expect(std.mem.indexOf(u8, stats.items, try std.fmt.bufPrint(&expected_route, "scheduler_route remote_preferred \"{s}\" 1\n", .{route_reason})) != null);
            var expected_fallback: [128]u8 = undefined;
            try testing.expect(std.mem.indexOf(u8, stats.items, try std.fmt.bufPrint(&expected_fallback, "scheduler_route fallback_to_local \"{s}\" 1\n", .{case.reason})) != null);
        }
    }
}

test "other remote errors are not fallbacks" {
    for ([_]anyerror{ error.MissingInputs, error.ExecutionCancelled, error.OutOfMemory }) |remote_error| {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .remote_preferred, .reason = routing_policy.reasons.remote_first_default };
        h.remote.fail_with = remote_error;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "not a fallback");
        try testing.expectError(remote_error, waiter.result);
        try testing.expectEqual(@as(u32, 0), h.fake.calls.load(.acquire));
    }
}

test "local fallbacks from a dead upstream wait for local slots" {
    var pool = slot_pool.Pool.init(testing.allocator, 2);
    defer pool.deinit();
    var h = Harness{ .with_remote = true, .slots = &pool };
    h.routes.placement = .{ .route = .remote_preferred, .reason = routing_policy.reasons.remote_first_default };
    h.remote.fail_with = error.RemoteUnavailable;
    h.remote.gate.set(testing.io);
    h.start();
    defer h.finish();
    var waiters: [8]TestWaiter = @splat(.{});
    defer for (&waiters) |*waiter| waiter.deinit();
    var names: [8][16]u8 = undefined;
    for (&waiters, &names, 0..) |*waiter, *name, index| {
        try h.spawnExecute(waiter, cas.Digest.fromBytes(try std.fmt.bufPrint(name, "dead-{d}", .{index})));
    }
    try waitUntil("all fell back", &h, struct {
        fn f(harness: *Harness) bool {
            return harness.remote.calls.load(.acquire) == 8 and harness.scheduler.snapshotStats(testing.io).queued == 6;
        }
    }.f);
    // Only two run locally; the other six wait without a task.
    try testing.expectEqual(@as(u32, 2), h.fake.running.load(.acquire));
    try testing.expectEqual(@as(u32, 2), h.scheduler.snapshotStats(testing.io).tasks_running);
    h.fake.gate.set(testing.io);
    try h.group.await(testing.io);
    for (&waiters) |*waiter| try waiter.result;
    try testing.expectEqual(@as(u32, 8), h.fake.calls.load(.acquire));
    try testing.expectEqual(@as(u32, 2), h.fake.max_running.load(.acquire));
}

/// The encoded Operation `LocalBackend` returns when the runner reports
/// `error.ActionExecutableUnavailable` with `failure`: built by the same
/// functions the executor path uses. Caller frees.
fn execFailureLocalOperation(cause: action_runner.ExecFailure.Cause, path: []const u8, interpreter: []const u8) ![]u8 {
    var failure = action_runner.ExecFailure{ .errno = .NOENT, .cause = cause };
    @memcpy(failure.path_buffer[0..path.len], path);
    failure.path_len = path.len;
    @memcpy(failure.interpreter_buffer[0..interpreter.len], interpreter);
    failure.interpreter_len = interpreter.len;
    var operation = try execution_service.executableUnavailableOperation(testing.allocator, cas.Digest.fromBytes(path), &failure);
    defer operation.deinit(testing.allocator);
    return LocalBackend.encode(testing.allocator, &operation);
}

/// The encoded Operation `LocalBackend` returns for inputs missing on both
/// sides. Caller frees.
fn missingInputsLocalOperation() ![]u8 {
    const missing = [_]cas.Digest{cas.Digest.fromBytes("missing input")};
    var operation = try execution_service.missingInputsOperation(testing.allocator, cas.Digest.fromBytes("action"), &missing);
    defer operation.deinit(testing.allocator);
    return LocalBackend.encode(testing.allocator, &operation);
}

/// The waiter got a done Operation (not a gRPC error) whose ExecuteResponse
/// is the uncached "cannot execute" status.
fn expectExecFailureDelivered(waiter: *TestWaiter, message: []const u8) !void {
    try waiter.result;
    var buffer: [4]reapi.Operation = undefined;
    const ops = try waiter.operations(&buffer);
    const last = ops[ops.len - 1];
    try testing.expect(last.done);
    var reader = protobuf.Reader.init(last.response.?.value);
    const response = try reapi.ExecuteResponse.decode(&reader);
    try testing.expect(response.result == null);
    try testing.expect(!response.cached_result);
    try testing.expect(action_runner.ExecFailure.matches(response.status.?));
    try testing.expectEqualStrings(message, response.status.?.message);
}

test "an action whose executable cannot start locally is retried on remote" {
    const failures = [_]struct { cause: action_runner.ExecFailure.Cause, path: []const u8, interpreter: []const u8 }{
        .{ .cause = .executable, .path = "/usr/bin/gcc", .interpreter = "" },
        .{ .cause = .elf_interpreter, .path = "/workspace/tool", .interpreter = "/lib/ld-linux-aarch64.so.1" },
    };
    for ([_]routing_policy.Route{ .either, .local_only }) |route| {
        for (failures) |failure| {
            const local = try execFailureLocalOperation(failure.cause, failure.path, failure.interpreter);
            defer testing.allocator.free(local);
            var h = Harness{ .with_remote = true };
            h.routes.placement = .{ .route = route, .reason = "test" };
            h.fake.operation = local;
            h.remote.exit_code = 0;
            h.start();
            defer h.finish();
            var waiter = TestWaiter{};
            defer waiter.deinit();
            executeOnce(&h, &waiter, "gcc action");
            try waiter.result;
            try testing.expectEqual(@as(i32, 0), try waiter.finalExitCode());
            try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
            try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
            try testing.expectEqual(InvocationCounters{ .remote = 1, .fallbacks_to_remote = 1 }, h.scheduler.invocationCounters(testing.io, "").?);
        }
    }
}

test "a local-only action pinned by a rule is never retried on remote" {
    const local = try execFailureLocalOperation(.executable, "/usr/bin/gcc", "");
    defer testing.allocator.free(local);
    var h = Harness{ .with_remote = true };
    h.routes.placement = .{ .route = .local_only, .reason = routing_policy.reasons.local_only_mnemonic, .pinned_local = true };
    h.fake.operation = local;
    h.remote.exit_code = 0;
    h.start();
    defer h.finish();
    var waiter = TestWaiter{};
    defer waiter.deinit();
    executeOnce(&h, &waiter, "pinned gcc action");
    try expectExecFailureDelivered(&waiter, "cannot execute /usr/bin/gcc: ENOENT");
    try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
    try testing.expectEqual(@as(u32, 0), h.remote.calls.load(.acquire));
    try testing.expectEqual(InvocationCounters{ .local = 1, .failures = 1 }, h.scheduler.invocationCounters(testing.io, "").?);
}

test "an action that cannot start locally after a remote fallback gets the remote failure" {
    // The route runs locally only after the remote attempt failed; it is not
    // sent back to remote, and the client learns why the remote side did not
    // run it rather than about a missing local tool.
    const local = try execFailureLocalOperation(.executable, "/usr/bin/gcc", "");
    defer testing.allocator.free(local);
    // Rejected with a status: that status, as the upstream sent it.
    {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .remote_preferred, .reason = routing_policy.reasons.remote_first_default };
        h.fake.operation = local;
        h.remote.fail_status = .permission_denied;
        h.remote.fail_message = "no RBE for this key";
        h.remote.fail_with = error.RemoteRejected;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "gcc action");
        try testing.expectError(error.GrpcStatus, waiter.result);
        try testing.expectEqual(reapi.StatusCode.permission_denied, waiter.status.code.?);
        try testing.expectEqualStrings("no RBE for this key", waiter.status.message);
        try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
        try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
    }
    // Unreachable, so no status: UNAVAILABLE naming both sides.
    {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .remote_preferred, .reason = routing_policy.reasons.remote_first_default };
        h.fake.operation = local;
        h.remote.fail_with = error.RemoteUnavailable;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "gcc action");
        try testing.expectError(error.GrpcStatus, waiter.result);
        try testing.expectEqual(reapi.StatusCode.unavailable, waiter.status.code.?);
        try testing.expectEqualStrings("the upstream did not run the action (upstream unavailable) and it cannot run locally: cannot execute /usr/bin/gcc: ENOENT", waiter.status.message);
        try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
        try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
        try testing.expectEqual(InvocationCounters{ .fallbacks_to_local = 1, .failures = 1 }, h.scheduler.invocationCounters(testing.io, "").?);
    }
}

test "a local start failure is delivered when the remote retry does not run or the upstream is offline" {
    const fake_upstream = @import("fake_upstream.zig");
    const local = try execFailureLocalOperation(.executable, "/usr/bin/ar", "");
    defer testing.allocator.free(local);
    // The remote retry is refused or unavailable: the local failure is the
    // answer, byte for byte what the local backend returned.
    for ([_]anyerror{ error.RemoteRejected, error.RemoteUnavailable }) |remote_error| {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .either, .reason = "test" };
        h.fake.operation = local;
        h.remote.fail_with = remote_error;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "ar action");
        try expectExecFailureDelivered(&waiter, "cannot execute /usr/bin/ar: ENOENT");
        var it = grpc_record.Iterator.init(waiter.output.items);
        _ = try it.next();
        try testing.expectEqualSlices(u8, local, (try it.next()).?.payload);
        try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
        try testing.expectEqual(@as(u32, 1), h.fake.calls.load(.acquire));
        try testing.expectEqual(InvocationCounters{ .local = 1, .fallbacks_to_remote = 1, .failures = 1 }, h.scheduler.invocationCounters(testing.io, "").?);
    }
    // Upstream offline: no retry at all.
    {
        var fake = fake_upstream.FakeUpstream.init(testing.allocator);
        defer fake.deinit();
        fake.availability.markOffline(upstream.nowNs(testing.io), std.time.ns_per_s * 3600);
        var up = fake.interface();
        var h = Harness{ .with_remote = true, .up = &up };
        h.routes.placement = .{ .route = .either, .reason = "test" };
        h.fake.operation = local;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "gcc offline");
        try expectExecFailureDelivered(&waiter, "cannot execute /usr/bin/ar: ENOENT");
        try testing.expectEqual(@as(u32, 0), h.remote.calls.load(.acquire));
    }
    // No remote backend configured.
    {
        var h = Harness{};
        h.routes.placement = .{ .route = .either, .reason = "test" };
        h.fake.operation = local;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "gcc local only");
        try expectExecFailureDelivered(&waiter, "cannot execute /usr/bin/ar: ENOENT");
    }
}

test "only the structured exec-failure status triggers the remote retry" {
    const missing = try missingInputsLocalOperation();
    defer testing.allocator.free(missing);
    const Case = enum { missing_inputs, message_only_status, message_only_grpc_status, typed_error };
    for ([_]Case{ .missing_inputs, .message_only_status, .message_only_grpc_status, .typed_error }) |case| {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .either, .reason = "test" };
        // A "cannot execute" message without the ErrorInfo is not the contract.
        h.fake.fail_message = "cannot execute /usr/bin/gcc: ENOENT";
        switch (case) {
            .missing_inputs => h.fake.operation = missing,
            .message_only_status => h.fake.done_status = .failed_precondition,
            .message_only_grpc_status => h.fake.fail_status = .failed_precondition,
            // `LocalBackend` never surfaces the runner's error: execution_service
            // turns it into the done Operation above.
            .typed_error => h.fake.fail_with = error.ActionExecutableUnavailable,
        }
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "not an exec failure");
        try testing.expectEqual(@as(u32, 0), h.remote.calls.load(.acquire));
        if (case == .missing_inputs) {
            // Delivered as is, so Bazel uploads the inputs and retries.
            try waiter.result;
            var it = grpc_record.Iterator.init(waiter.output.items);
            _ = try it.next();
            try testing.expectEqualSlices(u8, missing, (try it.next()).?.payload);
        }
    }
}

test "a genuine action failure is never retried on the other side" {
    // Non-zero exit locally.
    {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .either, .reason = "test" };
        h.fake.exit_code = 1;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "failing locally");
        try testing.expectEqual(@as(i32, 1), try waiter.finalExitCode());
        try testing.expectEqual(@as(u32, 0), h.remote.calls.load(.acquire));
    }
    // Another local error, and a failed status after running.
    for ([_]?anyerror{ error.SandboxSetupFailed, null }) |local_error| {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .either, .reason = "test" };
        if (local_error) |err| h.fake.fail_with = err else h.fake.done_status = .deadline_exceeded;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "broken locally");
        try testing.expectEqual(@as(u32, 0), h.remote.calls.load(.acquire));
    }
    // Remotely, in remote-first mode: a non-zero exit, the action's own
    // timeout, and a gRPC status after the action was accepted.
    const RemoteCase = enum { non_zero_exit, action_timeout, status_after_running };
    for ([_]RemoteCase{ .non_zero_exit, .action_timeout, .status_after_running }) |case| {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .remote_preferred, .reason = routing_policy.reasons.remote_first_default };
        h.remote.exit_code = 2;
        switch (case) {
            .non_zero_exit => {},
            .action_timeout => h.remote.done_status = .deadline_exceeded,
            .status_after_running => h.remote.fail_status = .internal,
        }
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "failing remotely");
        switch (case) {
            .non_zero_exit => try testing.expectEqual(@as(i32, 2), try waiter.finalExitCode()),
            .action_timeout => try waiter.result,
            .status_after_running => {
                try testing.expectError(error.GrpcStatus, waiter.result);
                try testing.expectEqual(reapi.StatusCode.internal, waiter.status.code.?);
            },
        }
        try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
        try testing.expectEqual(@as(u32, 0), h.fake.calls.load(.acquire));
        const counters = h.scheduler.invocationCounters(testing.io, "").?;
        try testing.expectEqual(@as(u64, 0), counters.fallbacks_to_local);
        try testing.expectEqual(@as(u64, 1), counters.failures);
    }
}

test "remote-only work fails clearly when the upstream becomes unavailable and relays rejections" {
    {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .remote_only, .reason = "remote-only mnemonic" };
        h.routes.placement.setDetail("CppLink");
        h.remote.fail_with = error.RemoteUnavailable;
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "link");
        try expectFailedPrecondition(&waiter, "needs remote execution (remote-only mnemonic: CppLink) but the upstream is unavailable");
        try testing.expectEqual(@as(u32, 0), h.fake.calls.load(.acquire));
    }
    {
        var h = Harness{ .with_remote = true };
        h.routes.placement = .{ .route = .remote_only, .reason = "remote-only mnemonic" };
        h.remote.fail_status = .permission_denied;
        h.remote.fail_message = "no RBE for this key";
        h.start();
        defer h.finish();
        var waiter = TestWaiter{};
        defer waiter.deinit();
        executeOnce(&h, &waiter, "link");
        try testing.expectError(error.GrpcStatus, waiter.result);
        try testing.expectEqual(reapi.StatusCode.permission_denied, waiter.status.code.?);
        try testing.expectEqual(@as(u32, 0), h.fake.calls.load(.acquire));
    }
}

/// A scheduler whose remote side is a real `RemoteBackend` over a
/// FakeUpstream, with a FakeBackend locally.
const RemoteHarness = struct {
    const remote_execute = @import("remote_execute.zig");
    const fake_upstream = @import("fake_upstream.zig");

    tmp: testing.TmpDir = undefined,
    store: cas.Store = undefined,
    fake: fake_upstream.FakeUpstream = undefined,
    up: upstream.Upstream = undefined,
    remote: remote_execute.RemoteBackend = undefined,
    local: FakeBackend = .{},
    routes: FixedRouter = .{},
    scheduler: Scheduler = undefined,
    action: cas.Digest = undefined,
    group: std.Io.Group = .init,

    fn start(self: *RemoteHarness, route: routing_policy.Route) !void {
        self.tmp = testing.tmpDir(.{});
        self.store = cas.Store.init(self.tmp.dir);
        try self.store.ensureLayout(testing.io);
        self.action = try putTestAction(self.store, &.{"bazel-out/bin/test"}, &linux_arm64);
        self.fake = fake_upstream.FakeUpstream.init(testing.allocator);
        self.fake.availability.backoff = .{ .initial_ns = std.time.ns_per_s * 3600, .max_ns = std.time.ns_per_s * 3600 };
        self.up = self.fake.interface();
        self.remote = remote_execute.RemoteBackend.init(testing.allocator, .{ .upstream = self.up, .blob_store = self.store });
        self.routes.placement = .{ .route = route, .reason = "test" };
        self.scheduler = Scheduler.init(testing.allocator, .{
            .local = self.local.backend(),
            .remote = self.remote.backend(),
            .upstream = &self.up,
            .router = self.routes.router(),
            .waiter_poll_ms = 2,
        });
    }

    fn finish(self: *RemoteHarness) void {
        self.local.gate.set(testing.io);
        self.fake.holdOperations(false);
        self.group.await(testing.io) catch {};
        self.scheduler.deinit(testing.io);
        self.remote.deinit();
        self.fake.deinit();
        self.tmp.cleanup();
    }

    fn spawn(self: *RemoteHarness, waiter: *TestWaiter) !void {
        try self.group.concurrent(testing.io, TestWaiter.runExecute, .{ waiter, &self.scheduler, reapi.ExecuteRequest{ .action_digest = self.action.toReapi(&waiter.hash) } });
    }
};

test "remote-preferred work falls back to local when the upstream transport is down" {
    var h = RemoteHarness{};
    try h.start(.remote_preferred);
    defer h.finish();
    h.local.gate.set(testing.io);
    h.fake.setTransportDown(true);
    var waiter = TestWaiter{};
    defer waiter.deinit();
    waiter.runExecute(&h.scheduler, .{ .action_digest = h.action.toReapi(&waiter.hash) });
    try waiter.result;
    try testing.expectEqual(@as(i32, 7), try waiter.finalExitCode());
    try testing.expectEqual(@as(u32, 1), h.local.calls.load(.acquire));
    try testing.expect(!h.up.isOnline(testing.io));
}

test "the upstream sees cancellation only when the last waiter of a remote execution leaves" {
    var h = RemoteHarness{};
    try h.start(.remote_only);
    defer h.finish();
    const fake_upstream = RemoteHarness.fake_upstream;
    const queued = try fake_upstream.pendingOperation(testing.allocator, "upstream/op");
    defer testing.allocator.free(queued);
    const done = try fake_upstream.doneOperation(testing.allocator, "upstream/op", "");
    defer testing.allocator.free(done);
    try h.fake.scriptExecute(testing.io, .{ .operations = &.{ queued, done }, .pause_after = 1 });
    h.fake.holdOperations(true);

    var first = TestWaiter{};
    defer first.deinit();
    var second = TestWaiter{};
    defer second.deinit();
    try h.spawn(&first);
    try h.fake.waitForInFlight(testing.io, .execute, 1);
    try h.spawn(&second);
    try waitUntil("second waiter", &h, struct {
        fn f(harness: *RemoteHarness) bool {
            return harness.scheduler.waiterCount(testing.io, harness.action) == 2;
        }
    }.f);

    first.cancellation.store(true, .release);
    try waitFinished(&first);
    try testing.expectError(error.ExecutionCancelled, first.result);
    try testing.io.sleep(.fromMilliseconds(20), .awake);
    try testing.expectEqual(@as(u32, 1), h.fake.inFlight(.execute));

    second.cancellation.store(true, .release);
    try waitFinished(&second);
    try waitUntil("upstream execute to end", &h.fake, struct {
        fn f(fake: *RemoteHarness.fake_upstream.FakeUpstream) bool {
            return fake.inFlight(.execute) == 0;
        }
    }.f);
    try testing.expectEqual(@as(u32, 1), h.fake.callCount(.execute));
    try testing.expectEqual(@as(u32, 0), h.local.calls.load(.acquire));
}

// --- Spill -------------------------------------------------------------------

fn waitForRemoteCalls(backend: *FakeBackend, count: u32) !void {
    const Context = struct { b: *FakeBackend, n: u32 };
    try waitUntil("remote calls", Context{ .b = backend, .n = count }, struct {
        fn f(c: Context) bool {
            return c.b.calls.load(.acquire) >= c.n;
        }
    }.f);
}

test "a starved invocation spills to remote once its queue head waited too long" {
    var routes = FixedRouter{ .placement = .{ .route = .either, .reason = "test" } };
    var h = SlotHarness{};
    h.startWith(1, routes.router(), .{ .with_remote = true, .spill = .{ .max_queue_wait_ns = 1_000 } });
    defer h.finish();
    var waiters: [3]TestWaiter = @splat(.{});
    defer for (&waiters) |*w| w.deinit();

    try h.submit(&waiters[0], "cold-a0", "cold");
    try h.submit(&waiters[1], "cold-a1", "cold");
    h.now.store(500, .release);
    try h.submit(&waiters[2], "edit-b0", "edit");

    // Below the threshold nothing spills.
    h.now.store(999, .release);
    try testing.io.sleep(.fromMilliseconds(20), .awake);
    try testing.expectEqual(@as(u32, 0), h.remote.calls.load(.acquire));

    // The cold build's head has waited 1000 ns, the edit's only 500: only the cold one spills.
    h.now.store(1_000, .release);
    try waitFinished(&waiters[1]);
    try waiters[1].result;
    try testing.expectEqual(@as(i32, 42), try waiters[1].finalExitCode());
    try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
    try testing.expectEqual(@as(u64, 1), h.scheduler.snapshotStats(testing.io).spilled);
    try testing.expectEqual(@as(usize, 1), h.pool.snapshot(testing.io).queued);

    try h.backend.step(true);
    try h.backend.step(false);
    try h.group.await(testing.io);
    try testing.expectEqual(@as(i32, 0), try waiters[0].finalExitCode());
    try testing.expectEqual(@as(i32, 0), try waiters[2].finalExitCode());
    // The fake remote answers exit 42, which counts as a failure.
    try testing.expectEqual(InvocationCounters{ .local = 1, .remote = 1, .spilled = 1, .failures = 1 }, h.scheduler.invocationCounters(testing.io, "cold").?);
    try testing.expectEqual(InvocationCounters{ .local = 1 }, h.scheduler.invocationCounters(testing.io, "edit").?);
}

fn spillCandidate(scheduler: *Scheduler, name: []const u8) ?bool {
    scheduler.mutex.lockUncancelable(testing.io);
    defer scheduler.mutex.unlock(testing.io);
    var it = scheduler.in_flight.valueIterator();
    while (it.next()) |execution| {
        if (execution.*.action_digest.eql(cas.Digest.fromBytes(name))) return execution.*.spill_candidate.load(.acquire);
    }
    return null;
}

test "only executions queued for a slot with route either are spill candidates for waiter polls" {
    var routes = FixedRouter{ .placement = .{ .route = .either, .reason = "test" } };
    var h = SlotHarness{};
    // Spill disabled: both stay where they are.
    h.startWith(1, routes.router(), .{ .with_remote = true, .spill = .{ .max_queue_wait_ns = 0 } });
    defer h.finish();
    var waiters: [2]TestWaiter = @splat(.{});
    defer for (&waiters) |*w| w.deinit();

    try h.submit(&waiters[0], "running", "inv");
    try h.submit(&waiters[1], "queued", "inv");
    try testing.expectEqual(@as(?bool, false), spillCandidate(&h.scheduler, "running"));
    try testing.expectEqual(@as(?bool, true), spillCandidate(&h.scheduler, "queued"));

    // Granted a slot, it runs and stops being one.
    try h.backend.step(true);
    try waitFinished(&waiters[0]);
    try waitUntil("queued one running", &h.scheduler, struct {
        fn f(s: *Scheduler) bool {
            return spillCandidate(s, "queued") != true;
        }
    }.f);
    try h.backend.step(false);
    try h.group.await(testing.io);
    try testing.expectEqual(@as(u32, 0), h.remote.calls.load(.acquire));
}

test "a deep queue spills its overflow at once and keeps its head" {
    var routes = FixedRouter{ .placement = .{ .route = .either, .reason = "test" } };
    var h = SlotHarness{};
    h.startWith(1, routes.router(), .{ .with_remote = true, .spill = .{ .max_queue_wait_ns = 0, .max_queue_depth = 2 } });
    defer h.finish();
    var waiters: [4]TestWaiter = @splat(.{});
    defer for (&waiters) |*w| w.deinit();

    const names = [_][]const u8{ "d0", "d1", "d2", "d3" };
    for (&waiters, names) |*w, name| try h.submit(w, name, "deep");
    try waitFinished(&waiters[3]);
    try testing.expectEqual(@as(i32, 42), try waiters[3].finalExitCode());
    try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
    try testing.expectEqual(@as(usize, 2), h.pool.snapshot(testing.io).queued);

    for (0..2) |_| try h.backend.step(true);
    try h.backend.step(false);
    try h.group.await(testing.io);
    for (waiters[0..3]) |*w| try testing.expectEqual(@as(i32, 0), try w.finalExitCode());
    try testing.expectEqual(@as(u32, 1), h.remote.calls.load(.acquire));
}

test "nothing spills while the upstream is unusable or the work must stay local" {
    const fake_upstream = @import("fake_upstream.zig");
    var fake = fake_upstream.FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    fake.availability.markOffline(upstream.nowNs(testing.io), std.time.ns_per_s * 3600);
    var up = fake.interface();

    const cases = [_]struct { route: routing_policy.Route, up: ?*upstream.Upstream, with_remote: bool }{
        .{ .route = .either, .up = &up, .with_remote = true },
        .{ .route = .either, .up = null, .with_remote = false },
        .{ .route = .local_only, .up = null, .with_remote = true },
    };
    for (cases) |case| {
        var routes = FixedRouter{ .placement = .{ .route = case.route, .reason = "test" } };
        var h = SlotHarness{};
        h.startWith(1, routes.router(), .{ .with_remote = case.with_remote, .up = case.up, .spill = .{ .max_queue_wait_ns = 1, .max_queue_depth = 1 } });
        defer h.finish();
        var waiters: [3]TestWaiter = @splat(.{});
        defer for (&waiters) |*w| w.deinit();
        for (&waiters, [_][]const u8{ "s0", "s1", "s2" }) |*w, name| try h.submit(w, name, "inv");
        h.now.store(1_000_000, .release);
        try testing.io.sleep(.fromMilliseconds(20), .awake);
        try testing.expectEqual(@as(u32, 0), h.remote.calls.load(.acquire));
        try testing.expectEqual(@as(usize, 2), h.pool.snapshot(testing.io).queued);
        for (0..2) |_| try h.backend.step(true);
        try h.backend.step(false);
        try h.group.await(testing.io);
        for (&waiters) |*w| try testing.expectEqual(@as(i32, 0), try w.finalExitCode());
    }
}

test "a spilled execution the upstream refuses runs locally and does not spill again" {
    var routes = FixedRouter{ .placement = .{ .route = .either, .reason = "test" } };
    var h = SlotHarness{};
    h.remote.fail_with = error.RemoteUnavailable;
    h.startWith(1, routes.router(), .{ .with_remote = true, .spill = .{ .max_queue_wait_ns = 0, .max_queue_depth = 1 } });
    defer h.finish();
    var waiters: [3]TestWaiter = @splat(.{});
    defer for (&waiters) |*w| w.deinit();
    for (&waiters, [_][]const u8{ "r0", "r1", "r2" }) |*w, name| try h.submit(w, name, "inv");
    // r2 spills at enqueue and is refused; back in the queue it makes the
    // queue deep again, so r1 spills on its next poll and is refused too.
    // Neither spills a second time.
    try waitForRemoteCalls(&h.remote, 2);
    try testing.io.sleep(.fromMilliseconds(250), .awake);
    try testing.expectEqual(@as(u32, 2), h.remote.calls.load(.acquire));
    try testing.expectEqual(@as(u64, 2), h.scheduler.snapshotStats(testing.io).spilled);
    try testing.expectEqual(@as(usize, 2), h.pool.snapshot(testing.io).queued);
    for (0..2) |_| try h.backend.step(true);
    try h.backend.step(false);
    try h.group.await(testing.io);
    for (&waiters) |*w| try testing.expectEqual(@as(i32, 0), try w.finalExitCode());
    try testing.expectEqual(@as(usize, 3), h.backend.startedCount());
    try testing.expectEqual(InvocationCounters{ .local = 3, .spilled = 2, .fallbacks_to_local = 2 }, h.scheduler.invocationCounters(testing.io, "inv").?);
}

test "Spill thresholds and the give_up hook agree" {
    const spill = Spill{ .max_queue_wait_ns = 100, .max_queue_depth = 4 };
    try testing.expect(!spill.shouldSpill(.{ .depth = 4, .head_wait_ns = 99 }));
    try testing.expect(spill.shouldSpill(.{ .depth = 1, .head_wait_ns = 100 }));
    try testing.expect(spill.shouldSpill(.{ .depth = 5, .head_wait_ns = 0 }));
    const disabled = Spill{ .max_queue_wait_ns = 0, .max_queue_depth = 0 };
    try testing.expect(!disabled.shouldSpill(.{ .depth = 1000, .head_wait_ns = std.math.maxInt(u64) }));
    const hook = spill.giveUp();
    try testing.expect(hook.check(hook.ctx, .{ .depth = 5 }));
    try testing.expect(!hook.check(hook.ctx, .{ .depth = 1 }));
}

// --- Per-invocation stats ------------------------------------------------------

test "per-invocation counters record cache hits and failures but not cancellations" {
    var h = Harness{};
    h.fake.cached = true;
    h.fake.exit_code = 0;
    h.start();
    defer h.finish();

    var hit = TestWaiter{};
    defer hit.deinit();
    try setMetadata(&hit.ctx, "Javac", "inv-a");
    executeOnce(&h, &hit, "cached action");
    try hit.result;

    h.fake.cached = false;
    h.fake.fail_with = error.BackendBroke;
    var failed = TestWaiter{};
    defer failed.deinit();
    try setMetadata(&failed.ctx, "Javac", "inv-a");
    executeOnce(&h, &failed, "broken action");
    try testing.expectError(error.BackendBroke, failed.result);

    try testing.expectEqual(InvocationCounters{ .cache_hits = 1, .failures = 1 }, h.scheduler.invocationCounters(testing.io, "inv-a").?);
    try testing.expectEqual(@as(?InvocationCounters, null), h.scheduler.invocationCounters(testing.io, "inv-b"));

    // A cancelled execution counts nowhere.
    var cancelled_h = Harness{};
    cancelled_h.start();
    defer cancelled_h.finish();
    var cancelled = TestWaiter{};
    defer cancelled.deinit();
    try setMetadata(&cancelled.ctx, "Javac", "inv-c");
    const digest = cas.Digest.fromBytes("cancelled action");
    try cancelled_h.spawnExecute(&cancelled, digest);
    try cancelled_h.waitForWaiters(digest, 1);
    cancelled.cancellation.store(true, .release);
    try waitFinished(&cancelled);
    try cancelled_h.group.await(testing.io);
    try waitUntil("abandoned execution", &cancelled_h.fake, struct {
        fn f(fake: *FakeBackend) bool {
            return fake.cancelled.load(.acquire) == 1;
        }
    }.f);
    try testing.expectEqual(@as(?InvocationCounters, null), cancelled_h.scheduler.invocationCounters(testing.io, "inv-c"));
}

test "routing decisions are counted by route and reason in the stats text" {
    var h = Harness{ .with_remote = true };
    h.start();
    defer h.finish();

    var first = TestWaiter{};
    defer first.deinit();
    executeOnce(&h, &first, "local one");
    try first.result;
    var second = TestWaiter{};
    defer second.deinit();
    executeOnce(&h, &second, "local two");
    try second.result;
    h.routes.placement = .{ .route = .remote_preferred, .reason = "action definition is not in the local CAS" };
    var third = TestWaiter{};
    defer third.deinit();
    executeOnce(&h, &third, "remote one");
    try third.result;

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(testing.allocator);
    try h.scheduler.appendStats(testing.io, testing.allocator, &out);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_route local_only \"test\" 2\n") != null);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_route remote_preferred \"action definition is not in the local CAS\" 1\n") != null);
}

test "per-invocation counters expire when idle, are capped, and are listed in the stats text" {
    var now = std.atomic.Value(i64).init(0);
    var fake = FakeBackend{};
    var registry = invocation_stats.Registry.init(testing.allocator, .{ .idle_ttl_ns = 100, .max_invocations = 2, .clock = .{ .manual = &now } });
    defer registry.deinit();
    var s = Scheduler.init(testing.allocator, .{
        .local = fake.backend(),
        .invocations = &registry,
    });
    defer s.deinit(testing.io);
    const count = struct {
        fn f(scheduler: *Scheduler, id: []const u8) void {
            scheduler.mutex.lockUncancelable(testing.io);
            defer scheduler.mutex.unlock(testing.io);
            scheduler.countLocked(testing.io, id, .local);
        }
    }.f;

    count(&s, "a");
    now.store(10, .release);
    count(&s, "b");
    now.store(20, .release);
    // Full: the least recently active ("a") makes room.
    count(&s, "c");
    try testing.expectEqual(@as(?InvocationCounters, null), s.invocationCounters(testing.io, "a"));
    try testing.expectEqual(InvocationCounters{ .local = 1 }, s.invocationCounters(testing.io, "b").?);
    try testing.expectEqual(InvocationCounters{ .local = 1 }, s.invocationCounters(testing.io, "c").?);

    now.store(60, .release);
    count(&s, "b");
    // "c" idle 100 ns: expired; "b" idle 60 ns: kept.
    now.store(120, .release);
    try testing.expectEqual(@as(?InvocationCounters, null), s.invocationCounters(testing.io, "c"));
    try testing.expectEqual(InvocationCounters{ .local = 2 }, s.invocationCounters(testing.io, "b").?);

    count(&s, "bad id\n");
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(testing.allocator);
    try s.appendStats(testing.io, testing.allocator, &out);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_executions_started 0\n") != null);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_invocations 2\n") != null);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_invocation b local=2 remote=0 spilled=0 merged=0 cache_hits=0 fallbacks_to_local=0 fallbacks_to_remote=0 failures=0\n") != null);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_invocation bad?id? local=1 ") != null);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_slots_") == null);

    // Everything idle past the TTL is gone from the next report.
    now.store(1_000, .release);
    out.clearRetainingCapacity();
    try s.appendStats(testing.io, testing.allocator, &out);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_invocations 0\n") != null);
    try testing.expect(std.mem.indexOf(u8, out.items, "scheduler_invocation ") == null);

    out.clearRetainingCapacity();
    try appendInvocationId(testing.allocator, &out, "");
    try testing.expectEqualStrings("-", out.items);
}

test "kernel command-line options keep their defaults when absent or malformed" {
    const options = CmdlineOptions.parse("console=hvc0 actiond.scheduler=1 actiond.local_slots=x actiond.spill_depth=-1 actiond.spill_wait_ms=250 actiond.routing_policy=%%%%");
    try testing.expectEqual(@as(u32, 4), options.slotCount(4));
    try testing.expectEqual(@as(u32, 1), options.slotCount(0));
    try testing.expectEqual(Spill{ .max_queue_wait_ns = 250 * std.time.ns_per_ms, .max_queue_depth = 8 }, options.spill(4));
    try testing.expectError(error.InvalidCharacter, options.policy(testing.allocator));

    var default_policy = try CmdlineOptions.parse("").policy(testing.allocator);
    defer default_policy.deinit();
    try testing.expectEqualStrings("TestRunner", default_policy.remote_preferred_mnemonics[0]);
}
