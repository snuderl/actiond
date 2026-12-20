//! Local execution slot pool (hybrid task 4.1): a fixed number of slots, one
//! FIFO queue per invocation id, served round-robin across invocations so a
//! cold build in one worktree cannot starve a small edit in another.
//!
//! Slots are handed over under the pool mutex at release time, so a waiter
//! only has to notice its ticket was granted: there is no wakeup to lose.
//! Waiters poll (this codebase polls rather than signals) and honor a
//! cancellation flag. Work that has its own capacity, such as warm
//! persistent-worker requests (see `persistent_worker.Pool.snapshot`), is
//! admitted with `admitUnslotted`: counted, never queued, never holding a slot.
//!
//! For spill decisions (task 4.2) a waiter can ask how deep its invocation's
//! queue is and how long the head of it has waited (`queueInfo`), and can
//! leave the queue (`withdraw`, or `AcquireOptions.give_up`) to send the
//! action to RBE instead.
const std = @import("std");

pub const Clock = union(enum) {
    awake,
    /// Nanoseconds read from a value the test advances.
    manual: *const std.atomic.Value(i64),

    pub fn now(self: Clock, io: std.Io) i64 {
        return switch (self) {
            .awake => @intCast(std.Io.Clock.awake.now(io).nanoseconds),
            .manual => |value| value.load(.acquire),
        };
    }
};

/// A caller-owned queue entry. Lives on the waiter's stack; must not move or
/// be reused while queued.
pub const Ticket = struct {
    state: std.atomic.Value(State) = .init(.idle),
    /// When the ticket was queued (pool clock), set by `enqueue`.
    enqueued_at_ns: i64 = 0,
    next: ?*Ticket = null,
    queue: ?*Queue = null,

    pub const State = enum(u8) { idle, queued, granted };

    pub fn isGranted(self: *const Ticket) bool {
        return self.state.load(.acquire) == .granted;
    }
};

/// Proof of admission. Pass back to `release` exactly once.
pub const Slot = struct {
    /// False for `admitUnslotted` admissions.
    consumes_slot: bool,
};

pub const QueueInfo = struct {
    /// Tickets queued for the invocation.
    depth: usize = 0,
    /// How long the oldest of them has waited; 0 when the queue is empty.
    head_wait_ns: u64 = 0,
};

pub const Stats = struct {
    immediate_grants: u64 = 0,
    queued_grants: u64 = 0,
    cancelled: u64 = 0,
    abandoned: u64 = 0,
    unslotted_admissions: u64 = 0,
};

pub const Snapshot = struct {
    capacity: u32,
    in_use: u32,
    unslotted_in_use: u32,
    queued: usize,
    /// Invocations with at least one queued ticket.
    waiting_invocations: usize,
    stats: Stats,
};

/// Lets `acquire` stop waiting, e.g. to spill to RBE. Called on every poll
/// with the caller's queue state.
pub const GiveUp = struct {
    ctx: *anyopaque,
    check: *const fn (ctx: *anyopaque, info: QueueInfo) bool,
};

pub const AcquireOptions = struct {
    cancellation: ?*const std.atomic.Value(bool) = null,
    give_up: ?GiveUp = null,
};

const Queue = struct {
    /// Owned copy of the invocation id.
    id: []u8,
    head: ?*Ticket = null,
    tail: ?*Ticket = null,
    len: usize = 0,
};

pub const Pool = struct {
    allocator: std.mem.Allocator,
    capacity: u32,
    clock: Clock = .awake,
    poll_interval_ms: u32 = 10,
    mutex: std.Io.Mutex = .init,

    in_use: u32 = 0,
    unslotted_in_use: u32 = 0,
    queued: usize = 0,
    stats: Stats = .{},
    queues: std.StringHashMapUnmanaged(*Queue) = .empty,
    /// Non-empty queues in service order; `cursor` is the next to serve.
    rotation: std.ArrayListUnmanaged(*Queue) = .empty,
    cursor: usize = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: u32) Pool {
        return .{ .allocator = allocator, .capacity = capacity };
    }

    /// Every ticket must have been granted or withdrawn.
    pub fn deinit(self: *Pool) void {
        std.debug.assert(self.queued == 0);
        var it = self.queues.valueIterator();
        while (it.next()) |queue| self.freeQueue(queue.*);
        self.queues.deinit(self.allocator);
        self.rotation.deinit(self.allocator);
        self.* = undefined;
    }

    /// Waits for a slot for `invocation_id` (borrowed for the call). Returns
    /// `error.ExecutionCancelled` when cancelled and `error.SlotWaitAbandoned`
    /// when `give_up` says so; neither holds a slot.
    pub fn acquire(
        self: *Pool,
        io: std.Io,
        invocation_id: []const u8,
        options: AcquireOptions,
    ) error{ ExecutionCancelled, SlotWaitAbandoned, OutOfMemory }!Slot {
        if (cancelled(options.cancellation)) return error.ExecutionCancelled;
        var ticket: Ticket = .{};
        try self.enqueue(io, &ticket, invocation_id);
        while (true) {
            if (ticket.isGranted()) return .{ .consumes_slot = true };
            if (cancelled(options.cancellation)) {
                self.leaveQueue(io, &ticket, .cancelled);
                return error.ExecutionCancelled;
            }
            if (options.give_up) |give_up| {
                if (give_up.check(give_up.ctx, self.queueInfo(io, invocation_id))) {
                    self.leaveQueue(io, &ticket, .abandoned);
                    return error.SlotWaitAbandoned;
                }
            }
            io.sleep(.fromMilliseconds(self.poll_interval_ms), .awake) catch {
                self.leaveQueue(io, &ticket, .cancelled);
                return error.ExecutionCancelled;
            };
        }
    }

    /// Queues `ticket` for `invocation_id`, or grants it at once when a slot
    /// is free and nobody is waiting. Check `ticket.isGranted()` afterwards.
    pub fn enqueue(self: *Pool, io: std.Io, ticket: *Ticket, invocation_id: []const u8) error{OutOfMemory}!void {
        std.debug.assert(ticket.state.load(.acquire) == .idle);
        const now = self.clock.now(io);
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (self.queued == 0 and self.in_use < self.capacity) {
            self.in_use += 1;
            self.stats.immediate_grants += 1;
            ticket.state.store(.granted, .release);
            return;
        }

        const queue = try self.queueFor(invocation_id);
        ticket.* = .{ .enqueued_at_ns = now, .queue = queue };
        if (queue.tail) |tail| tail.next = ticket else queue.head = ticket;
        queue.tail = ticket;
        queue.len += 1;
        self.queued += 1;
        ticket.state.store(.queued, .release);
        self.grantLocked();
    }

    /// Removes a queued ticket. Returns false if it was already granted: the
    /// caller then holds a slot and must `release` it (or run the work).
    pub fn withdraw(self: *Pool, io: std.Io, ticket: *Ticket) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.withdrawLocked(ticket);
    }

    pub fn release(self: *Pool, io: std.Io, slot: Slot) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (slot.consumes_slot) {
            std.debug.assert(self.in_use > 0);
            self.in_use -= 1;
            self.grantLocked();
        } else {
            std.debug.assert(self.unslotted_in_use > 0);
            self.unslotted_in_use -= 1;
        }
    }

    /// Admits work that has its own capacity elsewhere (warm persistent
    /// workers). Never waits and does not hold a slot; release it as usual.
    pub fn admitUnslotted(self: *Pool, io: std.Io) Slot {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.unslotted_in_use += 1;
        self.stats.unslotted_admissions += 1;
        return .{ .consumes_slot = false };
    }

    pub fn queueInfo(self: *Pool, io: std.Io, invocation_id: []const u8) QueueInfo {
        const now = self.clock.now(io);
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const queue = self.queues.get(invocation_id) orelse return .{};
        const head = queue.head orelse return .{};
        return .{
            .depth = queue.len,
            .head_wait_ns = @intCast(@max(now - head.enqueued_at_ns, 0)),
        };
    }

    pub fn snapshot(self: *Pool, io: std.Io) Snapshot {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return .{
            .capacity = self.capacity,
            .in_use = self.in_use,
            .unslotted_in_use = self.unslotted_in_use,
            .queued = self.queued,
            .waiting_invocations = self.rotation.items.len,
            .stats = self.stats,
        };
    }

    const LeaveReason = enum { cancelled, abandoned };

    /// Takes `ticket` out of the queue, or gives back the slot it was granted
    /// in the meantime.
    fn leaveQueue(self: *Pool, io: std.Io, ticket: *Ticket, reason: LeaveReason) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (!self.withdrawLocked(ticket)) {
            std.debug.assert(self.in_use > 0);
            self.in_use -= 1;
            ticket.state.store(.idle, .release);
            self.grantLocked();
        }
        switch (reason) {
            .cancelled => self.stats.cancelled += 1,
            .abandoned => self.stats.abandoned += 1,
        }
    }

    fn withdrawLocked(self: *Pool, ticket: *Ticket) bool {
        if (ticket.state.load(.acquire) != .queued) return false;
        const queue = ticket.queue.?;
        var previous: ?*Ticket = null;
        var current = queue.head;
        while (current) |entry| : (current = entry.next) {
            if (entry == ticket) break;
            previous = entry;
        } else unreachable;

        if (previous) |entry| entry.next = ticket.next else queue.head = ticket.next;
        if (queue.tail == ticket) queue.tail = previous;
        queue.len -= 1;
        self.queued -= 1;
        ticket.next = null;
        ticket.queue = null;
        ticket.state.store(.idle, .release);
        if (queue.len == 0) self.retireQueue(queue);
        return true;
    }

    /// Hands free slots to queue heads, one invocation at a time in rotation.
    fn grantLocked(self: *Pool) void {
        while (self.in_use < self.capacity and self.rotation.items.len != 0) {
            if (self.cursor >= self.rotation.items.len) self.cursor = 0;
            const queue = self.rotation.items[self.cursor];
            const ticket = queue.head.?;
            queue.head = ticket.next;
            if (queue.head == null) queue.tail = null;
            queue.len -= 1;
            self.queued -= 1;
            ticket.next = null;
            ticket.queue = null;
            self.in_use += 1;
            self.stats.queued_grants += 1;
            if (queue.len == 0) {
                // Removing it shifts the next queue into `cursor`.
                self.retireQueue(queue);
            } else {
                self.cursor += 1;
            }
            ticket.state.store(.granted, .release);
        }
    }

    fn queueFor(self: *Pool, invocation_id: []const u8) !*Queue {
        if (self.queues.get(invocation_id)) |queue| return queue;
        const queue = try self.allocator.create(Queue);
        errdefer self.allocator.destroy(queue);
        queue.* = .{ .id = try self.allocator.dupe(u8, invocation_id) };
        errdefer self.allocator.free(queue.id);
        try self.rotation.ensureUnusedCapacity(self.allocator, 1);
        try self.queues.put(self.allocator, queue.id, queue);
        self.rotation.appendAssumeCapacity(queue);
        return queue;
    }

    fn retireQueue(self: *Pool, queue: *Queue) void {
        const index = std.mem.indexOfScalar(*Queue, self.rotation.items, queue).?;
        _ = self.rotation.orderedRemove(index);
        if (index < self.cursor) self.cursor -= 1;
        _ = self.queues.remove(queue.id);
        self.freeQueue(queue);
    }

    fn freeQueue(self: *Pool, queue: *Queue) void {
        self.allocator.free(queue.id);
        self.allocator.destroy(queue);
    }
};

fn cancelled(cancellation: ?*const std.atomic.Value(bool)) bool {
    const token = cancellation orelse return false;
    return token.load(.acquire);
}

const testing = std.testing;

/// Releases one slot and returns the index of the ticket that received it.
fn releaseAndFindGrant(pool: *Pool, tickets: []Ticket, granted: []bool) !usize {
    pool.release(testing.io, .{ .consumes_slot = true });
    var found: ?usize = null;
    for (tickets, granted, 0..) |*ticket, *seen, index| {
        if (!seen.* and ticket.isGranted()) {
            try testing.expect(found == null);
            seen.* = true;
            found = index;
        }
    }
    return found orelse error.NoGrant;
}

test "slots are served round-robin across invocations, FIFO within one" {
    var pool = Pool.init(testing.allocator, 1);
    defer pool.deinit();

    // Ticket 0 takes the only slot; A queues 4 more, then B 2, then C 1.
    const ids = [_][]const u8{ "A", "A", "A", "A", "A", "B", "B", "C" };
    var tickets: [ids.len]Ticket = @splat(.{});
    var granted: [ids.len]bool = @splat(false);
    for (&tickets, ids) |*ticket, id| try pool.enqueue(testing.io, ticket, id);
    try testing.expect(tickets[0].isGranted());
    granted[0] = true;
    try testing.expectEqual(@as(usize, 7), pool.snapshot(testing.io).queued);
    try testing.expectEqual(@as(usize, 3), pool.snapshot(testing.io).waiting_invocations);

    var order: [ids.len - 1]usize = undefined;
    for (&order) |*slot| slot.* = try releaseAndFindGrant(&pool, &tickets, &granted);
    // A1, B0, C0, A2, B1, A3, A4.
    try testing.expectEqualSlices(usize, &.{ 1, 5, 7, 2, 6, 3, 4 }, &order);

    pool.release(testing.io, .{ .consumes_slot = true });
    const snapshot = pool.snapshot(testing.io);
    try testing.expectEqual(@as(u32, 0), snapshot.in_use);
    try testing.expectEqual(@as(usize, 0), snapshot.queued);
    try testing.expectEqual(@as(usize, 0), snapshot.waiting_invocations);
    try testing.expectEqual(@as(u64, 1), snapshot.stats.immediate_grants);
    try testing.expectEqual(@as(u64, 7), snapshot.stats.queued_grants);
}

test "a new invocation is served before the busy one's backlog" {
    var pool = Pool.init(testing.allocator, 2);
    defer pool.deinit();

    var big: [6]Ticket = @splat(.{});
    for (&big) |*ticket| try pool.enqueue(testing.io, ticket, "cold-build");
    try testing.expect(big[0].isGranted() and big[1].isGranted());

    var small = Ticket{};
    try pool.enqueue(testing.io, &small, "small-edit");
    // One release: the cold build's queue head is served first (it was first
    // in rotation), the next goes to the small edit, not the 2nd in backlog.
    pool.release(testing.io, .{ .consumes_slot = true });
    try testing.expect(big[2].isGranted());
    try testing.expect(!small.isGranted());
    pool.release(testing.io, .{ .consumes_slot = true });
    try testing.expect(small.isGranted());
    try testing.expect(!big[3].isGranted());

    for (big[3..]) |*ticket| try testing.expect(pool.withdraw(testing.io, ticket));
    for (0..2) |_| pool.release(testing.io, .{ .consumes_slot = true });
}

test "queueInfo reports depth and head wait from the pool clock" {
    var now = std.atomic.Value(i64).init(1_000);
    var pool = Pool.init(testing.allocator, 1);
    pool.clock = .{ .manual = &now };
    defer pool.deinit();

    var holder = Ticket{};
    try pool.enqueue(testing.io, &holder, "A");
    try testing.expectEqual(QueueInfo{}, pool.queueInfo(testing.io, "A"));

    var first = Ticket{};
    try pool.enqueue(testing.io, &first, "B");
    now.store(1_500, .release);
    var second = Ticket{};
    try pool.enqueue(testing.io, &second, "B");
    now.store(4_000, .release);
    try testing.expectEqual(QueueInfo{ .depth = 2, .head_wait_ns = 3_000 }, pool.queueInfo(testing.io, "B"));

    // The head leaves; the next one becomes the head.
    try testing.expect(pool.withdraw(testing.io, &first));
    try testing.expectEqual(QueueInfo{ .depth = 1, .head_wait_ns = 2_500 }, pool.queueInfo(testing.io, "B"));
    try testing.expect(pool.withdraw(testing.io, &second));
    try testing.expectEqual(QueueInfo{}, pool.queueInfo(testing.io, "B"));
    try testing.expect(!pool.withdraw(testing.io, &holder));
    pool.release(testing.io, .{ .consumes_slot = true });
}

test "withdrawing from the middle and tail keeps the queue consistent" {
    var pool = Pool.init(testing.allocator, 1);
    defer pool.deinit();
    var holder = Ticket{};
    try pool.enqueue(testing.io, &holder, "A");
    var tickets: [3]Ticket = @splat(.{});
    for (&tickets) |*ticket| try pool.enqueue(testing.io, ticket, "A");

    try testing.expect(pool.withdraw(testing.io, &tickets[1]));
    try testing.expect(pool.withdraw(testing.io, &tickets[2]));
    var late = Ticket{};
    try pool.enqueue(testing.io, &late, "A");

    pool.release(testing.io, .{ .consumes_slot = true });
    try testing.expect(tickets[0].isGranted());
    pool.release(testing.io, .{ .consumes_slot = true });
    try testing.expect(late.isGranted());
    pool.release(testing.io, .{ .consumes_slot = true });
    try testing.expectEqual(@as(u32, 0), pool.snapshot(testing.io).in_use);
}

test "unslotted admissions never wait and never consume a slot" {
    var pool = Pool.init(testing.allocator, 1);
    defer pool.deinit();
    const slot = try pool.acquire(testing.io, "A", .{});
    var queued = Ticket{};
    try pool.enqueue(testing.io, &queued, "B");

    const warm = pool.admitUnslotted(testing.io);
    try testing.expect(!warm.consumes_slot);
    var snapshot = pool.snapshot(testing.io);
    try testing.expectEqual(@as(u32, 1), snapshot.in_use);
    try testing.expectEqual(@as(u32, 1), snapshot.unslotted_in_use);

    // Releasing unslotted work does not hand a slot to the queue.
    pool.release(testing.io, warm);
    try testing.expect(!queued.isGranted());
    pool.release(testing.io, slot);
    try testing.expect(queued.isGranted());
    pool.release(testing.io, .{ .consumes_slot = true });
    snapshot = pool.snapshot(testing.io);
    try testing.expectEqual(@as(u32, 0), snapshot.unslotted_in_use);
    try testing.expectEqual(@as(u64, 1), snapshot.stats.unslotted_admissions);
}

const AcquireResult = struct {
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
};

fn acquireThread(pool: *Pool, id: []const u8, options: AcquireOptions, result: *AcquireResult) void {
    if (pool.acquire(testing.io, id, options)) |slot| {
        pool.release(testing.io, slot);
    } else |err| {
        result.err = err;
    }
    result.done.store(true, .release);
}

fn waitForQueued(pool: *Pool, count: usize) !void {
    while (pool.snapshot(testing.io).queued < count) try testing.io.sleep(.fromMilliseconds(1), .awake);
}

test "cancellation while queued leaves the queue without taking a slot" {
    var pool = Pool.init(testing.allocator, 1);
    pool.poll_interval_ms = 1;
    defer pool.deinit();
    const held = try pool.acquire(testing.io, "A", .{});

    var cancel = std.atomic.Value(bool).init(false);
    var result = AcquireResult{};
    const thread = try std.Thread.spawn(.{}, acquireThread, .{ &pool, "B", AcquireOptions{ .cancellation = &cancel }, &result });
    try waitForQueued(&pool, 1);
    cancel.store(true, .release);
    thread.join();

    try testing.expectEqual(@as(?anyerror, error.ExecutionCancelled), result.err);
    const snapshot = pool.snapshot(testing.io);
    try testing.expectEqual(@as(usize, 0), snapshot.queued);
    try testing.expectEqual(@as(u32, 1), snapshot.in_use);
    try testing.expectEqual(@as(u64, 1), snapshot.stats.cancelled);
    pool.release(testing.io, held);

    // Already cancelled: no queueing at all.
    try testing.expectError(error.ExecutionCancelled, pool.acquire(testing.io, "B", .{ .cancellation = &cancel }));
}

test "a slot granted to a waiter that then leaves is passed on" {
    var pool = Pool.init(testing.allocator, 1);
    defer pool.deinit();
    var holder = Ticket{};
    try pool.enqueue(testing.io, &holder, "A");
    var leaving = Ticket{};
    try pool.enqueue(testing.io, &leaving, "B");
    var next = Ticket{};
    try pool.enqueue(testing.io, &next, "C");

    pool.release(testing.io, .{ .consumes_slot = true });
    try testing.expect(leaving.isGranted());
    // The waiter was cancelled between the grant and its next poll.
    pool.leaveQueue(testing.io, &leaving, .cancelled);
    try testing.expect(next.isGranted());
    try testing.expectEqual(@as(u32, 1), pool.snapshot(testing.io).in_use);
    pool.release(testing.io, .{ .consumes_slot = true });
}

const SpillAfter = struct {
    max_wait_ns: u64,

    fn check(ctx: *anyopaque, info: QueueInfo) bool {
        const self: *SpillAfter = @ptrCast(@alignCast(ctx));
        return info.head_wait_ns >= self.max_wait_ns;
    }
};

test "give_up abandons the wait once the queue head has waited too long" {
    var now = std.atomic.Value(i64).init(0);
    var pool = Pool.init(testing.allocator, 1);
    pool.clock = .{ .manual = &now };
    pool.poll_interval_ms = 1;
    defer pool.deinit();
    const held = try pool.acquire(testing.io, "A", .{});

    var spill = SpillAfter{ .max_wait_ns = 50 };
    var result = AcquireResult{};
    const thread = try std.Thread.spawn(.{}, acquireThread, .{ &pool, "B", AcquireOptions{ .give_up = .{ .ctx = &spill, .check = SpillAfter.check } }, &result });
    try waitForQueued(&pool, 1);
    now.store(49, .release);
    try testing.io.sleep(.fromMilliseconds(5), .awake);
    try testing.expect(!result.done.load(.acquire));
    now.store(50, .release);
    thread.join();

    try testing.expectEqual(@as(?anyerror, error.SlotWaitAbandoned), result.err);
    try testing.expectEqual(@as(u64, 1), pool.snapshot(testing.io).stats.abandoned);
    try testing.expectEqual(@as(usize, 0), pool.snapshot(testing.io).queued);
    pool.release(testing.io, held);
}

const Worker = struct {
    pool: *Pool,
    id: []const u8,
    iterations: usize,
    running: *std.atomic.Value(u32),
    max_running: *std.atomic.Value(u32),
    completed: std.atomic.Value(usize) = .init(0),

    fn run(self: *Worker) void {
        for (0..self.iterations) |_| {
            const slot = self.pool.acquire(testing.io, self.id, .{}) catch return;
            const running = self.running.fetchAdd(1, .acq_rel) + 1;
            _ = self.max_running.fetchMax(running, .acq_rel);
            _ = self.running.fetchSub(1, .acq_rel);
            self.pool.release(testing.io, slot);
            _ = self.completed.fetchAdd(1, .acq_rel);
        }
    }
};

test "many threads contending never exceed capacity and all finish" {
    var pool = Pool.init(testing.allocator, 2);
    pool.poll_interval_ms = 1;
    defer pool.deinit();
    var running = std.atomic.Value(u32).init(0);
    var max_running = std.atomic.Value(u32).init(0);

    const ids = [_][]const u8{ "A", "A", "A", "B", "B", "C" };
    var workers: [ids.len]Worker = undefined;
    var threads: [ids.len]std.Thread = undefined;
    for (&workers, &threads, ids) |*worker, *thread, id| {
        worker.* = .{ .pool = &pool, .id = id, .iterations = 40, .running = &running, .max_running = &max_running };
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
    }
    for (threads) |thread| thread.join();

    for (workers) |worker| try testing.expectEqual(@as(usize, 40), worker.completed.load(.acquire));
    try testing.expect(max_running.load(.acquire) <= 2);
    const snapshot = pool.snapshot(testing.io);
    try testing.expectEqual(@as(u32, 0), snapshot.in_use);
    try testing.expectEqual(@as(usize, 0), snapshot.queued);
    try testing.expectEqual(@as(u64, ids.len * 40), snapshot.stats.immediate_grants + snapshot.stats.queued_grants);
}
