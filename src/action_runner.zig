const builtin = @import("builtin");
const std = @import("std");
const build_options = @import("actiond_build_options");
const cas = @import("cas.zig");
const persistent_worker = @import("persistent_worker.zig");
const reapi = @import("reapi.zig");

pub const Error = error{
    MissingArgv,
    UnsupportedHost,
};

const max_stream_bytes = 16 * 1024 * 1024;
const cgroup_period_us: u64 = 100_000;
const child_poll_timeout_ms = 100;
const child_exit_poll_timeout_ms = 1;
const classic_bpf_load_absolute_word: u16 = 0x20;
const classic_bpf_jump_equal_constant: u16 = 0x15;
const classic_bpf_bitwise_and_constant: u16 = 0x54;
const classic_bpf_return_constant: u16 = 0x06;
const x86_x32_syscall_bit: u32 = 0x40000000;
const audit_arch_aarch64: u32 = 0xc00000b7;
const audit_arch_x86_64: u32 = 0xc000003e;
const child_setup_frame_length = 1 + @sizeOf(u32);
const child_setup_ready_tag: u8 = 'R';
const child_setup_exec_failure_tag: u8 = 'X';

const SeccompFilterInstruction = extern struct {
    code: u16,
    jump_true: u8,
    jump_false: u8,
    data: u32,
};

const SeccompFilterProgram = extern struct {
    length: u16,
    instructions: [*]const SeccompFilterInstruction,
};

inline fn runnerTimingNow(io: std.Io) std.Io.Timestamp {
    return if (comptime build_options.executor_timing_logs)
        std.Io.Clock.awake.now(io)
    else
        undefined;
}

fn actionNamespaceFlags() usize {
    const linux = std.os.linux;
    return linux.CLONE.NEWNS | linux.CLONE.NEWNET | linux.CLONE.NEWPID | linux.CLONE.NEWIPC;
}

fn actionCloneFlags() u32 {
    return @intCast(actionNamespaceFlags() | @intFromEnum(std.os.linux.SIG.CHLD));
}

pub const CgroupLimits = struct {
    memory_max_bytes: ?u64 = null,
    cpu_max_cores: ?u32 = null,
    pids_max: ?u32 = null,
    invalid: bool = false,

    pub fn any(self: CgroupLimits) bool {
        return self.memory_max_bytes != null or self.cpu_max_cores != null or self.pids_max != null;
    }

    pub fn fromPlatform(platform: ?reapi.Platform) CgroupLimits {
        var out: CgroupLimits = .{};
        const value = platform orelse return out;
        for (value.properties) |property| {
            if (isMemoryProperty(property.name)) {
                out.memory_max_bytes = parseByteSize(property.value) catch {
                    out.invalid = true;
                    continue;
                };
            } else if (isCpuProperty(property.name)) {
                const cores = std.fmt.parseInt(u32, property.value, 10) catch {
                    out.invalid = true;
                    continue;
                };
                if (cores == 0) {
                    out.invalid = true;
                    continue;
                }
                out.cpu_max_cores = cores;
            } else if (isPidsProperty(property.name)) {
                out.pids_max = std.fmt.parseInt(u32, property.value, 10) catch {
                    out.invalid = true;
                    continue;
                };
            }
        }
        return out;
    }
};

pub const RunOptions = struct {
    chroot_dir: []const u8,
    chroot_cwd: []const u8 = "/",
    bind_mounts: []const BindMount = &.{},
    actiondfs_mounts: []const ActiondfsMount = &.{},
    cgroup_limits: CgroupLimits = .{},
    timeout_ns: ?u64 = null,
    cancellation: ?*const std.atomic.Value(bool) = null,
    sandbox_uid: u32 = 65534,
    sandbox_gid: u32 = 65534,
    /// Filled in when the run returns `error.ActionExecutableUnavailable`.
    exec_failure: ?*ExecFailure = null,
};

/// Why the action's program could not be started: the sandbox was set up but
/// execve failed, so nothing ran. The runner returns
/// `error.ActionExecutableUnavailable` and fills this in. Retrying on another
/// executor is always safe.
///
/// Clients see it as an ExecuteResponse status (see `OwnedStatus`):
/// FAILED_PRECONDITION, message `cannot execute <path>: <ERRNO>[ (<detail>)]`,
/// and a `google.rpc.ErrorInfo` detail with reason `reason` and domain
/// `domain`, whose metadata carries `path`, `errno`, `cause` and, when known,
/// `interpreter`.
pub const ExecFailure = struct {
    pub const reason = "ACTION_EXECUTABLE_UNAVAILABLE";
    pub const domain = "actiond";
    pub const max_path_bytes = 1024;
    pub const max_interpreter_bytes = 256;

    pub const Cause = enum(u8) {
        /// The program itself: missing, not executable, or not a format the
        /// kernel runs (ENOEXEC).
        executable = 0,
        /// The program exists but its ELF interpreter (PT_INTERP, the dynamic
        /// loader) does not.
        elf_interpreter = 1,
        /// The program exists but its `#!` interpreter does not.
        script_interpreter = 2,
        /// The program exists and execve reported ENOENT, but its header could
        /// not be read to name the missing interpreter.
        interpreter = 3,
    };

    errno: std.posix.E = .SUCCESS,
    cause: Cause = .executable,
    path_buffer: [max_path_bytes]u8 = undefined,
    path_len: usize = 0,
    interpreter_buffer: [max_interpreter_bytes]u8 = undefined,
    interpreter_len: usize = 0,

    /// The program path that failed: the PATH candidate that exists when one
    /// does, otherwise argv[0]. Truncated to `max_path_bytes`.
    pub fn path(self: *const ExecFailure) []const u8 {
        return self.path_buffer[0..self.path_len];
    }

    pub fn interpreter(self: *const ExecFailure) ?[]const u8 {
        if (self.interpreter_len == 0) return null;
        return self.interpreter_buffer[0..self.interpreter_len];
    }

    fn setPath(self: *ExecFailure, value: []const u8) void {
        self.path_len = @min(value.len, self.path_buffer.len);
        @memcpy(self.path_buffer[0..self.path_len], value[0..self.path_len]);
    }

    fn setInterpreter(self: *ExecFailure, value: []const u8) void {
        self.interpreter_len = @min(value.len, self.interpreter_buffer.len);
        @memcpy(self.interpreter_buffer[0..self.interpreter_len], value[0..self.interpreter_len]);
    }

    /// `ENOENT`, `EACCES`, ...; `E<number>` for an errno without a name.
    pub fn errnoName(self: *const ExecFailure, buffer: *[16]u8) []const u8 {
        if (std.enums.tagName(std.posix.E, self.errno)) |name| {
            return std.fmt.bufPrint(buffer, "E{s}", .{name}) catch unreachable;
        }
        return std.fmt.bufPrint(buffer, "E{d}", .{@intFromEnum(self.errno)}) catch unreachable;
    }

    /// `cannot execute <path>: <ERRNO>`, with the missing interpreter when
    /// that is the cause. The caller frees it.
    pub fn message(self: *const ExecFailure, allocator: std.mem.Allocator) ![]u8 {
        var errno_buffer: [16]u8 = undefined;
        const errno_name = self.errnoName(&errno_buffer);
        return switch (self.cause) {
            .executable => std.fmt.allocPrint(allocator, "cannot execute {s}: {s}", .{ self.path(), errno_name }),
            .elf_interpreter => std.fmt.allocPrint(allocator, "cannot execute {s}: {s} (ELF interpreter {s} not found)", .{
                self.path(), errno_name, self.interpreter() orelse "",
            }),
            .script_interpreter => std.fmt.allocPrint(allocator, "cannot execute {s}: {s} (script interpreter {s} not found)", .{
                self.path(), errno_name, self.interpreter() orelse "",
            }),
            .interpreter => std.fmt.allocPrint(allocator, "cannot execute {s}: {s} (the file exists; its interpreter was not found)", .{
                self.path(), errno_name,
            }),
        };
    }

    /// The ExecuteResponse status for this failure. Its message and detail are
    /// owned by the returned value.
    pub fn toStatus(self: *const ExecFailure, allocator: std.mem.Allocator) !OwnedStatus {
        const status_message = try self.message(allocator);
        errdefer allocator.free(status_message);
        var errno_buffer: [16]u8 = undefined;
        var metadata_buffer: [4]reapi.ErrorInfo.Entry = undefined;
        var metadata_len: usize = 3;
        metadata_buffer[0] = .{ .key = "path", .value = self.path() };
        metadata_buffer[1] = .{ .key = "errno", .value = self.errnoName(&errno_buffer) };
        metadata_buffer[2] = .{ .key = "cause", .value = @tagName(self.cause) };
        if (self.interpreter()) |value| {
            metadata_buffer[3] = .{ .key = "interpreter", .value = value };
            metadata_len = 4;
        }
        const detail = try (reapi.ErrorInfo{
            .reason = reason,
            .domain = domain,
            .metadata = metadata_buffer[0..metadata_len],
        }).toAny(allocator);
        return .{ .message = status_message, .detail = detail };
    }

    /// True for an ExecuteResponse status produced by `toStatus`: what a
    /// scheduler matches to retry the action on another executor.
    pub fn matches(status: reapi.Status) bool {
        if (status.code != .failed_precondition) return false;
        const info = status.error_info orelse return false;
        return std.mem.eql(u8, info.reason, reason) and std.mem.eql(u8, info.domain, domain);
    }

    pub const OwnedStatus = struct {
        message: []u8,
        detail: reapi.Any,

        pub fn status(self: *const OwnedStatus) reapi.Status {
            return .{
                .code = .failed_precondition,
                .message = self.message,
                .details = (&self.detail)[0..1],
            };
        }

        pub fn deinit(self: *OwnedStatus, allocator: std.mem.Allocator) void {
            allocator.free(self.message);
            allocator.free(self.detail.value);
            self.* = undefined;
        }
    };
};

/// What the sandboxed child reported on the setup pipe before exec (or exit).
const SetupSignal = union(enum) {
    /// Setup completed and execve succeeded (the pipe closed on exec).
    ready,
    /// Setup failed before the program was exec'd, or the pipe carried
    /// something unexpected.
    setup_failed,
    /// Setup completed but execve failed.
    exec_failed: ExecFailedFrame,
};

/// The exec-failure frame: tag, u32 errno, u8 cause, u16 candidate index
/// (`no_exec_candidate` when no candidate exists), u16 interpreter length,
/// then the interpreter path.
const ExecFailedFrame = struct {
    errno: u32,
    cause: ExecFailure.Cause,
    candidate: ?u16,
    interpreter: []const u8,
};

const no_exec_candidate: u16 = std.math.maxInt(u16);
const exec_failure_header_length = child_setup_frame_length + 1 + 2 + 2;
const exec_failure_frame_max = exec_failure_header_length + ExecFailure.max_interpreter_bytes;
/// Everything the child may write on the setup pipe: a ready frame, then at
/// most one exec-failure frame. Well under PIPE_BUF, so each write is atomic.
const setup_signal_max = child_setup_frame_length + exec_failure_frame_max;

fn encodeExecFailedFrame(buffer: *[exec_failure_frame_max]u8, frame: ExecFailedFrame) []const u8 {
    const interpreter_len: u16 = @intCast(@min(frame.interpreter.len, ExecFailure.max_interpreter_bytes));
    buffer[0] = child_setup_exec_failure_tag;
    std.mem.writeInt(u32, buffer[1..5], frame.errno, .little);
    buffer[5] = @intFromEnum(frame.cause);
    std.mem.writeInt(u16, buffer[6..8], frame.candidate orelse no_exec_candidate, .little);
    std.mem.writeInt(u16, buffer[8..10], interpreter_len, .little);
    @memcpy(buffer[exec_failure_header_length..][0..interpreter_len], frame.interpreter[0..interpreter_len]);
    return buffer[0 .. exec_failure_header_length + interpreter_len];
}

/// Parses everything the child wrote on the setup pipe up to EOF.
fn parseSetupSignal(bytes: []const u8) SetupSignal {
    if (bytes.len < child_setup_frame_length) return .setup_failed;
    if (bytes[0] != child_setup_ready_tag) return .setup_failed;
    if (std.mem.readInt(u32, bytes[1..child_setup_frame_length], .little) != 0) return .setup_failed;
    const rest = bytes[child_setup_frame_length..];
    if (rest.len == 0) return .ready;
    if (rest.len < exec_failure_header_length or rest[0] != child_setup_exec_failure_tag) return .setup_failed;
    const cause = std.enums.fromInt(ExecFailure.Cause, rest[5]) orelse return .setup_failed;
    const candidate = std.mem.readInt(u16, rest[6..8], .little);
    const interpreter_len = std.mem.readInt(u16, rest[8..10], .little);
    if (rest.len != exec_failure_header_length + interpreter_len) return .setup_failed;
    return .{ .exec_failed = .{
        .errno = std.mem.readInt(u32, rest[1..5], .little),
        .cause = cause,
        .candidate = if (candidate == no_exec_candidate) null else candidate,
        .interpreter = rest[exec_failure_header_length..],
    } };
}

/// Fills `out` from the child's exec-failure frame. The path is the candidate
/// the child named, or argv[0] when none of the candidates exists.
fn recordExecFailure(
    out: ?*ExecFailure,
    frame: ExecFailedFrame,
    argv0: []const u8,
    exec_candidates: []const [:0]u8,
) void {
    const failure = out orelse return;
    failure.* = .{};
    failure.errno = @enumFromInt(@as(u16, @truncate(frame.errno)));
    failure.cause = frame.cause;
    const candidate_path: []const u8 = if (frame.candidate) |index|
        (if (index < exec_candidates.len) exec_candidates[index] else argv0)
    else
        argv0;
    failure.setPath(candidate_path);
    failure.setInterpreter(frame.interpreter);
}

/// When execve reports ENOENT for a file that exists, the missing file is its
/// interpreter. Names it from the file's first bytes: the `#!` line of a
/// script, or the PT_INTERP segment of an ELF binary (found when the program
/// headers and the interpreter path lie within `header`, as they do for
/// linker-produced binaries).
const MissingInterpreter = struct {
    cause: ExecFailure.Cause,
    path: []const u8 = "",
};

fn classifyMissingInterpreter(header: []const u8) MissingInterpreter {
    if (std.mem.startsWith(u8, header, "#!")) {
        var rest = header[2..];
        while (rest.len != 0 and (rest[0] == ' ' or rest[0] == '\t')) rest = rest[1..];
        const end = std.mem.indexOfAny(u8, rest, " \t\r\n\x00") orelse rest.len;
        if (end == 0) return .{ .cause = .interpreter };
        return .{ .cause = .script_interpreter, .path = rest[0..end] };
    }
    if (elfInterpreter(header)) |interp| return .{ .cause = .elf_interpreter, .path = interp };
    return .{ .cause = .interpreter };
}

fn elfInterpreter(header: []const u8) ?[]const u8 {
    if (header.len < 52 or !std.mem.eql(u8, header[0..4], "\x7fELF")) return null;
    const is_64 = switch (header[4]) {
        1 => false,
        2 => true,
        else => return null,
    };
    const endian: std.builtin.Endian = switch (header[5]) {
        1 => .little,
        2 => .big,
        else => return null,
    };
    if (is_64 and header.len < 64) return null;
    const phoff: u64 = if (is_64) std.mem.readInt(u64, header[32..40], endian) else std.mem.readInt(u32, header[28..32], endian);
    const phentsize: u16 = std.mem.readInt(u16, if (is_64) header[54..56] else header[42..44], endian);
    const phnum: u16 = std.mem.readInt(u16, if (is_64) header[56..58] else header[44..46], endian);
    const min_entry: u16 = if (is_64) 56 else 32;
    if (phentsize < min_entry) return null;
    var index: u16 = 0;
    while (index < phnum) : (index += 1) {
        const start = std.math.add(u64, phoff, @as(u64, index) * phentsize) catch return null;
        if (start > header.len or header.len - start < min_entry) return null;
        const entry = header[@intCast(start)..][0..min_entry];
        if (std.mem.readInt(u32, entry[0..4], endian) != 3) continue; // PT_INTERP
        const offset: u64 = if (is_64) std.mem.readInt(u64, entry[8..16], endian) else std.mem.readInt(u32, entry[4..8], endian);
        const size: u64 = if (is_64) std.mem.readInt(u64, entry[32..40], endian) else std.mem.readInt(u32, entry[16..20], endian);
        if (offset > header.len or size > header.len - offset) return null;
        const bytes = header[@intCast(offset)..][0..@intCast(size)];
        const len = std.mem.indexOfScalar(u8, bytes, 0) orelse bytes.len;
        if (len == 0) return null;
        return bytes[0..len];
    }
    return null;
}

const ExecutionControl = struct {
    started: ?std.Io.Timestamp,
    timeout_ns: ?u64,
    cancellation: ?*const std.atomic.Value(bool),

    fn init(io: std.Io, options: RunOptions) ExecutionControl {
        return .{
            .started = if (options.timeout_ns != null) std.Io.Clock.awake.now(io) else null,
            .timeout_ns = options.timeout_ns,
            .cancellation = options.cancellation,
        };
    }

    fn check(self: ExecutionControl, io: std.Io) !void {
        if (self.cancellation) |cancellation| {
            if (cancellation.load(.acquire)) return error.ExecutionCancelled;
        }
        const timeout_ns = self.timeout_ns orelse return;
        const elapsed_ns = self.started.?.durationTo(std.Io.Clock.awake.now(io)).nanoseconds;
        if (elapsed_ns >= @as(i96, @intCast(timeout_ns))) return error.ExecutionDeadlineExceeded;
    }

    fn pollTimeoutMilliseconds(self: ExecutionControl, io: std.Io) !i32 {
        try self.check(io);
        const timeout_ns = self.timeout_ns orelse return child_poll_timeout_ms;
        const elapsed_ns = self.started.?.durationTo(std.Io.Clock.awake.now(io)).nanoseconds;
        const remaining_ns = @as(i96, @intCast(timeout_ns)) - elapsed_ns;
        if (remaining_ns <= 0) return error.ExecutionDeadlineExceeded;
        const remaining_ms = @divTrunc(remaining_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
        return @intCast(@min(@as(i96, child_poll_timeout_ms), remaining_ms));
    }

    fn bounded(self: ExecutionControl) bool {
        return self.timeout_ns != null or self.cancellation != null;
    }
};

pub const BindMount = struct {
    source: [:0]u8,
    target: [:0]u8,
    read_only: bool = true,
};

pub const ActiondfsMount = union(enum) {
    strict: ActiondfsStrictMount,
    overlay: ActiondfsOverlayMount,
};

pub const ActiondfsStrictMount = struct {
    fstype: [:0]const u8,
    target: [:0]u8,
    stage_dir: [:0]u8,
    actiondfs_data: [:0]u8,
};

pub const ActiondfsOverlayMount = struct {
    fstype: [:0]const u8,
    lower_target: [:0]u8,
    overlay_target: [:0]u8,
    upperdir: [:0]u8,
    actiondfs_data: [:0]u8,
    overlay_data: [:0]u8,
};

pub const Status = union(enum) {
    exited: u8,
    signaled: u8,
    stopped,
    unknown,
};

pub const Outcome = struct {
    pub const OutputFile = struct {
        path: []u8,
        digest: cas.Digest,
        is_executable: bool = false,
    };

    pub const OutputDirectory = struct {
        path: []u8,
        tree_digest: cas.Digest,
        root_directory_digest: ?cas.Digest = null,
    };

    pub const OutputSymlink = struct {
        path: []u8,
        target: []u8,
    };

    status: Status,
    stdout: []u8,
    stderr: []u8,
    stdout_digest: ?cas.Digest = null,
    stderr_digest: ?cas.Digest = null,
    output_files: []OutputFile = &.{},
    output_directories: []OutputDirectory = &.{},
    output_symlinks: []OutputSymlink = &.{},
    output_file_symlinks: []OutputSymlink = &.{},
    output_directory_symlinks: []OutputSymlink = &.{},
    execution_metadata: ?reapi.ExecutedActionMetadata = null,
    runner_timing: ?RunTiming = null,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        for (self.output_files) |output_file| allocator.free(output_file.path);
        for (self.output_directories) |output_directory| allocator.free(output_directory.path);
        for (self.output_symlinks) |output_symlink| {
            allocator.free(output_symlink.path);
            allocator.free(output_symlink.target);
        }
        for (self.output_file_symlinks) |output_symlink| {
            allocator.free(output_symlink.path);
            allocator.free(output_symlink.target);
        }
        for (self.output_directory_symlinks) |output_symlink| {
            allocator.free(output_symlink.path);
            allocator.free(output_symlink.target);
        }
        allocator.free(self.output_files);
        allocator.free(self.output_directories);
        allocator.free(self.output_symlinks);
        allocator.free(self.output_file_symlinks);
        allocator.free(self.output_directory_symlinks);
        allocator.free(self.stdout);
        allocator.free(self.stderr);
        self.* = undefined;
    }
};

pub const RunTiming = struct {
    parent_prepare_ns: i96,
    fork_ns: i96,
    child_setup_ns: i96,
    process_io_ns: i96,
    wait_ns: i96,
    stdio_digest_ns: i96,
    bind_mounts: usize,
    actiondfs_mounts: usize,
    setup_signaled: bool,
};

pub fn runCommandWithOptions(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    command: reapi.Command,
    options: RunOptions,
) !Outcome {
    if (command.arguments.len == 0) return error.MissingArgv;
    return runCommandChroot(io, allocator, store, command, options);
}

fn digestIfNonEmpty(io: std.Io, store: cas.Store, bytes: []const u8) !?cas.Digest {
    if (bytes.len == 0) return null;
    return try store.putBytes(io, bytes);
}

fn isMemoryProperty(name: []const u8) bool {
    return std.mem.eql(u8, name, "limits.memory.bytes") or
        std.mem.eql(u8, name, "memory") or
        std.mem.eql(u8, name, "memory_bytes") or
        std.mem.eql(u8, name, "resources:memory:bytes");
}

fn isCpuProperty(name: []const u8) bool {
    return std.mem.eql(u8, name, "limits.cpu.cores") or
        std.mem.eql(u8, name, "cpu") or
        std.mem.eql(u8, name, "cores") or
        std.mem.eql(u8, name, "resources:cpu:cores");
}

fn isPidsProperty(name: []const u8) bool {
    return std.mem.eql(u8, name, "limits.pids.max") or
        std.mem.eql(u8, name, "pids.max") or
        std.mem.eql(u8, name, "pids");
}

fn parseByteSize(value: []const u8) !u64 {
    if (value.len == 0) return error.InvalidCharacter;
    const suffix = value[value.len - 1];
    const multiplier: u64 = switch (suffix) {
        'k', 'K' => 1024,
        'm', 'M' => 1024 * 1024,
        'g', 'G' => 1024 * 1024 * 1024,
        else => 1,
    };
    const number = if (multiplier == 1) value else value[0 .. value.len - 1];
    return try std.math.mul(u64, try std.fmt.parseInt(u64, number, 10), multiplier);
}

var next_cgroup_id = std.atomic.Value(u64).init(0);

const Cgroup = struct {
    path: ?[]u8 = null,
    procs_path: ?[:0]u8 = null,

    fn create(io: std.Io, allocator: std.mem.Allocator, limits: CgroupLimits) !Cgroup {
        if (comptime builtin.os.tag != .linux) return .{};
        if (limits.invalid) return error.InvalidCgroupLimit;
        if (!limits.any()) return .{};

        var root = try std.Io.Dir.openDirAbsolute(io, "/sys/fs/cgroup", .{});
        defer root.close(io);

        try root.createDirPath(io, "actiond");
        if (limits.memory_max_bytes != null) try enableCgroupController(io, root, "+memory");
        if (limits.cpu_max_cores != null) try enableCgroupController(io, root, "+cpu");
        if (limits.pids_max != null) try enableCgroupController(io, root, "+pids");

        const id = next_cgroup_id.fetchAdd(1, .monotonic);
        const path = try std.fmt.allocPrint(allocator, "actiond/action-{d}", .{id});
        errdefer allocator.free(path);
        try root.createDirPath(io, path);
        errdefer root.deleteTree(io, path) catch {};

        if (limits.memory_max_bytes) |value| {
            try writeCgroupValue(io, allocator, root, path, "memory.max", "{d}", .{value});
        }
        if (limits.cpu_max_cores) |value| {
            const quota = @as(u64, value) * cgroup_period_us;
            try writeCgroupValue(io, allocator, root, path, "cpu.max", "{d} {d}", .{ quota, cgroup_period_us });
        }
        if (limits.pids_max) |value| {
            try writeCgroupValue(io, allocator, root, path, "pids.max", "{d}", .{value});
        }

        const procs_path = try std.fmt.allocPrintSentinel(allocator, "/sys/fs/cgroup/{s}/cgroup.procs", .{path}, 0);
        errdefer allocator.free(procs_path);
        return .{
            .path = path,
            .procs_path = procs_path,
        };
    }

    fn kill(self: Cgroup, io: std.Io, allocator: std.mem.Allocator) void {
        const path = self.path orelse return;
        if (std.Io.Dir.openDirAbsolute(io, "/sys/fs/cgroup", .{})) |root| {
            var mutable_root = root;
            defer mutable_root.close(io);
            const kill_path = std.fmt.allocPrint(allocator, "{s}/cgroup.kill", .{path}) catch return;
            defer allocator.free(kill_path);
            mutable_root.writeFile(io, .{
                .sub_path = kill_path,
                .data = "1",
            }) catch {};
        } else |_| {}
    }

    fn deinit(self: *Cgroup, io: std.Io, allocator: std.mem.Allocator) void {
        if (self.path) |path| {
            self.kill(io, allocator);
            if (std.Io.Dir.openDirAbsolute(io, "/sys/fs/cgroup", .{})) |root| {
                var mutable_root = root;
                defer mutable_root.close(io);
                mutable_root.deleteTree(io, path) catch {};
            } else |_| {}
            allocator.free(path);
        }
        if (self.procs_path) |path| allocator.free(path);
        self.* = .{};
    }
};

fn enableCgroupController(io: std.Io, root: std.Io.Dir, controller: []const u8) !void {
    try root.writeFile(io, .{
        .sub_path = "cgroup.subtree_control",
        .data = controller,
    });
    try root.writeFile(io, .{
        .sub_path = "actiond/cgroup.subtree_control",
        .data = controller,
    });
}

fn writeCgroupValue(
    io: std.Io,
    allocator: std.mem.Allocator,
    root: std.Io.Dir,
    dir_path: []const u8,
    file_name: []const u8,
    comptime fmt: []const u8,
    args: anytype,
) !void {
    const path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ dir_path, file_name });
    defer allocator.free(path);
    const value = try std.fmt.allocPrint(allocator, fmt, args);
    defer allocator.free(value);
    try root.writeFile(io, .{
        .sub_path = path,
        .data = value,
    });
}

pub fn prepareChrootWritableDirs(
    io: std.Io,
    chroot_dir: []const u8,
    uid: u32,
    gid: u32,
) !void {
    if (comptime builtin.os.tag != .linux) return;
    if (std.os.linux.geteuid() != 0) return;

    var root = try std.Io.Dir.openDirAbsolute(io, chroot_dir, .{ .iterate = true });
    defer root.close(io);
    try makeDirectoryWritableBySandbox(root.handle, uid, gid);
    try prepareChrootWritableSubdirs(io, root, uid, gid);
}

fn prepareChrootWritableSubdirs(
    io: std.Io,
    dir: std.Io.Dir,
    uid: u32,
    gid: u32,
) !void {
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        var child = try dir.openDir(io, entry.name, .{ .iterate = true });
        errdefer child.close(io);
        try makeDirectoryWritableBySandbox(child.handle, uid, gid);
        try prepareChrootWritableSubdirs(io, child, uid, gid);
        child.close(io);
    }
}

fn makeDirectoryWritableBySandbox(fd: std.posix.fd_t, uid: u32, gid: u32) !void {
    const linux = std.os.linux;
    switch (std.os.linux.errno(linux.fchown(fd, @intCast(uid), @intCast(gid)))) {
        .SUCCESS => {},
        else => return error.Unexpected,
    }
    switch (std.os.linux.errno(linux.fchmod(fd, 0o755))) {
        .SUCCESS => {},
        else => return error.Unexpected,
    }
}

fn runCommandChroot(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: cas.Store,
    command: reapi.Command,
    options: RunOptions,
) !Outcome {
    if (comptime builtin.os.tag != .linux) return error.UnsupportedHost;
    const runner_start = runnerTimingNow(io);
    const execution_control = ExecutionControl.init(io, options);
    try execution_control.check(io);
    const chroot_dir = options.chroot_dir;

    var cgroup = try Cgroup.create(io, allocator, options.cgroup_limits);
    defer cgroup.deinit(io, allocator);
    try prepareChrootWritableDirs(io, chroot_dir, options.sandbox_uid, options.sandbox_gid);
    for (options.actiondfs_mounts) |mount| {
        switch (mount) {
            .strict => |strict| try prepareChrootWritableDirs(io, strict.stage_dir, options.sandbox_uid, options.sandbox_gid),
            .overlay => |overlay| try prepareChrootWritableDirs(io, overlay.upperdir, options.sandbox_uid, options.sandbox_gid),
        }
    }

    const chroot_z = try allocator.dupeZ(u8, chroot_dir);
    defer allocator.free(chroot_z);
    const cwd_z = try allocator.dupeZ(u8, options.chroot_cwd);
    defer allocator.free(cwd_z);
    var exec_candidates: std.ArrayListUnmanaged([:0]u8) = .empty;
    defer {
        for (exec_candidates.items) |candidate| allocator.free(candidate);
        exec_candidates.deinit(allocator);
    }
    try appendExecCandidates(allocator, command, &exec_candidates);

    const argv = try allocator.allocSentinel(?[*:0]const u8, command.arguments.len, null);
    defer allocator.free(argv);
    var argv_strings: std.ArrayListUnmanaged([:0]u8) = .empty;
    defer {
        for (argv_strings.items) |arg| allocator.free(arg);
        argv_strings.deinit(allocator);
    }
    for (command.arguments, 0..) |arg, i| {
        const value = try allocator.dupeZ(u8, arg);
        try argv_strings.append(allocator, value);
        argv[i] = value.ptr;
    }

    const envp = try allocator.allocSentinel(?[*:0]const u8, command.environment_variables.len, null);
    defer allocator.free(envp);
    var env_strings: std.ArrayListUnmanaged([:0]u8) = .empty;
    defer {
        for (env_strings.items) |env| allocator.free(env);
        env_strings.deinit(allocator);
    }
    for (command.environment_variables, 0..) |variable, i| {
        const value = try std.fmt.allocPrintSentinel(allocator, "{s}={s}", .{ variable.name, variable.value }, 0);
        try env_strings.append(allocator, value);
        envp[i] = value.ptr;
    }

    var stdin_pipe = try OwnedPipe.init();
    defer stdin_pipe.deinit();
    var stdout_pipe = try OwnedPipe.init();
    defer stdout_pipe.deinit();
    var stderr_pipe = try OwnedPipe.init();
    defer stderr_pipe.deinit();
    var setup_pipe = try OwnedPipe.init();
    defer setup_pipe.deinit();

    try execution_control.check(io);
    const fork_start = runnerTimingNow(io);
    const pid = try forkAction(.{
        .stdin_pipe = stdin_pipe.borrow(),
        .stdout_pipe = stdout_pipe.borrow(),
        .stderr_pipe = stderr_pipe.borrow(),
        .setup_pipe = setup_pipe.borrow(),
        .chroot_dir = chroot_z,
        .cwd = cwd_z,
        .exec_candidates = exec_candidates.items,
        .argv = argv.ptr,
        .envp = envp.ptr,
        .bind_mounts = options.bind_mounts,
        .actiondfs_mounts = options.actiondfs_mounts,
        .cgroup_procs_path = if (cgroup.procs_path) |path| path.ptr else null,
        .sandbox_uid = options.sandbox_uid,
        .sandbox_gid = options.sandbox_gid,
    });
    const fork_completed = runnerTimingNow(io);
    var child_waited = false;
    errdefer if (!child_waited) terminateChild(io, allocator, pid, cgroup);

    stdin_pipe.close(0);
    stdin_pipe.close(1);
    stdout_pipe.close(1);
    stderr_pipe.close(1);
    setup_pipe.close(1);

    var setup_buffer: [setup_signal_max]u8 = undefined;
    const setup_signal = try readSetupSignal(
        io,
        setup_pipe.endpoint(0),
        execution_control,
        &setup_buffer,
    );
    setup_pipe.close(0);
    try checkSetupSignal(setup_signal, options.exec_failure, command.arguments[0], exec_candidates.items);
    const setup_signaled = true;
    const setup_completed = runnerTimingNow(io);

    const child_result = try collectChildResult(
        io,
        allocator,
        stdout_pipe.release(0),
        stderr_pipe.release(0),
        pid,
        cgroup,
        execution_control,
        &child_waited,
    );
    const streams_completed = child_result.streams_completed;
    const wait_completed = child_result.wait_completed;
    child_waited = true;
    errdefer {
        allocator.free(child_result.stdout);
        allocator.free(child_result.stderr);
    }

    const digest_start = wait_completed;
    const stdout_digest = try digestIfNonEmpty(io, store, child_result.stdout);
    const stderr_digest = try digestIfNonEmpty(io, store, child_result.stderr);
    const digest_completed = runnerTimingNow(io);
    return .{
        .status = child_result.status,
        .stdout = child_result.stdout,
        .stderr = child_result.stderr,
        .stdout_digest = stdout_digest,
        .stderr_digest = stderr_digest,
        .runner_timing = if (comptime build_options.executor_timing_logs) .{
            .parent_prepare_ns = elapsedNs(runner_start, fork_start),
            .fork_ns = elapsedNs(fork_start, fork_completed),
            .child_setup_ns = elapsedNs(fork_completed, setup_completed),
            .process_io_ns = elapsedNs(setup_completed, streams_completed),
            .wait_ns = elapsedNs(streams_completed, wait_completed),
            .stdio_digest_ns = elapsedNs(digest_start, digest_completed),
            .bind_mounts = options.bind_mounts.len,
            .actiondfs_mounts = options.actiondfs_mounts.len,
            .setup_signaled = setup_signaled,
        } else null,
    };
}

pub const WorkerSpawnOptions = struct {
    chroot_dir: []const u8,
    chroot_cwd: []const u8 = "/workspace",
    bind_mounts: []const BindMount = &.{},
    cgroup_limits: CgroupLimits = .{},
    /// Worker stderr goes to this file (opened by the caller, append mode); the
    /// worker protocol owns stdout.
    stderr_fd: std.posix.fd_t,
    /// Bound on the sandbox setup handshake, not on the worker's lifetime.
    spawn_timeout_ns: u64 = 30 * std.time.ns_per_s,
    cancellation: ?*const std.atomic.Value(bool) = null,
    sandbox_uid: u32 = 65534,
    sandbox_gid: u32 = 65534,
    /// Filled in when the spawn returns `error.ActionExecutableUnavailable`.
    exec_failure: ?*ExecFailure = null,
};

/// A long-lived worker process started by `spawnPersistentWorker`. The caller
/// keeps the worker's chroot alive and swaps the actiondfs tree mounted under
/// it between requests.
pub const WorkerProcess = struct {
    pid: std.os.linux.pid_t,
    stdin_fd: std.posix.fd_t,
    stdout_fd: std.posix.fd_t,
    cgroup: Cgroup,
    waited: bool = false,

    /// Sends one framed WorkRequest and waits for the matching WorkResponse.
    /// `error.WorkerDied` means stdout hit EOF (or stdin broke) before a
    /// response arrived; the caller must retire the worker.
    pub fn request(
        self: *WorkerProcess,
        io: std.Io,
        allocator: std.mem.Allocator,
        request_bytes: []const u8,
        decoder: *persistent_worker.ResponseDecoder,
        timeout_ns: ?u64,
        cancellation: ?*const std.atomic.Value(bool),
    ) !persistent_worker.WorkResponse {
        if (comptime builtin.os.tag != .linux) return error.UnsupportedHost;
        const linux = std.os.linux;
        const control = ExecutionControl{
            .started = if (timeout_ns != null) std.Io.Clock.awake.now(io) else null,
            .timeout_ns = timeout_ns,
            .cancellation = cancellation,
        };

        try self.writeRequest(io, request_bytes, control);

        var read_poll = [_]linux.pollfd{
            .{ .fd = self.stdout_fd, .events = linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR, .revents = 0 },
        };
        var buffer: [64 * 1024]u8 = undefined;
        while (true) {
            const poll_rc = linux.poll(&read_poll, read_poll.len, try control.pollTimeoutMilliseconds(io));
            switch (linux.errno(poll_rc)) {
                .SUCCESS => {
                    if (poll_rc == 0) continue;
                },
                .INTR => continue,
                else => return error.Unexpected,
            }
            const rc = linux.read(self.stdout_fd, buffer[0..].ptr, buffer.len);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR, .AGAIN => continue,
                else => return error.Unexpected,
            }
            const n: usize = @intCast(rc);
            if (n == 0) return error.WorkerDied;
            if (try decoder.feed(allocator, buffer[0..n])) |response| return response;
        }
    }

    fn writeRequest(self: *WorkerProcess, io: std.Io, request_bytes: []const u8, control: ExecutionControl) !void {
        const linux = std.os.linux;
        var offset: usize = 0;
        var write_poll = [_]linux.pollfd{
            .{ .fd = self.stdin_fd, .events = linux.POLL.OUT | linux.POLL.ERR | linux.POLL.HUP, .revents = 0 },
        };
        while (offset < request_bytes.len) {
            const poll_rc = linux.poll(&write_poll, write_poll.len, try control.pollTimeoutMilliseconds(io));
            switch (linux.errno(poll_rc)) {
                .SUCCESS => {
                    if (poll_rc == 0) continue;
                },
                .INTR => continue,
                else => return error.Unexpected,
            }
            if (write_poll[0].revents & (linux.POLL.ERR | linux.POLL.HUP) != 0) return error.WorkerDied;
            const rc = linux.write(self.stdin_fd, request_bytes[offset..].ptr, request_bytes.len - offset);
            switch (linux.errno(rc)) {
                .SUCCESS => offset += rc,
                .INTR, .AGAIN => continue,
                .PIPE => return error.WorkerDied,
                else => return error.Unexpected,
            }
        }
    }

    /// Kills the worker's pid namespace and reaps it, keeping the pipe
    /// descriptors open so a reader thread can observe EOF first.
    pub fn kill(self: *WorkerProcess, io: std.Io, allocator: std.mem.Allocator) void {
        if (comptime builtin.os.tag != .linux) return;
        if (self.waited) return;
        terminateActionProcesses(io, allocator, self.pid, self.cgroup);
        _ = waitForPid(self.pid) catch {};
        self.waited = true;
    }

    /// Reaps a worker that exited on its own; `null` while it is still running.
    pub fn exitStatus(self: *WorkerProcess) !?Status {
        if (comptime builtin.os.tag != .linux) return error.UnsupportedHost;
        if (self.waited) return .unknown;
        const status = try waitForPidNoHang(self.pid);
        if (status != null) self.waited = true;
        return status;
    }

    /// Kills the worker's whole pid namespace and releases its descriptors.
    pub fn terminate(self: *WorkerProcess, io: std.Io, allocator: std.mem.Allocator) void {
        if (comptime builtin.os.tag != .linux) return;
        closeFd(self.stdin_fd);
        closeFd(self.stdout_fd);
        if (!self.waited) {
            terminateActionProcesses(io, allocator, self.pid, self.cgroup);
            _ = waitForPid(self.pid) catch {};
            self.waited = true;
        }
        self.cgroup.deinit(io, allocator);
        self.* = undefined;
    }
};

/// Serves several concurrent requests on one worker process: request ids are
/// allocated here, a reader thread demultiplexes `WorkResponse`s by
/// `request_id`, and writers serialize on the stdin pipe. Proto framing only.
pub const WorkerMultiplexer = struct {
    const Slot = struct {
        done: bool = false,
        failed: bool = false,
        exit_code: i32 = 0,
        output: ?[]u8 = null,
    };

    pub const Response = struct {
        exit_code: i32,
        /// Owned by the caller.
        output: []u8,
    };

    const wait_poll_ms = 2;

    io: std.Io,
    allocator: std.mem.Allocator,
    process: *WorkerProcess,
    mutex: std.Io.Mutex = .init,
    write_mutex: std.Io.Mutex = .init,
    slots: std.AutoHashMapUnmanaged(i32, *Slot) = .empty,
    next_request_id: i32 = 1,
    dead: bool = false,
    reader: ?std.Thread = null,

    pub fn init(io: std.Io, allocator: std.mem.Allocator, process: *WorkerProcess) !*WorkerMultiplexer {
        if (comptime builtin.os.tag != .linux) return error.UnsupportedHost;
        const self = try allocator.create(WorkerMultiplexer);
        errdefer allocator.destroy(self);
        self.* = .{ .io = io, .allocator = allocator, .process = process };
        self.reader = try std.Thread.spawn(.{}, readerMain, .{self});
        return self;
    }

    /// Kills the process, drains the reader thread and frees the multiplexer.
    /// Callers must have no requests in flight.
    pub fn shutdown(self: *WorkerMultiplexer) void {
        self.process.kill(self.io, self.allocator);
        if (self.reader) |thread| thread.join();
        var it = self.slots.valueIterator();
        while (it.next()) |slot| {
            if (slot.*.output) |output| self.allocator.free(output);
            self.allocator.destroy(slot.*);
        }
        self.slots.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn allocateRequestId(self: *WorkerMultiplexer) i32 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const id = self.next_request_id;
        self.next_request_id +%= 1;
        if (self.next_request_id <= 0) self.next_request_id = 1;
        return id;
    }

    /// Sends one framed request carrying `request_id` and waits for its response.
    pub fn request(
        self: *WorkerMultiplexer,
        request_bytes: []const u8,
        request_id: i32,
        timeout_ns: ?u64,
        cancellation: ?*const std.atomic.Value(bool),
    ) !Response {
        if (comptime builtin.os.tag != .linux) return error.UnsupportedHost;
        const io = self.io;
        const control = ExecutionControl{
            .started = if (timeout_ns != null) std.Io.Clock.awake.now(io) else null,
            .timeout_ns = timeout_ns,
            .cancellation = cancellation,
        };

        const slot = try self.allocator.create(Slot);
        slot.* = .{};
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            if (self.dead) {
                self.allocator.destroy(slot);
                return error.WorkerDied;
            }
            try self.slots.put(self.allocator, request_id, slot);
        }
        defer {
            self.mutex.lockUncancelable(io);
            _ = self.slots.remove(request_id);
            self.mutex.unlock(io);
            if (slot.output) |output| self.allocator.free(output);
            self.allocator.destroy(slot);
        }

        {
            self.write_mutex.lockUncancelable(io);
            defer self.write_mutex.unlock(io);
            try self.process.writeRequest(io, request_bytes, control);
        }

        while (true) {
            {
                self.mutex.lockUncancelable(io);
                defer self.mutex.unlock(io);
                if (slot.failed) return error.WorkerDied;
                if (slot.done) {
                    const output = slot.output orelse try self.allocator.alloc(u8, 0);
                    slot.output = null;
                    return .{ .exit_code = slot.exit_code, .output = output };
                }
            }
            try control.check(io);
            try io.sleep(.fromMilliseconds(wait_poll_ms), .awake);
        }
    }

    fn readerMain(self: *WorkerMultiplexer) void {
        self.readLoop() catch {};
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.dead = true;
        var it = self.slots.valueIterator();
        while (it.next()) |slot| {
            if (!slot.*.done) slot.*.failed = true;
        }
    }

    fn readLoop(self: *WorkerMultiplexer) !void {
        const linux = std.os.linux;
        var decoder = persistent_worker.ResponseDecoder.init(.proto);
        defer decoder.deinit(self.allocator);
        var poll_fds = [_]linux.pollfd{
            .{ .fd = self.process.stdout_fd, .events = linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR, .revents = 0 },
        };
        var buffer: [64 * 1024]u8 = undefined;
        while (true) {
            const poll_rc = linux.poll(&poll_fds, poll_fds.len, -1);
            switch (linux.errno(poll_rc)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return error.Unexpected,
            }
            if (poll_fds[0].revents & linux.POLL.NVAL != 0) return error.WorkerDied;
            const rc = linux.read(self.process.stdout_fd, buffer[0..].ptr, buffer.len);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR, .AGAIN => continue,
                else => return error.Unexpected,
            }
            const n: usize = @intCast(rc);
            if (n == 0) return error.WorkerDied;
            var response = try decoder.feed(self.allocator, buffer[0..n]);
            while (response) |value| {
                try self.deliver(value);
                response = try decoder.next(self.allocator);
            }
        }
    }

    fn deliver(self: *WorkerMultiplexer, response: persistent_worker.WorkResponse) !void {
        const output = try self.allocator.dupe(u8, response.output);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const slot = self.slots.get(response.request_id) orelse {
            // The requester gave up (timeout or cancellation) before the answer came.
            self.allocator.free(output);
            return;
        };
        if (slot.output) |previous| self.allocator.free(previous);
        slot.output = output;
        slot.exit_code = response.exit_code;
        slot.done = true;
    }
};

/// Starts `argv` as a persistent worker inside `options.chroot_dir`, with the
/// same namespaces, privilege drop and seccomp filter as a cold action but a
/// slave mount namespace and no actiondfs mount of its own: the caller mounts
/// the first request's input tree at `<chroot>/workspace` before spawning and
/// remounts it per request afterwards.
pub fn spawnPersistentWorker(
    io: std.Io,
    allocator: std.mem.Allocator,
    argv_strings: []const []const u8,
    environment: []const reapi.EnvironmentVariable,
    options: WorkerSpawnOptions,
) !WorkerProcess {
    if (comptime builtin.os.tag != .linux) return error.UnsupportedHost;
    if (argv_strings.len == 0) return error.MissingArgv;
    const linux = std.os.linux;
    const control = ExecutionControl{
        .started = std.Io.Clock.awake.now(io),
        .timeout_ns = options.spawn_timeout_ns,
        .cancellation = options.cancellation,
    };
    try control.check(io);

    var cgroup = try Cgroup.create(io, allocator, options.cgroup_limits);
    errdefer cgroup.deinit(io, allocator);

    const chroot_z = try allocator.dupeZ(u8, options.chroot_dir);
    defer allocator.free(chroot_z);
    const cwd_z = try allocator.dupeZ(u8, options.chroot_cwd);
    defer allocator.free(cwd_z);
    const command: reapi.Command = .{
        .arguments = argv_strings,
        .environment_variables = environment,
    };
    var exec_candidates: std.ArrayListUnmanaged([:0]u8) = .empty;
    defer {
        for (exec_candidates.items) |candidate| allocator.free(candidate);
        exec_candidates.deinit(allocator);
    }
    try appendExecCandidates(allocator, command, &exec_candidates);

    const argv = try allocator.allocSentinel(?[*:0]const u8, argv_strings.len, null);
    defer allocator.free(argv);
    var owned_argv: std.ArrayListUnmanaged([:0]u8) = .empty;
    defer {
        for (owned_argv.items) |arg| allocator.free(arg);
        owned_argv.deinit(allocator);
    }
    for (argv_strings, 0..) |arg, i| {
        const value = try allocator.dupeZ(u8, arg);
        try owned_argv.append(allocator, value);
        argv[i] = value.ptr;
    }
    const envp = try allocator.allocSentinel(?[*:0]const u8, environment.len, null);
    defer allocator.free(envp);
    var owned_envp: std.ArrayListUnmanaged([:0]u8) = .empty;
    defer {
        for (owned_envp.items) |env| allocator.free(env);
        owned_envp.deinit(allocator);
    }
    for (environment, 0..) |variable, i| {
        const value = try std.fmt.allocPrintSentinel(allocator, "{s}={s}", .{ variable.name, variable.value }, 0);
        try owned_envp.append(allocator, value);
        envp[i] = value.ptr;
    }

    var stdin_pipe = try OwnedPipe.init();
    defer stdin_pipe.deinit();
    var stdout_pipe = try OwnedPipe.init();
    defer stdout_pipe.deinit();
    var setup_pipe = try OwnedPipe.init();
    defer setup_pipe.deinit();

    try control.check(io);
    const pid = try forkAction(.{
        .stdin_pipe = stdin_pipe.borrow(),
        .stdout_pipe = stdout_pipe.borrow(),
        // The child dup2s index 1 onto stderr and closes both; -1 is ignored.
        .stderr_pipe = .{ -1, options.stderr_fd },
        .setup_pipe = setup_pipe.borrow(),
        .chroot_dir = chroot_z,
        .cwd = cwd_z,
        .exec_candidates = exec_candidates.items,
        .argv = argv.ptr,
        .envp = envp.ptr,
        .bind_mounts = options.bind_mounts,
        .actiondfs_mounts = &.{},
        .cgroup_procs_path = if (cgroup.procs_path) |path| path.ptr else null,
        .sandbox_uid = options.sandbox_uid,
        .sandbox_gid = options.sandbox_gid,
        .mount_propagation = .slave,
    });
    errdefer {
        terminateActionProcesses(io, allocator, pid, cgroup);
        _ = waitForPid(pid) catch {};
    }

    stdin_pipe.close(0);
    stdout_pipe.close(1);
    setup_pipe.close(1);
    var setup_buffer: [setup_signal_max]u8 = undefined;
    const setup_signal = try readSetupSignal(io, setup_pipe.endpoint(0), control, &setup_buffer);
    setup_pipe.close(0);
    try checkSetupSignal(setup_signal, options.exec_failure, argv_strings[0], exec_candidates.items);

    // Our pipe ends are non-blocking so request writes and response reads can
    // honor deadlines and cancellation; the worker's ends stay blocking.
    const nonblock: usize = @as(u32, @bitCast(linux.O{ .NONBLOCK = true }));
    for ([_]std.posix.fd_t{ stdin_pipe.endpoint(1), stdout_pipe.endpoint(0) }) |fd| {
        const flags = linux.fcntl(fd, linux.F.GETFL, 0);
        if (linux.errno(flags) != .SUCCESS) return error.Unexpected;
        if (linux.errno(linux.fcntl(fd, linux.F.SETFL, flags | nonblock)) != .SUCCESS) return error.Unexpected;
    }

    return .{
        .pid = pid,
        .stdin_fd = stdin_pipe.release(1),
        .stdout_fd = stdout_pipe.release(0),
        .cgroup = cgroup,
    };
}

const ForkAction = struct {
    stdin_pipe: [2]std.posix.fd_t,
    stdout_pipe: [2]std.posix.fd_t,
    stderr_pipe: [2]std.posix.fd_t,
    setup_pipe: [2]std.posix.fd_t,
    chroot_dir: [:0]const u8,
    cwd: [:0]const u8,
    exec_candidates: []const [:0]u8,
    argv: [*:null]const ?[*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
    bind_mounts: []const BindMount,
    actiondfs_mounts: []const ActiondfsMount,
    cgroup_procs_path: ?[*:0]const u8,
    sandbox_uid: u32,
    sandbox_gid: u32,
    mount_propagation: MountPropagation = .private,
};

/// How the child's mount namespace relates to the guest's. Cold actions are
/// fully private. Persistent workers are slaves: mounts the guest makes under
/// the worker root (the per-request actiondfs tree) propagate in, nothing
/// propagates out.
pub const MountPropagation = enum {
    private,
    slave,

    fn flags(self: MountPropagation) u32 {
        const linux = std.os.linux;
        return switch (self) {
            .private => linux.MS.PRIVATE | linux.MS.REC,
            .slave => linux.MS.SLAVE | linux.MS.REC,
        };
    }
};

const child_setup_fd: std.posix.fd_t = 3;

fn forkAction(action: ForkAction) !std.os.linux.pid_t {
    const linux = std.os.linux;
    const rc = linux.clone2(actionCloneFlags(), 0);
    switch (std.os.linux.errno(rc)) {
        .SUCCESS => {},
        .AGAIN, .NOMEM => return error.SystemResources,
        else => return error.Unexpected,
    }
    const pid: std.os.linux.pid_t = @intCast(rc);
    if (pid != 0) return pid;

    childDup2(action.stdin_pipe[0], std.posix.STDIN_FILENO);
    childDup2(action.stdout_pipe[1], std.posix.STDOUT_FILENO);
    childDup2(action.stderr_pipe[1], std.posix.STDERR_FILENO);
    childClose(action.stdin_pipe[0]);
    childClose(action.stdin_pipe[1]);
    childClose(action.stdout_pipe[0]);
    childClose(action.stdout_pipe[1]);
    childClose(action.stderr_pipe[0]);
    childClose(action.stderr_pipe[1]);
    childClose(action.setup_pipe[0]);
    if (action.setup_pipe[1] != child_setup_fd) {
        childDup2(action.setup_pipe[1], child_setup_fd);
        childClose(action.setup_pipe[1]);
    }
    childSyscallName(linux.fcntl(child_setup_fd, linux.F.SETFD, linux.FD_CLOEXEC), "fcntl_setup_cloexec");

    childSyscallName(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0), "prctl_no_new_privs");
    childCloseExtraFdsFrom(child_setup_fd + 1);
    childEnterSandboxProcess();
    if (action.cgroup_procs_path) |path| childWriteFile(path, "0\n");
    childBringUpLoopback();
    childSyscallName(linux.mount(null, "/", null, action.mount_propagation.flags(), 0), "mount_propagation");
    for (action.actiondfs_mounts) |mount| switch (mount) {
        .strict => |strict| childMountActiondfsStrict(strict),
        .overlay => |overlay| childMountActiondfsOverlay(overlay),
    };
    for (action.bind_mounts) |mount| childBindMount(mount);
    childSyscallName(linux.chroot(action.chroot_dir.ptr), "chroot");
    childSyscallName(linux.chdir("/"), "chdir_root");
    childSyscallName(linux.mount("proc", "/proc", "proc", linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC, 0), "mount_proc");
    const shared_memory_mount_data: [:0]const u8 = "mode=1777,size=64m";
    childSyscallName(linux.mount(
        "tmpfs",
        "/dev/shm",
        "tmpfs",
        linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC,
        @intFromPtr(shared_memory_mount_data.ptr),
    ), "mount_shm");
    childSyscallName(linux.mount(
        "sysfs",
        "/sys",
        "sysfs",
        linux.MS.RDONLY | linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC,
        0,
    ), "mount_sys");
    childDropPrivileges(action.sandbox_uid, action.sandbox_gid);
    childSyscallName(linux.chdir(action.cwd.ptr), "chdir");
    childInstallSocketFilter();
    childRestoreSigpipeDefault();
    childWriteSetupComplete();
    // Like execvp: ENOENT/ENOTDIR move on to the next PATH entry, EACCES is
    // remembered, anything else (ENOEXEC, ...) stops and is reported. When
    // the search runs out, the first candidate that exists is reported: with
    // EACCES, or with ENOENT, which for an existing file means its
    // interpreter is missing.
    var exec_errno: std.posix.E = .NOENT;
    var found: ?u16 = null;
    var found_errno: std.posix.E = .NOENT;
    var cause: ExecFailure.Cause = .executable;
    var header: [4096]u8 = undefined;
    var interpreter: []const u8 = "";
    for (action.exec_candidates, 0..) |candidate, index| {
        const execve_rc = linux.execve(candidate.ptr, action.argv, action.envp);
        exec_errno = std.os.linux.errno(execve_rc);
        switch (exec_errno) {
            .NOENT => {
                if (found == null and linux.errno(linux.access(candidate.ptr, linux.F_OK)) == .SUCCESS) {
                    found = @intCast(@min(index, no_exec_candidate - 1));
                    found_errno = .NOENT;
                    const missing = classifyMissingInterpreter(childReadHeader(candidate.ptr, &header));
                    cause = missing.cause;
                    interpreter = missing.path;
                }
            },
            .NOTDIR => {},
            .ACCES => if (found == null) {
                found = @intCast(@min(index, no_exec_candidate - 1));
                found_errno = .ACCES;
            },
            else => {
                found = @intCast(@min(index, no_exec_candidate - 1));
                cause = .executable;
                interpreter = "";
                break;
            },
        }
    } else {
        if (found != null) exec_errno = found_errno;
    }
    childWriteLiteral("actiond child setup failed: execve ");
    childWriteBytes(@tagName(exec_errno));
    childWriteLiteral("\n");
    var frame_buffer: [exec_failure_frame_max]u8 = undefined;
    childWriteSetupBytes(encodeExecFailedFrame(&frame_buffer, .{
        .errno = @intFromEnum(exec_errno),
        .cause = cause,
        .candidate = found,
        .interpreter = interpreter,
    }));
    linux.exit(127);
}

/// Reads up to `buffer.len` bytes from the start of `path`; empty when the
/// file cannot be opened or read (for example execute-only permissions).
fn childReadHeader(path: [*:0]const u8, buffer: []u8) []const u8 {
    const linux = std.os.linux;
    const fd_rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NONBLOCK = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return buffer[0..0];
    const fd: std.posix.fd_t = @intCast(fd_rc);
    defer childClose(fd);
    var len: usize = 0;
    while (len < buffer.len) {
        const rc = linux.read(fd, buffer[len..].ptr, buffer.len - len);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                len += rc;
            },
            .INTR => continue,
            else => break,
        }
    }
    return buffer[0..len];
}

fn childEnterSandboxProcess() void {
    const linux = std.os.linux;
    const rc = linux.fork();
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        else => {
            childWriteLiteral("actiond child setup failed: fork_sandbox\n");
            linux.exit(127);
        },
    }

    const pid: linux.pid_t = @intCast(rc);
    if (pid == 0) return;

    childClose(child_setup_fd);
    childWaitForProcess(pid);
}

fn childWaitForProcess(pid: std.os.linux.pid_t) noreturn {
    const linux = std.os.linux;
    var raw_status: u32 = 0;
    while (true) {
        const wait_rc = linux.waitpid(-1, &raw_status, 0);
        switch (std.os.linux.errno(wait_rc)) {
            .SUCCESS => {
                if (@as(linux.pid_t, @intCast(wait_rc)) == pid) break;
            },
            .INTR => continue,
            else => {
                childWriteLiteral("actiond child setup failed: waitpid_sandbox\n");
                linux.exit(127);
            },
        }
    }

    if (linux.W.IFEXITED(raw_status)) {
        linux.exit(linux.W.EXITSTATUS(raw_status));
    }
    if (linux.W.IFSIGNALED(raw_status)) {
        linux.exit(@intCast(128 + @intFromEnum(linux.W.TERMSIG(raw_status))));
    }
    linux.exit(127);
}

fn childMountActiondfsStrict(mount: ActiondfsStrictMount) void {
    const linux = std.os.linux;
    childSyscallName(linux.mount(
        mount.fstype.ptr,
        mount.target.ptr,
        mount.fstype.ptr,
        linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOATIME,
        @intFromPtr(mount.actiondfs_data.ptr),
    ), "mount_actiondfs_strict");
}

fn childMountActiondfsOverlay(mount: ActiondfsOverlayMount) void {
    const linux = std.os.linux;
    childSyscallName(linux.mount(
        mount.fstype.ptr,
        mount.lower_target.ptr,
        mount.fstype.ptr,
        linux.MS.RDONLY | linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOATIME,
        @intFromPtr(mount.actiondfs_data.ptr),
    ), "mount_actiondfs");
    childSyscallName(linux.mount(
        "overlay",
        mount.overlay_target.ptr,
        "overlay",
        linux.MS.NOSUID | linux.MS.NODEV,
        @intFromPtr(mount.overlay_data.ptr),
    ), "mount_overlay");
}

fn childBringUpLoopback() void {
    const linux = std.os.linux;
    const socket_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    childSyscallName(socket_rc, "socket_loopback");
    const fd: std.posix.fd_t = @intCast(socket_rc);
    defer childClose(fd);

    var ifr: linux.ifreq = std.mem.zeroes(linux.ifreq);
    @memcpy(ifr.ifrn.name[0.."lo".len], "lo");
    childSyscallName(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&ifr)), "ioctl_get_loopback");
    ifr.ifru.flags.UP = true;
    childSyscallName(linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&ifr)), "ioctl_set_loopback");
}

fn childBindMount(mount: BindMount) void {
    const linux = std.os.linux;
    childSyscallName(linux.mount(mount.source.ptr, mount.target.ptr, null, linux.MS.BIND, 0), "mount_bind");
    if (!mount.read_only) return;
    childSyscallName(linux.mount(
        null,
        mount.target.ptr,
        null,
        linux.MS.BIND | linux.MS.REMOUNT | linux.MS.RDONLY | linux.MS.NOSUID | linux.MS.NODEV,
        0,
    ), "mount_bind_ro");
}

const linux_capability_version_3: u32 = 0x20080522;

fn childDropPrivileges(uid: u32, gid: u32) void {
    const linux = std.os.linux;
    var empty_groups = [_]linux.gid_t{0};
    childSyscallName(linux.setgroups(0, &empty_groups), "setgroups");
    childSyscallName(linux.setresgid(@intCast(gid), @intCast(gid), @intCast(gid)), "setresgid");
    childSyscallName(linux.setresuid(@intCast(uid), @intCast(uid), @intCast(uid)), "setresuid");

    var header = linux.cap_user_header_t{
        .version = linux_capability_version_3,
        .pid = 0,
    };
    const data = [_]linux.cap_user_data_t{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    childSyscallName(linux.capset(&header, &data[0]), "capset");
}

fn childInstallSocketFilter() void {
    const linux = std.os.linux;
    const instructions = actionSeccompFilterInstructions();
    const program = SeccompFilterProgram{
        .length = instructions.len,
        .instructions = &instructions,
    };
    childSyscallName(linux.prctl(
        @intFromEnum(linux.PR.SET_SECCOMP),
        linux.SECCOMP.MODE.FILTER,
        @intFromPtr(&program),
        0,
        0,
    ), "prctl_seccomp_socket_filter");
}

fn actionAuditArchitecture() u32 {
    return switch (builtin.cpu.arch) {
        .aarch64 => audit_arch_aarch64,
        .x86_64 => audit_arch_x86_64,
        else => @compileError("action socket filter requires an audit architecture"),
    };
}

fn actionSeccompFilterInstructions() [23]SeccompFilterInstruction {
    const linux = std.os.linux;
    return .{
        .{ .code = classic_bpf_load_absolute_word, .jump_true = 0, .jump_false = 0, .data = 4 },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 0, .jump_false = 19, .data = actionAuditArchitecture() },
        .{ .code = classic_bpf_load_absolute_word, .jump_true = 0, .jump_false = 0, .data = 0 },
        .{ .code = classic_bpf_bitwise_and_constant, .jump_true = 0, .jump_false = 0, .data = ~x86_x32_syscall_bit },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 6, .jump_false = 0, .data = @intFromEnum(linux.SYS.socket) },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 14, .jump_false = 0, .data = @intFromEnum(linux.SYS.io_uring_setup) },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 13, .jump_false = 0, .data = @intFromEnum(linux.SYS.seccomp) },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 12, .jump_false = 0, .data = @intFromEnum(linux.SYS.bpf) },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 4, .jump_false = 0, .data = @intFromEnum(linux.SYS.prctl) },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 5, .jump_false = 0, .data = @intFromEnum(linux.SYS.setsockopt) },
        .{ .code = classic_bpf_return_constant, .jump_true = 0, .jump_false = 0, .data = linux.SECCOMP.RET.ALLOW },
        .{ .code = classic_bpf_load_absolute_word, .jump_true = 0, .jump_false = 0, .data = 16 },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 7, .jump_false = 9, .data = linux.AF.VSOCK },
        .{ .code = classic_bpf_load_absolute_word, .jump_true = 0, .jump_false = 0, .data = 16 },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 5, .jump_false = 7, .data = @intCast(@intFromEnum(linux.PR.SET_SECCOMP)) },
        .{ .code = classic_bpf_load_absolute_word, .jump_true = 0, .jump_false = 0, .data = 24 },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 0, .jump_false = 5, .data = linux.SOL.SOCKET },
        .{ .code = classic_bpf_load_absolute_word, .jump_true = 0, .jump_false = 0, .data = 32 },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 1, .jump_false = 0, .data = linux.SO.ATTACH_FILTER },
        .{ .code = classic_bpf_jump_equal_constant, .jump_true = 0, .jump_false = 2, .data = linux.SO.ATTACH_REUSEPORT_CBPF },
        .{ .code = classic_bpf_return_constant, .jump_true = 0, .jump_false = 0, .data = @as(u32, linux.SECCOMP.RET.ERRNO) | @as(u32, @intFromEnum(std.posix.E.PERM)) },
        .{ .code = classic_bpf_return_constant, .jump_true = 0, .jump_false = 0, .data = linux.SECCOMP.RET.KILL_PROCESS },
        .{ .code = classic_bpf_return_constant, .jump_true = 0, .jump_false = 0, .data = linux.SECCOMP.RET.ALLOW },
    };
}

fn childDup2(old: std.posix.fd_t, new: std.posix.fd_t) void {
    childSyscallName(std.os.linux.dup2(old, new), "dup2");
}

fn childClose(fd: std.posix.fd_t) void {
    while (true) switch (std.os.linux.errno(std.os.linux.close(fd))) {
        .SUCCESS => return,
        .INTR => continue,
        else => return,
    };
}

fn childCloseExtraFdsFrom(first_fd: std.posix.fd_t) void {
    const linux = std.os.linux;
    const rc = linux.close_range(@intCast(first_fd), std.math.maxInt(std.posix.fd_t), .{
        .UNSHARE = true,
        .CLOEXEC = false,
    });
    switch (linux.errno(rc)) {
        .SUCCESS => return,
        .NOSYS, .INVAL, .PERM => childCloseExtraFdsIndividually(first_fd),
        else => childSyscallName(rc, "close_range"),
    }
}

fn childCloseExtraFdsIndividually(first_fd: std.posix.fd_t) void {
    const linux = std.os.linux;
    const directory_rc = linux.open("/proc/self/fd", .{
        .ACCMODE = .RDONLY,
        .DIRECTORY = true,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    }, 0);
    childSyscallName(directory_rc, "open_proc_fd");
    const directory_fd: std.posix.fd_t = @intCast(directory_rc);
    defer childClose(directory_fd);

    var buffer: [4096]u8 = undefined;
    while (true) {
        const read_rc = linux.getdents64(directory_fd, &buffer, buffer.len);
        switch (linux.errno(read_rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => childSyscallName(read_rc, "getdents_proc_fd"),
        }
        const bytes_read: usize = @intCast(read_rc);
        if (bytes_read == 0) return;

        var offset: usize = 0;
        while (offset < bytes_read) {
            const name_offset = @offsetOf(linux.dirent64, "name");
            if (bytes_read - offset <= name_offset) childInvalidProcFdEntry();
            const entry: *align(1) const linux.dirent64 = @ptrCast(&buffer[offset]);
            const record_length: usize = entry.reclen;
            if (record_length <= name_offset or record_length > bytes_read - offset)
                childInvalidProcFdEntry();
            const padded_name = buffer[offset + name_offset .. offset + record_length];
            const name_length = std.mem.indexOfScalar(u8, padded_name, 0) orelse
                childInvalidProcFdEntry();
            const fd = (childProcFdNumber(padded_name[0..name_length]) catch
                childInvalidProcFdEntry()) orelse {
                offset += record_length;
                continue;
            };
            offset += record_length;
            if (fd < first_fd or fd == directory_fd) continue;

            while (true) {
                const close_rc = linux.close(fd);
                switch (linux.errno(close_rc)) {
                    .SUCCESS, .BADF => break,
                    .INTR => continue,
                    else => childSyscallName(close_rc, "close_extra_fd"),
                }
            }
        }
    }
}

fn childProcFdNumber(name: []const u8) !?std.posix.fd_t {
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return null;
    if (name.len == 0) return error.InvalidProcFdEntry;
    for (name) |digit| {
        if (digit < '0' or digit > '9') return error.InvalidProcFdEntry;
    }
    return std.fmt.parseInt(std.posix.fd_t, name, 10) catch error.InvalidProcFdEntry;
}

fn childInvalidProcFdEntry() noreturn {
    childWriteLiteral("actiond child setup failed: invalid_proc_fd_entry\n");
    std.os.linux.exit(127);
}

fn childWriteSetupComplete() void {
    childWriteSetupFrame(child_setup_ready_tag, 0);
}

fn childWriteSetupFrame(tag: u8, value: u32) void {
    var frame: [child_setup_frame_length]u8 = undefined;
    frame[0] = tag;
    std.mem.writeInt(u32, frame[1..child_setup_frame_length], value, .little);
    childWriteSetupBytes(&frame);
}

fn childWriteSetupBytes(frame: []const u8) void {
    const linux = std.os.linux;
    var offset: usize = 0;
    while (offset < frame.len) {
        const rc = linux.write(child_setup_fd, frame[offset..].ptr, frame.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) linux.exit(127);
                offset += rc;
            },
            .INTR => continue,
            else => childSyscallName(rc, "write_setup_frame"),
        }
    }
}

fn childRestoreSigpipeDefault() void {
    const action = defaultSigpipeAction();
    childSyscallName(std.os.linux.sigaction(.PIPE, &action, null), "sigaction_sigpipe_default");
}

fn defaultSigpipeAction() std.os.linux.Sigaction {
    return .{
        .handler = .{ .handler = std.os.linux.SIG.DFL },
        .mask = std.os.linux.sigemptyset(),
        .flags = 0,
    };
}

fn childWriteFile(path: [*:0]const u8, bytes: []const u8) void {
    const linux = std.os.linux;
    const fd_rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    childSyscallName(fd_rc, "open_cgroup");
    const fd: std.posix.fd_t = @intCast(fd_rc);
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = linux.write(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => {
                const n: usize = @intCast(rc);
                if (n == 0) linux.exit(127);
                offset += n;
            },
            .INTR => continue,
            else => linux.exit(127),
        }
    }
    childClose(fd);
}

fn childSyscallName(rc: usize, comptime name: []const u8) void {
    if (std.os.linux.errno(rc) == .SUCCESS) return;
    childWriteLiteral("actiond child setup failed: " ++ name ++ "\n");
    std.os.linux.exit(127);
}

fn childWriteLiteral(comptime bytes: []const u8) void {
    _ = std.os.linux.write(std.posix.STDERR_FILENO, bytes.ptr, bytes.len);
}

fn childWriteBytes(bytes: []const u8) void {
    _ = std.os.linux.write(std.posix.STDERR_FILENO, bytes.ptr, bytes.len);
}

fn linuxPipe() ![2]std.posix.fd_t {
    var fds: [2]std.posix.fd_t = undefined;
    switch (std.os.linux.errno(std.os.linux.pipe2(&fds, .{ .CLOEXEC = true }))) {
        .SUCCESS => return fds,
        .NFILE, .MFILE => return error.SystemResources,
        else => return error.Unexpected,
    }
}

const OwnedPipe = struct {
    fds: [2]?std.posix.fd_t,

    fn init() !OwnedPipe {
        const fds = try linuxPipe();
        return .{ .fds = .{ fds[0], fds[1] } };
    }

    fn borrow(self: *const OwnedPipe) [2]std.posix.fd_t {
        return .{ self.endpoint(0), self.endpoint(1) };
    }

    fn endpoint(self: *const OwnedPipe, comptime index: usize) std.posix.fd_t {
        return self.fds[index].?;
    }

    fn release(self: *OwnedPipe, comptime index: usize) std.posix.fd_t {
        const fd = self.fds[index].?;
        self.fds[index] = null;
        return fd;
    }

    fn close(self: *OwnedPipe, comptime index: usize) void {
        if (self.fds[index]) |fd| {
            self.fds[index] = null;
            closeFd(fd);
        }
    }

    fn deinit(self: *OwnedPipe) void {
        self.close(0);
        self.close(1);
    }
};

fn closeFd(fd: std.posix.fd_t) void {
    while (true) switch (std.os.linux.errno(std.os.linux.close(fd))) {
        .SUCCESS => return,
        .INTR => continue,
        else => return,
    };
}

fn terminateChild(
    io: std.Io,
    allocator: std.mem.Allocator,
    pid: std.os.linux.pid_t,
    cgroup: Cgroup,
) void {
    terminateActionProcesses(io, allocator, pid, cgroup);
    _ = waitForPid(pid) catch {};
}

fn terminateActionProcesses(
    io: std.Io,
    allocator: std.mem.Allocator,
    pid: std.os.linux.pid_t,
    cgroup: Cgroup,
) void {
    const linux = std.os.linux;
    const rc = linux.kill(pid, .KILL);
    if (linux.errno(rc) == .SUCCESS) {
        std.log.info("terminated action namespace init pid={d}", .{pid});
    }
    cgroup.kill(io, allocator);
}

const ChildResult = struct {
    stdout: []u8,
    stderr: []u8,
    status: Status,
    streams_completed: std.Io.Timestamp,
    wait_completed: std.Io.Timestamp,
};

fn collectChildResult(
    io: std.Io,
    allocator: std.mem.Allocator,
    stdout_fd: std.posix.fd_t,
    stderr_fd: std.posix.fd_t,
    pid: std.os.linux.pid_t,
    cgroup: Cgroup,
    execution_control: ExecutionControl,
    child_waited: *bool,
) !ChildResult {
    var stdout: std.ArrayListUnmanaged(u8) = .empty;
    errdefer stdout.deinit(allocator);
    var stderr: std.ArrayListUnmanaged(u8) = .empty;
    errdefer stderr.deinit(allocator);

    var poll_fds = [_]std.os.linux.pollfd{
        .{ .fd = stdout_fd, .events = std.os.linux.POLL.IN | std.os.linux.POLL.HUP | std.os.linux.POLL.ERR, .revents = 0 },
        .{ .fd = stderr_fd, .events = std.os.linux.POLL.IN | std.os.linux.POLL.HUP | std.os.linux.POLL.ERR, .revents = 0 },
    };
    defer for (&poll_fds) |*poll_fd| {
        if (poll_fd.fd >= 0) closeFd(poll_fd.fd);
    };
    var open_count: usize = 2;
    var status: ?Status = null;
    var waited_while_streams_open = false;

    while (open_count != 0) {
        try execution_control.check(io);
        if (status == null) {
            if (try waitForPidNoHang(pid)) |value| {
                status = value;
                child_waited.* = true;
                waited_while_streams_open = true;
                cgroup.kill(io, allocator);
            }
        }

        const rc = std.os.linux.poll(&poll_fds, poll_fds.len, try execution_control.pollTimeoutMilliseconds(io));
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.Unexpected,
        }

        if (poll_fds[0].fd >= 0 and poll_fds[0].revents != 0) {
            if (try readPipeChunk(allocator, poll_fds[0].fd, &stdout)) {
                closeFd(poll_fds[0].fd);
                poll_fds[0].fd = -1;
                open_count -= 1;
            }
        }
        if (poll_fds[1].fd >= 0 and poll_fds[1].revents != 0) {
            if (try readPipeChunk(allocator, poll_fds[1].fd, &stderr)) {
                closeFd(poll_fds[1].fd);
                poll_fds[1].fd = -1;
                open_count -= 1;
            }
        }

        if (status == null) {
            if (try waitForPidNoHang(pid)) |value| {
                status = value;
                child_waited.* = true;
                waited_while_streams_open = true;
                cgroup.kill(io, allocator);
            }
        }
    }

    const streams_completed = runnerTimingNow(io);
    const final_status = status orelse final_status: {
        const value = try waitForPidControlled(io, pid, execution_control);
        child_waited.* = true;
        break :final_status value;
    };
    const wait_completed = if (waited_while_streams_open)
        streams_completed
    else
        runnerTimingNow(io);

    const owned_stdout = try stdout.toOwnedSlice(allocator);
    errdefer allocator.free(owned_stdout);
    const owned_stderr = try stderr.toOwnedSlice(allocator);

    return .{
        .stdout = owned_stdout,
        .stderr = owned_stderr,
        .status = final_status,
        .streams_completed = streams_completed,
        .wait_completed = wait_completed,
    };
}

/// `error.SandboxSetupFailed` when setup failed before exec;
/// `error.ActionExecutableUnavailable`, with `exec_failure` filled in, when
/// setup completed but the program could not be exec'd.
fn checkSetupSignal(
    signal: SetupSignal,
    exec_failure: ?*ExecFailure,
    argv0: []const u8,
    exec_candidates: []const [:0]u8,
) error{ SandboxSetupFailed, ActionExecutableUnavailable }!void {
    switch (signal) {
        .ready => {},
        .setup_failed => return error.SandboxSetupFailed,
        .exec_failed => |frame| {
            recordExecFailure(exec_failure, frame, argv0, exec_candidates);
            return error.ActionExecutableUnavailable;
        },
    }
}

/// Reads the setup pipe until EOF: the child closes it by exec'ing (CLOEXEC)
/// or by exiting. `buffer` backs the returned exec-failure interpreter path.
fn readSetupSignal(
    io: std.Io,
    fd: std.posix.fd_t,
    execution_control: ExecutionControl,
    buffer: *[setup_signal_max]u8,
) !SetupSignal {
    var length: usize = 0;
    var poll_fds = [_]std.os.linux.pollfd{
        .{ .fd = fd, .events = std.os.linux.POLL.IN | std.os.linux.POLL.HUP | std.os.linux.POLL.ERR, .revents = 0 },
    };
    while (true) {
        try execution_control.check(io);
        const poll_rc = std.os.linux.poll(&poll_fds, poll_fds.len, try execution_control.pollTimeoutMilliseconds(io));
        switch (std.os.linux.errno(poll_rc)) {
            .SUCCESS => {
                if (poll_rc == 0) continue;
            },
            .INTR => continue,
            else => return error.Unexpected,
        }
        // A full buffer means the child wrote more than it ever should.
        if (length == buffer.len) return .setup_failed;
        const rc = std.os.linux.read(fd, buffer[length..].ptr, buffer.len - length);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return parseSetupSignal(buffer[0..length]);
                length += rc;
            },
            .INTR => continue,
            else => return error.Unexpected,
        }
    }
}

fn readPipeChunk(
    allocator: std.mem.Allocator,
    fd: std.posix.fd_t,
    out: *std.ArrayListUnmanaged(u8),
) !bool {
    var buffer: [16 * 1024]u8 = undefined;
    const rc = std.os.linux.read(fd, buffer[0..].ptr, buffer.len);
    switch (std.os.linux.errno(rc)) {
        .SUCCESS => {
            const n: usize = @intCast(rc);
            if (n == 0) return true;
            if (out.items.len + n > max_stream_bytes) return error.StreamTooLong;
            try out.appendSlice(allocator, buffer[0..n]);
            return false;
        },
        .INTR => return false,
        else => return error.Unexpected,
    }
}

fn elapsedNs(start: std.Io.Timestamp, end: std.Io.Timestamp) i96 {
    return start.durationTo(end).nanoseconds;
}

fn waitForPid(pid: std.os.linux.pid_t) !Status {
    var raw_status: u32 = 0;
    while (true) {
        const rc = std.os.linux.waitpid(pid, &raw_status, 0);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => break,
            .INTR => continue,
            else => return error.Unexpected,
        }
    }

    return statusFromRawWait(raw_status);
}

fn waitForPidControlled(io: std.Io, pid: std.os.linux.pid_t, execution_control: ExecutionControl) !Status {
    if (!execution_control.bounded()) return waitForPid(pid);

    var poll_fds = [_]std.os.linux.pollfd{
        .{ .fd = -1, .events = 0, .revents = 0 },
    };
    while (true) {
        try execution_control.check(io);
        if (try waitForPidNoHang(pid)) |status| return status;
        const timeout_ms = @min(try execution_control.pollTimeoutMilliseconds(io), child_exit_poll_timeout_ms);
        const rc = std.os.linux.poll(&poll_fds, 0, timeout_ms);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS, .INTR => {},
            else => return error.Unexpected,
        }
    }
}

fn waitForPidNoHang(pid: std.os.linux.pid_t) !?Status {
    var raw_status: u32 = 0;
    while (true) {
        const rc = std.os.linux.waitpid(pid, &raw_status, std.os.linux.W.NOHANG);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return null;
                break;
            },
            .INTR => continue,
            else => return error.Unexpected,
        }
    }

    return statusFromRawWait(raw_status);
}

fn statusFromRawWait(raw_status: u32) Status {
    if (std.os.linux.W.IFEXITED(raw_status)) {
        return .{ .exited = std.os.linux.W.EXITSTATUS(raw_status) };
    }
    if (std.os.linux.W.IFSIGNALED(raw_status)) {
        return .{ .signaled = @intCast(@intFromEnum(std.os.linux.W.TERMSIG(raw_status))) };
    }
    if (std.os.linux.W.IFSTOPPED(raw_status)) return .stopped;
    return .unknown;
}

fn appendExecCandidates(
    allocator: std.mem.Allocator,
    command: reapi.Command,
    candidates: *std.ArrayListUnmanaged([:0]u8),
) !void {
    const argv0 = command.arguments[0];
    if (std.mem.indexOfScalar(u8, argv0, '/') != null) {
        try candidates.append(allocator, try allocator.dupeZ(u8, argv0));
        return;
    }

    const path_value = commandPath(command) orelse "/usr/local/bin:/usr/bin:/bin";
    var parts = std.mem.splitScalar(u8, path_value, ':');
    while (parts.next()) |part| {
        const candidate = if (part.len == 0)
            try allocator.dupeZ(u8, argv0)
        else
            try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ part, argv0 }, 0);
        errdefer allocator.free(candidate);
        try candidates.append(allocator, candidate);
    }
}

fn commandPath(command: reapi.Command) ?[]const u8 {
    for (command.environment_variables) |variable| {
        if (std.mem.eql(u8, variable.name, "PATH")) return variable.value;
    }
    return null;
}

fn evaluateActionSeccompFilterForTest(
    architecture: u32,
    syscall_number: u32,
    arguments: [6]u64,
) !u32 {
    const instructions = actionSeccompFilterInstructions();
    var accumulator: u32 = 0;
    var index: usize = 0;
    while (index < instructions.len) {
        const instruction = instructions[index];
        switch (instruction.code) {
            classic_bpf_load_absolute_word => {
                accumulator = switch (instruction.data) {
                    0 => syscall_number,
                    4 => architecture,
                    16, 24, 32, 40, 48, 56 => @truncate(arguments[(instruction.data - 16) / 8]),
                    else => return error.InvalidSeccompFilterInstruction,
                };
                index += 1;
            },
            classic_bpf_bitwise_and_constant => {
                accumulator &= instruction.data;
                index += 1;
            },
            classic_bpf_jump_equal_constant => {
                index += 1 + @as(usize, if (accumulator == instruction.data)
                    instruction.jump_true
                else
                    instruction.jump_false);
            },
            classic_bpf_return_constant => return instruction.data,
            else => return error.InvalidSeccompFilterInstruction,
        }
    }
    return error.InvalidSeccompFilterJump;
}

test "Outcome owns all REAPI output symlink paths and targets" {
    const allocator = std.testing.allocator;
    var outcome: Outcome = .{
        .status = .{ .exited = 0 },
        .stdout = &.{},
        .stderr = &.{},
    };
    defer outcome.deinit(allocator);

    outcome.output_symlinks = try allocator.alloc(Outcome.OutputSymlink, 1);
    outcome.output_symlinks[0] = .{ .path = &.{}, .target = &.{} };
    outcome.output_symlinks[0].path = try allocator.dupe(u8, "out/link");
    outcome.output_symlinks[0].target = try allocator.dupe(u8, "../target");

    outcome.output_file_symlinks = try allocator.alloc(Outcome.OutputSymlink, 1);
    outcome.output_file_symlinks[0] = .{ .path = &.{}, .target = &.{} };
    outcome.output_file_symlinks[0].path = try allocator.dupe(u8, "out/file-link");
    outcome.output_file_symlinks[0].target = try allocator.dupe(u8, "target-file");

    outcome.output_directory_symlinks = try allocator.alloc(Outcome.OutputSymlink, 1);
    outcome.output_directory_symlinks[0] = .{ .path = &.{}, .target = &.{} };
    outcome.output_directory_symlinks[0].path = try allocator.dupe(u8, "out/directory-link");
    outcome.output_directory_symlinks[0].target = try allocator.dupe(u8, "target-directory");

    try std.testing.expectEqualStrings("../target", outcome.output_symlinks[0].target);
    try std.testing.expectEqualStrings("target-file", outcome.output_file_symlinks[0].target);
    try std.testing.expectEqualStrings("target-directory", outcome.output_directory_symlinks[0].target);
}

test "appendExecCandidates preserves explicit executable path" {
    var candidates: std.ArrayListUnmanaged([:0]u8) = .empty;
    defer {
        for (candidates.items) |candidate| std.testing.allocator.free(candidate);
        candidates.deinit(std.testing.allocator);
    }

    try appendExecCandidates(std.testing.allocator, .{
        .arguments = &.{"external/tool/bin/tool"},
    }, &candidates);

    try std.testing.expectEqual(@as(usize, 1), candidates.items.len);
    try std.testing.expectEqualStrings("external/tool/bin/tool", candidates.items[0]);
}

test "appendExecCandidates preserves relative and empty PATH entries" {
    var candidates: std.ArrayListUnmanaged([:0]u8) = .empty;
    defer {
        for (candidates.items) |candidate| std.testing.allocator.free(candidate);
        candidates.deinit(std.testing.allocator);
    }

    try appendExecCandidates(std.testing.allocator, .{
        .arguments = &.{"tool"},
        .environment_variables = &.{.{ .name = "PATH", .value = ":tools:/bin" }},
    }, &candidates);

    try std.testing.expectEqual(@as(usize, 3), candidates.items.len);
    try std.testing.expectEqualStrings("tool", candidates.items[0]);
    try std.testing.expectEqualStrings("tools/tool", candidates.items[1]);
    try std.testing.expectEqualStrings("/bin/tool", candidates.items[2]);
}

test "CgroupLimits parses REAPI platform execution properties" {
    const limits = CgroupLimits.fromPlatform(.{
        .properties = &.{
            .{ .name = "limits.memory.bytes", .value = "128M" },
            .{ .name = "limits.cpu.cores", .value = "2" },
            .{ .name = "limits.pids.max", .value = "64" },
        },
    });

    try std.testing.expect(limits.any());
    try std.testing.expectEqual(@as(u64, 128 * 1024 * 1024), limits.memory_max_bytes.?);
    try std.testing.expectEqual(@as(u32, 2), limits.cpu_max_cores.?);
    try std.testing.expectEqual(@as(u32, 64), limits.pids_max.?);
}

test "CgroupLimits rejects invalid execution property values" {
    const limits = CgroupLimits.fromPlatform(.{
        .properties = &.{
            .{ .name = "memory", .value = "bad" },
            .{ .name = "cpu", .value = "bad" },
            .{ .name = "pids", .value = "bad" },
        },
    });

    try std.testing.expect(!limits.any());
    try std.testing.expect(limits.invalid);
}

test "CgroupLimits rejects zero CPU execution property" {
    const limits = CgroupLimits.fromPlatform(.{
        .properties = &.{.{ .name = "cpu", .value = "0" }},
    });

    try std.testing.expect(!limits.any());
    try std.testing.expect(limits.invalid);
}

test "proc descriptor parsing includes descriptors above a lowered soft limit" {
    try std.testing.expectEqual(@as(?std.posix.fd_t, 1048576), try childProcFdNumber("1048576"));
    try std.testing.expectEqual(@as(?std.posix.fd_t, null), try childProcFdNumber("."));
    try std.testing.expectEqual(@as(?std.posix.fd_t, null), try childProcFdNumber(".."));
    try std.testing.expectError(error.InvalidProcFdEntry, childProcFdNumber("-1"));
    try std.testing.expectError(error.InvalidProcFdEntry, childProcFdNumber("2147483648"));
}

test "setup frame stores sandbox readiness" {
    var frame: [child_setup_frame_length]u8 = undefined;
    frame[0] = child_setup_ready_tag;
    std.mem.writeInt(u32, frame[1..child_setup_frame_length], 0, .little);

    try std.testing.expectEqual(child_setup_ready_tag, frame[0]);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, frame[1..child_setup_frame_length], .little));
    try std.testing.expect(child_setup_frame_length <= 4096);
}

test "setup frame distinguishes execve failure from a program exit status" {
    var frame: [child_setup_frame_length]u8 = undefined;
    frame[0] = child_setup_exec_failure_tag;
    std.mem.writeInt(u32, frame[1..child_setup_frame_length], @intFromEnum(std.posix.E.NOENT), .little);

    try std.testing.expectEqual(child_setup_exec_failure_tag, frame[0]);
    try std.testing.expectEqual(
        @as(u32, @intFromEnum(std.posix.E.NOENT)),
        std.mem.readInt(u32, frame[1..child_setup_frame_length], .little),
    );
    try std.testing.expect(child_setup_exec_failure_tag != child_setup_ready_tag);
}

fn testSetupBytes(buffer: *[setup_signal_max]u8, frame: ?ExecFailedFrame) []const u8 {
    buffer[0] = child_setup_ready_tag;
    std.mem.writeInt(u32, buffer[1..child_setup_frame_length], 0, .little);
    const exec_frame = frame orelse return buffer[0..child_setup_frame_length];
    var frame_buffer: [exec_failure_frame_max]u8 = undefined;
    const encoded = encodeExecFailedFrame(&frame_buffer, exec_frame);
    @memcpy(buffer[child_setup_frame_length..][0..encoded.len], encoded);
    return buffer[0 .. child_setup_frame_length + encoded.len];
}

test "setup signal: exec and setup outcomes are told apart" {
    var buffer: [setup_signal_max]u8 = undefined;
    try std.testing.expectEqual(SetupSignal.ready, parseSetupSignal(testSetupBytes(&buffer, null)));
    // The child died before signalling readiness: a sandbox setup failure.
    try std.testing.expectEqual(SetupSignal.setup_failed, parseSetupSignal(""));
    // A bare exec-failure frame without readiness, a non-zero ready value, a
    // truncated frame and trailing bytes are all setup failures.
    var bare: [exec_failure_frame_max]u8 = undefined;
    try std.testing.expectEqual(SetupSignal.setup_failed, parseSetupSignal(encodeExecFailedFrame(&bare, .{
        .errno = 2,
        .cause = .executable,
        .candidate = 0,
        .interpreter = "",
    })));
    try std.testing.expectEqual(SetupSignal.setup_failed, parseSetupSignal("R\x01\x00\x00\x00"));
    const with_frame = testSetupBytes(&buffer, .{ .errno = 2, .cause = .executable, .candidate = 0, .interpreter = "/x" });
    try std.testing.expectEqual(SetupSignal.setup_failed, parseSetupSignal(with_frame[0 .. with_frame.len - 1]));
    var extended: [setup_signal_max + 1]u8 = undefined;
    @memcpy(extended[0..with_frame.len], with_frame);
    extended[with_frame.len] = 'R';
    try std.testing.expectEqual(SetupSignal.setup_failed, parseSetupSignal(extended[0 .. with_frame.len + 1]));
    // An unknown cause byte is rejected.
    var bad_cause_buffer: [setup_signal_max]u8 = undefined;
    const bad_cause = testSetupBytes(&bad_cause_buffer, .{ .errno = 2, .cause = .executable, .candidate = null, .interpreter = "" });
    bad_cause_buffer[child_setup_frame_length + 5] = 9;
    try std.testing.expectEqual(SetupSignal.setup_failed, parseSetupSignal(bad_cause));
}

test "setup signal round-trips ENOENT, EACCES, ENOEXEC and interpreter frames" {
    const cases = [_]ExecFailedFrame{
        .{ .errno = @intFromEnum(std.os.linux.E.NOENT), .cause = .executable, .candidate = null, .interpreter = "" },
        .{ .errno = @intFromEnum(std.os.linux.E.ACCES), .cause = .executable, .candidate = 1, .interpreter = "" },
        .{ .errno = @intFromEnum(std.os.linux.E.NOEXEC), .cause = .executable, .candidate = 0, .interpreter = "" },
        .{ .errno = @intFromEnum(std.os.linux.E.NOENT), .cause = .elf_interpreter, .candidate = 0, .interpreter = "/lib/ld-linux-aarch64.so.1" },
        .{ .errno = @intFromEnum(std.os.linux.E.NOENT), .cause = .script_interpreter, .candidate = 2, .interpreter = "/usr/bin/python3" },
        .{ .errno = @intFromEnum(std.os.linux.E.NOENT), .cause = .interpreter, .candidate = 0, .interpreter = "" },
    };
    for (cases) |case| {
        var buffer: [setup_signal_max]u8 = undefined;
        const parsed = parseSetupSignal(testSetupBytes(&buffer, case)).exec_failed;
        try std.testing.expectEqual(case.errno, parsed.errno);
        try std.testing.expectEqual(case.cause, parsed.cause);
        try std.testing.expectEqual(case.candidate, parsed.candidate);
        try std.testing.expectEqualStrings(case.interpreter, parsed.interpreter);
    }

    // An over-long interpreter is truncated, never overflowing the pipe budget.
    const long = [_]u8{'a'} ** (ExecFailure.max_interpreter_bytes + 10);
    var buffer: [setup_signal_max]u8 = undefined;
    const bytes = testSetupBytes(&buffer, .{ .errno = 2, .cause = .script_interpreter, .candidate = 0, .interpreter = &long });
    try std.testing.expectEqual(setup_signal_max, bytes.len);
    try std.testing.expect(setup_signal_max <= 4096);
    try std.testing.expectEqual(ExecFailure.max_interpreter_bytes, parseSetupSignal(bytes).exec_failed.interpreter.len);
}

test "checkSetupSignal reports exec failures with the path that failed" {
    const candidates = [_][:0]u8{
        @constCast("/usr/local/bin/gcc"),
        @constCast("/usr/bin/gcc"),
    };
    var failure: ExecFailure = .{};
    try checkSetupSignal(.ready, &failure, "gcc", &candidates);
    try std.testing.expectError(error.SandboxSetupFailed, checkSetupSignal(.setup_failed, &failure, "gcc", &candidates));

    // No candidate exists: argv[0] as given.
    try std.testing.expectError(error.ActionExecutableUnavailable, checkSetupSignal(.{ .exec_failed = .{
        .errno = @intFromEnum(std.posix.E.NOENT),
        .cause = .executable,
        .candidate = null,
        .interpreter = "",
    } }, &failure, "gcc", &candidates));
    try std.testing.expectEqualStrings("gcc", failure.path());
    try std.testing.expectEqual(std.posix.E.NOENT, failure.errno);
    try std.testing.expect(failure.interpreter() == null);

    // The PATH candidate that exists is named, with its interpreter.
    try std.testing.expectError(error.ActionExecutableUnavailable, checkSetupSignal(.{ .exec_failed = .{
        .errno = @intFromEnum(std.posix.E.NOENT),
        .cause = .elf_interpreter,
        .candidate = 1,
        .interpreter = "/lib64/ld-linux-x86-64.so.2",
    } }, &failure, "gcc", &candidates));
    try std.testing.expectEqualStrings("/usr/bin/gcc", failure.path());
    try std.testing.expectEqual(ExecFailure.Cause.elf_interpreter, failure.cause);
    try std.testing.expectEqualStrings("/lib64/ld-linux-x86-64.so.2", failure.interpreter().?);

    // Without a sink the error is still distinct.
    try std.testing.expectError(error.ActionExecutableUnavailable, checkSetupSignal(.{ .exec_failed = .{
        .errno = @intFromEnum(std.posix.E.ACCES),
        .cause = .executable,
        .candidate = 0,
        .interpreter = "",
    } }, null, "gcc", &candidates));
}

fn testElfHeader(buffer: []u8, comptime is_64: bool, interpreter: ?[]const u8) []const u8 {
    @memset(buffer, 0);
    @memcpy(buffer[0..4], "\x7fELF");
    buffer[4] = if (is_64) 2 else 1;
    buffer[5] = 1;
    const phoff: usize = if (is_64) 64 else 52;
    const phentsize: usize = if (is_64) 56 else 32;
    const strings = phoff + 2 * phentsize;
    if (is_64) {
        std.mem.writeInt(u64, buffer[32..40], phoff, .little);
        std.mem.writeInt(u16, buffer[54..56], phentsize, .little);
        std.mem.writeInt(u16, buffer[56..58], 2, .little);
    } else {
        std.mem.writeInt(u32, buffer[28..32], phoff, .little);
        std.mem.writeInt(u16, buffer[42..44], phentsize, .little);
        std.mem.writeInt(u16, buffer[44..46], 2, .little);
    }
    // First header: PT_PHDR; second: PT_INTERP or PT_LOAD.
    std.mem.writeInt(u32, buffer[phoff..][0..4], 6, .little);
    const second = buffer[phoff + phentsize ..][0..phentsize];
    const value = interpreter orelse {
        std.mem.writeInt(u32, second[0..4], 1, .little);
        return buffer[0..strings];
    };
    std.mem.writeInt(u32, second[0..4], 3, .little);
    if (is_64) {
        std.mem.writeInt(u64, second[8..16], strings, .little);
        std.mem.writeInt(u64, second[32..40], value.len + 1, .little);
    } else {
        std.mem.writeInt(u32, second[4..8], strings, .little);
        std.mem.writeInt(u32, second[16..20], @intCast(value.len + 1), .little);
    }
    @memcpy(buffer[strings..][0..value.len], value);
    buffer[strings + value.len] = 0;
    return buffer[0 .. strings + value.len + 1];
}

test "a missing ELF interpreter is named from PT_INTERP" {
    var buffer: [512]u8 = undefined;
    const elf64 = classifyMissingInterpreter(testElfHeader(&buffer, true, "/lib/ld-linux-aarch64.so.1"));
    try std.testing.expectEqual(ExecFailure.Cause.elf_interpreter, elf64.cause);
    try std.testing.expectEqualStrings("/lib/ld-linux-aarch64.so.1", elf64.path);

    const elf32 = classifyMissingInterpreter(testElfHeader(&buffer, false, "/lib/ld-linux.so.2"));
    try std.testing.expectEqual(ExecFailure.Cause.elf_interpreter, elf32.cause);
    try std.testing.expectEqualStrings("/lib/ld-linux.so.2", elf32.path);

    // No PT_INTERP, or PT_INTERP beyond the bytes read: cause unknown.
    try std.testing.expectEqual(ExecFailure.Cause.interpreter, classifyMissingInterpreter(testElfHeader(&buffer, true, null)).cause);
    const full = testElfHeader(&buffer, true, "/lib/ld-linux-aarch64.so.1");
    try std.testing.expectEqual(ExecFailure.Cause.interpreter, classifyMissingInterpreter(full[0 .. full.len - 4]).cause);
    try std.testing.expectEqual(ExecFailure.Cause.interpreter, classifyMissingInterpreter("").cause);
    try std.testing.expectEqual(ExecFailure.Cause.interpreter, classifyMissingInterpreter("\x7fELF\x02").cause);
}

test "a missing script interpreter is named from the #! line" {
    const script = classifyMissingInterpreter("#!/usr/bin/python3 -u\nprint(1)\n");
    try std.testing.expectEqual(ExecFailure.Cause.script_interpreter, script.cause);
    try std.testing.expectEqualStrings("/usr/bin/python3", script.path);

    const spaced = classifyMissingInterpreter("#! \t/nix/bin/bash\n");
    try std.testing.expectEqualStrings("/nix/bin/bash", spaced.path);
    try std.testing.expectEqual(ExecFailure.Cause.interpreter, classifyMissingInterpreter("#!\n").cause);
}

fn testExecFailure(errno: std.posix.E, cause: ExecFailure.Cause, path: []const u8, interpreter: []const u8) ExecFailure {
    var failure: ExecFailure = .{ .errno = errno, .cause = cause };
    failure.setPath(path);
    failure.setInterpreter(interpreter);
    return failure;
}

test "ExecFailure messages name the path, errno and missing interpreter" {
    const cases = [_]struct { failure: ExecFailure, message: []const u8 }{
        .{ .failure = testExecFailure(.NOENT, .executable, "/usr/bin/gcc", ""), .message = "cannot execute /usr/bin/gcc: ENOENT" },
        .{ .failure = testExecFailure(.ACCES, .executable, "/workspace/tool", ""), .message = "cannot execute /workspace/tool: EACCES" },
        .{ .failure = testExecFailure(.NOEXEC, .executable, "/workspace/tool", ""), .message = "cannot execute /workspace/tool: ENOEXEC" },
        .{
            .failure = testExecFailure(.NOENT, .elf_interpreter, "/workspace/tool", "/lib/ld-linux-aarch64.so.1"),
            .message = "cannot execute /workspace/tool: ENOENT (ELF interpreter /lib/ld-linux-aarch64.so.1 not found)",
        },
        .{
            .failure = testExecFailure(.NOENT, .script_interpreter, "/workspace/run.py", "/usr/bin/python3"),
            .message = "cannot execute /workspace/run.py: ENOENT (script interpreter /usr/bin/python3 not found)",
        },
        .{
            .failure = testExecFailure(.NOENT, .interpreter, "/workspace/tool", ""),
            .message = "cannot execute /workspace/tool: ENOENT (the file exists; its interpreter was not found)",
        },
    };
    for (cases) |case| {
        const message = try case.failure.message(std.testing.allocator);
        defer std.testing.allocator.free(message);
        try std.testing.expectEqualStrings(case.message, message);
    }
}

test "ExecFailure status is FAILED_PRECONDITION with matchable ErrorInfo in an ExecuteResponse" {
    const failure = testExecFailure(.NOENT, .elf_interpreter, "/workspace/tool", "/lib/ld-linux-aarch64.so.1");
    var owned = try failure.toStatus(std.testing.allocator);
    defer owned.deinit(std.testing.allocator);

    const response = reapi.ExecuteResponse{ .status = owned.status() };
    const encoded = try reapi.encodeAlloc(std.testing.allocator, response);
    defer std.testing.allocator.free(encoded);
    var reader = @import("protobuf_wire.zig").Reader.init(encoded);
    const decoded = try reapi.ExecuteResponse.decode(&reader);

    const status = decoded.status.?;
    try std.testing.expect(decoded.result == null);
    try std.testing.expect(!decoded.cached_result);
    try std.testing.expectEqual(reapi.StatusCode.failed_precondition, status.code);
    try std.testing.expectEqualStrings(
        "cannot execute /workspace/tool: ENOENT (ELF interpreter /lib/ld-linux-aarch64.so.1 not found)",
        status.message,
    );
    try std.testing.expect(ExecFailure.matches(status));
    const info = status.error_info.?;
    try std.testing.expectEqualStrings("ACTION_EXECUTABLE_UNAVAILABLE", info.reason);
    try std.testing.expectEqualStrings("actiond", info.domain);
    try std.testing.expectEqualStrings("/workspace/tool", info.metadataValue("path").?);
    try std.testing.expectEqualStrings("ENOENT", info.metadataValue("errno").?);
    try std.testing.expectEqualStrings("elf_interpreter", info.metadataValue("cause").?);
    try std.testing.expectEqualStrings("/lib/ld-linux-aarch64.so.1", info.metadataValue("interpreter").?);

    // Without an interpreter there is no interpreter key.
    var plain = try testExecFailure(.ACCES, .executable, "/usr/bin/gcc", "").toStatus(std.testing.allocator);
    defer plain.deinit(std.testing.allocator);
    const plain_bytes = try reapi.encodeAlloc(std.testing.allocator, plain.status());
    defer std.testing.allocator.free(plain_bytes);
    var plain_reader = @import("protobuf_wire.zig").Reader.init(plain_bytes);
    const plain_status = try reapi.Status.decode(&plain_reader);
    try std.testing.expect(ExecFailure.matches(plain_status));
    try std.testing.expectEqualStrings("EACCES", plain_status.error_info.?.metadataValue("errno").?);
    try std.testing.expect(plain_status.error_info.?.metadataValue("interpreter") == null);
}

test "ExecFailure.matches rejects missing inputs, sandbox failures and other ErrorInfo" {
    const missing = try (reapi.PreconditionFailure{
        .violations = &.{.{ .type = reapi.PreconditionFailure.missing, .subject = "blobs/abc/1" }},
    }).toAny(std.testing.allocator);
    defer std.testing.allocator.free(missing.value);
    const other = try (reapi.ErrorInfo{ .reason = "OTHER", .domain = ExecFailure.domain }).toAny(std.testing.allocator);
    defer std.testing.allocator.free(other.value);
    const statuses = [_]reapi.Status{
        .{ .code = .failed_precondition, .message = "missing input", .details = &.{missing} },
        .{ .code = .internal, .message = "action sandbox setup failed" },
        .{ .code = .failed_precondition, .details = &.{other} },
    };
    for (statuses) |status| {
        const bytes = try reapi.encodeAlloc(std.testing.allocator, status);
        defer std.testing.allocator.free(bytes);
        var reader = @import("protobuf_wire.zig").Reader.init(bytes);
        try std.testing.expect(!ExecFailure.matches(try reapi.Status.decode(&reader)));
    }
    // The right ErrorInfo under a different code does not match either.
    var owned = try testExecFailure(.NOENT, .executable, "/usr/bin/gcc", "").toStatus(std.testing.allocator);
    defer owned.deinit(std.testing.allocator);
    var internal = owned.status();
    internal.code = .internal;
    const bytes = try reapi.encodeAlloc(std.testing.allocator, internal);
    defer std.testing.allocator.free(bytes);
    var reader = @import("protobuf_wire.zig").Reader.init(bytes);
    try std.testing.expect(!ExecFailure.matches(try reapi.Status.decode(&reader)));
}

test "OwnedPipe disarms released and closed endpoints" {
    var pipe = OwnedPipe{ .fds = .{ 10, 11 } };

    try std.testing.expectEqual(@as(std.posix.fd_t, 10), pipe.release(0));
    try std.testing.expectEqual(@as(?std.posix.fd_t, null), pipe.fds[0]);
    pipe.fds[1] = null;
    pipe.deinit();
    try std.testing.expectEqual(@as(?std.posix.fd_t, null), pipe.fds[1]);
}

test "sandboxed actions restore the default SIGPIPE disposition" {
    const action = defaultSigpipeAction();
    try std.testing.expectEqual(std.os.linux.SIG.DFL, action.handler.handler);
    try std.testing.expectEqual(@as(@TypeOf(action.flags), 0), action.flags);
}

test "sandbox seccomp rejects AF_VSOCK and io_uring_setup" {
    const linux = std.os.linux;
    const denied = @as(u32, linux.SECCOMP.RET.ERRNO) | @as(u32, @intFromEnum(std.posix.E.PERM));

    try std.testing.expectEqual(denied, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.socket),
        .{ linux.AF.VSOCK, 0, 0, 0, 0, 0 },
    ));
    try std.testing.expectEqual(denied, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.io_uring_setup),
        .{ 0, 0, 0, 0, 0, 0 },
    ));
    try std.testing.expectEqual(@as(u32, linux.SECCOMP.RET.ALLOW), try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.socket),
        .{ linux.AF.INET, 0, 0, 0, 0, 0 },
    ));
}

test "sandbox seccomp rejects untrusted classic BPF JIT entry points" {
    const linux = std.os.linux;
    const denied = @as(u32, linux.SECCOMP.RET.ERRNO) | @as(u32, @intFromEnum(std.posix.E.PERM));

    try std.testing.expectEqual(denied, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.seccomp),
        .{ 0, 0, 0, 0, 0, 0 },
    ));
    try std.testing.expectEqual(denied, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.bpf),
        .{ 0, 0, 0, 0, 0, 0 },
    ));
    try std.testing.expectEqual(denied, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.prctl),
        .{ @intCast(@intFromEnum(linux.PR.SET_SECCOMP)), 0, 0, 0, 0, 0 },
    ));
    for ([_]u32{ linux.SO.ATTACH_FILTER, linux.SO.ATTACH_REUSEPORT_CBPF }) |option| {
        try std.testing.expectEqual(denied, try evaluateActionSeccompFilterForTest(
            actionAuditArchitecture(),
            @intFromEnum(linux.SYS.setsockopt),
            .{ 7, linux.SOL.SOCKET, option, 0, 0, 0 },
        ));
    }
}

test "sandbox seccomp allows unrelated socket options and prctl operations" {
    const linux = std.os.linux;
    const allowed: u32 = linux.SECCOMP.RET.ALLOW;

    try std.testing.expectEqual(allowed, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.prctl),
        .{ @intCast(@intFromEnum(linux.PR.GET_SECCOMP)), 0, 0, 0, 0, 0 },
    ));
    try std.testing.expectEqual(allowed, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.setsockopt),
        .{ 7, linux.SOL.SOCKET, linux.SO.REUSEADDR, 0, 0, 0 },
    ));
    try std.testing.expectEqual(allowed, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.setsockopt),
        .{ 7, linux.SOL.IP, linux.SO.ATTACH_FILTER, 0, 0, 0 },
    ));
    try std.testing.expectEqual(allowed, try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture(),
        @intFromEnum(linux.SYS.read),
        .{ 0, 0, 0, 0, 0, 0 },
    ));
}

test "sandbox seccomp kills mismatched audit architectures" {
    const linux = std.os.linux;

    try std.testing.expectEqual(@as(u32, linux.SECCOMP.RET.KILL_PROCESS), try evaluateActionSeccompFilterForTest(
        actionAuditArchitecture() ^ 1,
        @intFromEnum(linux.SYS.read),
        .{ 0, 0, 0, 0, 0, 0 },
    ));
}

test "ExecutionControl rejects an expired action deadline" {
    const execution_control = ExecutionControl.init(std.testing.io, .{
        .chroot_dir = "/",
        .timeout_ns = 0,
    });

    try std.testing.expectError(error.ExecutionDeadlineExceeded, execution_control.check(std.testing.io));
}

test "ExecutionControl rejects a cancelled action" {
    var cancellation = std.atomic.Value(bool).init(true);
    const execution_control = ExecutionControl.init(std.testing.io, .{
        .chroot_dir = "/",
        .cancellation = &cancellation,
    });

    try std.testing.expectError(error.ExecutionCancelled, execution_control.check(std.testing.io));
}

test "action clone flags isolate mounts, networking, process IDs, and IPC" {
    const linux = std.os.linux;
    const flags = actionCloneFlags();
    try std.testing.expect((flags & linux.CLONE.NEWNS) != 0);
    try std.testing.expect((flags & linux.CLONE.NEWNET) != 0);
    try std.testing.expect((flags & linux.CLONE.NEWPID) != 0);
    try std.testing.expect((flags & linux.CLONE.NEWIPC) != 0);
    try std.testing.expectEqual(@as(u32, @intFromEnum(linux.SIG.CHLD)), flags & linux.CSIGNAL);
}

test "persistent workers use a slave mount namespace and cold actions a private one" {
    const linux = std.os.linux;
    try std.testing.expectEqual(linux.MS.PRIVATE | linux.MS.REC, MountPropagation.private.flags());
    try std.testing.expectEqual(linux.MS.SLAVE | linux.MS.REC, MountPropagation.slave.flags());
    try std.testing.expect(MountPropagation.private.flags() != MountPropagation.slave.flags());
}

test "spawnPersistentWorker and worker requests are Linux-only" {
    if (builtin.os.tag == .linux) return error.SkipZigTest;
    try std.testing.expectError(error.UnsupportedHost, spawnPersistentWorker(
        std.testing.io,
        std.testing.allocator,
        &.{ "/bin/worker", "--persistent_worker" },
        &.{},
        .{ .chroot_dir = "/nonexistent", .stderr_fd = -1 },
    ));
    var process = WorkerProcess{ .pid = 0, .stdin_fd = -1, .stdout_fd = -1, .cgroup = .{} };
    var decoder = persistent_worker.ResponseDecoder.init(.proto);
    defer decoder.deinit(std.testing.allocator);
    try std.testing.expectError(error.UnsupportedHost, process.request(std.testing.io, std.testing.allocator, "", &decoder, null, null));
}

test "spawnPersistentWorker rejects an empty argv before touching the system" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try std.testing.expectError(error.MissingArgv, spawnPersistentWorker(
        std.testing.io,
        std.testing.allocator,
        &.{},
        &.{},
        .{ .chroot_dir = "/nonexistent", .stderr_fd = -1 },
    ));
}

test "runCommandWithOptions rejects chroot execution on non-Linux hosts" {
    if (builtin.os.tag == .linux) return error.SkipZigTest;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const store = cas.Store.init(tmp.dir);
    try std.testing.expectError(error.UnsupportedHost, runCommandWithOptions(
        std.testing.io,
        std.testing.allocator,
        store,
        .{ .arguments = &.{"/tool"} },
        .{ .chroot_dir = "/" },
    ));
}
