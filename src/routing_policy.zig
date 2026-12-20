//! Eligibility policy: where an action may run (hybrid task 3.1). A pure
//! function of the action's platform properties, its RequestMetadata, its
//! argv[0], the local VM architecture, the upstream state and a `Policy`.
//!
//! Rules, first match wins:
//!
//! 1. `OSFamily` other than Linux -> remote only.
//! 2. `Arch` that is not the local architecture (or unknown) -> remote only.
//! 3. Mnemonic, argv[0] prefix or target label prefix on a remote-only list
//!    -> remote only. A rule that says the action cannot run here wins over
//!    one that prefers it here.
//! 4. Mnemonic or target label prefix on a local-only list -> local only,
//!    pinned: never sent to the upstream, not even after a local start
//!    failure.
//! 5. Mnemonic on the remote-preferred list (default `TestRunner`) -> remote
//!    preferred: RBE first, local only if RBE is unreachable, rejects it or
//!    fails for an infrastructure reason.
//! 6. Otherwise the policy's `ExecutionMode` decides: `remote_first` (the
//!    default) -> remote preferred, like rule 5; `local_first` -> either, and
//!    the scheduler's load policy picks (local, spilling to RBE under load).
//!
//! Without a usable upstream (none configured, or offline) every action that
//! can run locally does; a remote-only action gets `remote_unavailable = true`
//! and the caller fails it with `reason`.
const std = @import("std");
const builtin = @import("builtin");
const reapi = @import("reapi.zig");
const request_metadata = @import("request_metadata.zig");
const upstream = @import("upstream.zig");

pub const Route = enum {
    local_only,
    remote_only,
    /// RBE first; fall back to local when RBE is unreachable or rejects the
    /// action (not when it is merely slow).
    remote_preferred,
    either,
};

pub const Decision = struct {
    route: Route,
    /// Static text for logs and error messages.
    reason: []const u8,
    /// The value that matched (property value, mnemonic, prefix), borrowed
    /// from the input or the policy; "" when no single value applies.
    detail: []const u8 = "",
    /// The action can only run remotely and the upstream is not usable: the
    /// caller fails it with `reason`/`detail` rather than running it.
    remote_unavailable: bool = false,
    /// A local-only rule matched: the action must not be sent to the
    /// upstream at all.
    pinned_local: bool = false,
};

/// What actions no rule places get (rule 6).
pub const ExecutionMode = enum {
    /// RBE first; local only as a fallback.
    remote_first,
    /// Local first; spill to RBE when the local queue is too long.
    local_first,

    pub const default: ExecutionMode = .remote_first;

    pub fn name(self: ExecutionMode) []const u8 {
        return switch (self) {
            .remote_first => "remote-first",
            .local_first => "local-first",
        };
    }

    /// Accepts `remote-first` and `local-first`.
    pub fn parse(text: []const u8) ?ExecutionMode {
        inline for (@typeInfo(ExecutionMode).@"enum".fields) |field| {
            const mode: ExecutionMode = @enumFromInt(field.value);
            if (std.mem.eql(u8, text, mode.name())) return mode;
        }
        return null;
    }
};

/// Static reasons, also the `scheduler_route` stats keys.
pub const reasons = struct {
    pub const remote_first_default = "remote-first default";
    pub const local_first_default = "eligible for local and remote";
    pub const local_only_mnemonic = "local-only mnemonic";
    pub const local_only_target = "local-only target";
    pub const remote_preferred_mnemonic = "remote-preferred mnemonic";
    pub const upstream_offline = "upstream offline";
    pub const no_upstream = "no upstream configured";
};

pub const Arch = enum {
    aarch64,
    x86_64,

    pub fn native() Arch {
        return switch (builtin.cpu.arch) {
            .x86_64 => .x86_64,
            else => .aarch64,
        };
    }

    /// Accepts the spellings Bazel platforms and BuildBuddy use.
    pub fn parse(text: []const u8) ?Arch {
        const aliases = .{
            .{ "arm64", Arch.aarch64 },
            .{ "aarch64", Arch.aarch64 },
            .{ "amd64", Arch.x86_64 },
            .{ "x86_64", Arch.x86_64 },
            .{ "x86-64", Arch.x86_64 },
        };
        inline for (aliases) |alias| {
            if (std.ascii.eqlIgnoreCase(text, alias[0])) return alias[1];
        }
        return null;
    }
};

pub const UpstreamState = enum {
    not_configured,
    offline,
    online,

    pub fn of(maybe_upstream: ?*const upstream.Upstream, io: std.Io) UpstreamState {
        const value = maybe_upstream orelse return .not_configured;
        return if (value.isOnline(io)) .online else .offline;
    }
};

pub const Input = struct {
    /// The Action's platform properties (Bazel copies them to the Command).
    properties: []const reapi.Platform.Property = &.{},
    metadata: request_metadata.RequestMetadata = .{},
    /// The Command's first argument.
    argv0: []const u8 = "",
    local_arch: Arch,
    upstream: UpstreamState,
};

/// Lists of exact mnemonics and path/label prefixes. Built with
/// `Policy.default()` or `Policy.parse`.
pub const Policy = struct {
    remote_only_mnemonics: []const []const u8 = &.{},
    remote_only_argv0_prefixes: []const []const u8 = &.{},
    remote_only_target_prefixes: []const []const u8 = &.{},
    local_only_mnemonics: []const []const u8 = &.{},
    local_only_target_prefixes: []const []const u8 = &.{},
    remote_preferred_mnemonics: []const []const u8 = &default_remote_preferred,
    /// Route of actions no rule places (`serve-vm --execution-mode`).
    mode: ExecutionMode = .default,
    /// Owns the lists when the policy came from `parse`.
    arena: ?std.heap.ArenaAllocator = null,

    const default_remote_preferred = [_][]const u8{"TestRunner"};

    pub fn default() Policy {
        return .{};
    }

    pub fn deinit(self: *Policy) void {
        if (self.arena) |*arena| arena.deinit();
        self.* = undefined;
    }

    pub const Key = enum {
        remote_only_mnemonic,
        remote_only_argv0_prefix,
        remote_only_target_prefix,
        local_only_mnemonic,
        local_only_target_prefix,
        remote_preferred_mnemonic,

        fn name(self: Key) []const u8 {
            return switch (self) {
                .remote_only_mnemonic => "remote-only-mnemonic",
                .remote_only_argv0_prefix => "remote-only-argv0-prefix",
                .remote_only_target_prefix => "remote-only-target-prefix",
                .local_only_mnemonic => "local-only-mnemonic",
                .local_only_target_prefix => "local-only-target-prefix",
                .remote_preferred_mnemonic => "remote-preferred-mnemonic",
            };
        }
    };
    const key_count = @typeInfo(Key).@"enum".fields.len;

    pub const ParseError = error{ UnknownPolicyKey, MissingPolicyValue, OutOfMemory };

    /// Set to the 1-based entry number of a parse error.
    pub const Diagnostic = struct { entry: usize = 0 };

    /// Parses `key = value` entries separated by newlines or `;` (so the same
    /// text works in a file and in a flag). `#` starts a comment. Keys:
    /// `remote-only-mnemonic`, `remote-only-argv0-prefix`,
    /// `remote-only-target-prefix`, `local-only-mnemonic`,
    /// `local-only-target-prefix`, `remote-preferred-mnemonic`. Each entry
    /// appends one value to the defaults; `key =` with no value clears that
    /// list (e.g. `remote-preferred-mnemonic =` so tests follow the
    /// execution mode like everything else). The mode is not part of the
    /// text; it stays `ExecutionMode.default` until the caller sets `mode`.
    pub fn parse(allocator: std.mem.Allocator, text: []const u8, diagnostic: ?*Diagnostic) ParseError!Policy {
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const arena_allocator = arena.allocator();

        const defaults = Policy.default();
        var lists: [key_count]std.ArrayListUnmanaged([]const u8) = @splat(.empty);
        try lists[@intFromEnum(Key.remote_preferred_mnemonic)].appendSlice(arena_allocator, defaults.remote_preferred_mnemonics);

        var entry_number: usize = 0;
        var entries = std.mem.tokenizeAny(u8, text, "\n;");
        while (entries.next()) |raw_entry| {
            entry_number += 1;
            const without_comment = raw_entry[0 .. std.mem.indexOfScalar(u8, raw_entry, '#') orelse raw_entry.len];
            const entry = std.mem.trim(u8, without_comment, " \t\r");
            if (entry.len == 0) continue;
            errdefer if (diagnostic) |out| {
                out.entry = entry_number;
            };

            const equals = std.mem.indexOfScalar(u8, entry, '=') orelse return error.MissingPolicyValue;
            const key_text = std.mem.trim(u8, entry[0..equals], " \t");
            const value = std.mem.trim(u8, entry[equals + 1 ..], " \t");
            const key = keyFromName(key_text) orelse return error.UnknownPolicyKey;
            const list = &lists[@intFromEnum(key)];
            if (value.len == 0) {
                list.clearRetainingCapacity();
                continue;
            }
            try list.append(arena_allocator, try arena_allocator.dupe(u8, value));
        }

        return .{
            .remote_only_mnemonics = lists[@intFromEnum(Key.remote_only_mnemonic)].items,
            .remote_only_argv0_prefixes = lists[@intFromEnum(Key.remote_only_argv0_prefix)].items,
            .remote_only_target_prefixes = lists[@intFromEnum(Key.remote_only_target_prefix)].items,
            .local_only_mnemonics = lists[@intFromEnum(Key.local_only_mnemonic)].items,
            .local_only_target_prefixes = lists[@intFromEnum(Key.local_only_target_prefix)].items,
            .remote_preferred_mnemonics = lists[@intFromEnum(Key.remote_preferred_mnemonic)].items,
            .arena = arena,
        };
    }

    fn keyFromName(text: []const u8) ?Key {
        inline for (@typeInfo(Key).@"enum".fields) |field| {
            const key: Key = @enumFromInt(field.value);
            if (std.mem.eql(u8, text, key.name())) return key;
        }
        return null;
    }
};

pub fn decide(policy: *const Policy, input: Input) Decision {
    const static = staticDecision(policy, input);
    if (input.upstream == .online) return static;

    const offline_reason = if (input.upstream == .not_configured) reasons.no_upstream else reasons.upstream_offline;
    return switch (static.route) {
        .local_only => static,
        .remote_only => .{
            .route = .remote_only,
            .reason = switch (input.upstream) {
                .not_configured => "needs remote execution but no upstream is configured",
                else => "needs remote execution but the upstream is offline",
            },
            .detail = static.detail,
            .remote_unavailable = true,
        },
        .remote_preferred => .{ .route = .local_only, .reason = offline_reason, .detail = static.detail },
        .either => .{ .route = .local_only, .reason = offline_reason },
    };
}

fn staticDecision(policy: *const Policy, input: Input) Decision {
    if (property(input.properties, "OSFamily")) |os_family| {
        if (!std.ascii.eqlIgnoreCase(os_family, "linux")) {
            return .{ .route = .remote_only, .reason = "OSFamily is not Linux", .detail = os_family };
        }
    }
    if (property(input.properties, "Arch")) |arch_text| {
        const arch = Arch.parse(arch_text) orelse
            return .{ .route = .remote_only, .reason = "unknown Arch", .detail = arch_text };
        if (arch != input.local_arch) {
            return .{ .route = .remote_only, .reason = "Arch does not match the local VM", .detail = arch_text };
        }
    }

    const mnemonic = input.metadata.action_mnemonic;
    if (findExact(policy.remote_only_mnemonics, mnemonic)) |matched| {
        return .{ .route = .remote_only, .reason = "remote-only mnemonic", .detail = matched };
    }
    if (findPrefix(policy.remote_only_argv0_prefixes, input.argv0)) |matched| {
        return .{ .route = .remote_only, .reason = "argv[0] needs the remote container image", .detail = matched };
    }
    if (findPrefix(policy.remote_only_target_prefixes, input.metadata.target_id)) |matched| {
        return .{ .route = .remote_only, .reason = "remote-only target", .detail = matched };
    }
    if (findExact(policy.local_only_mnemonics, mnemonic)) |matched| {
        return .{ .route = .local_only, .reason = reasons.local_only_mnemonic, .detail = matched, .pinned_local = true };
    }
    if (findPrefix(policy.local_only_target_prefixes, input.metadata.target_id)) |matched| {
        return .{ .route = .local_only, .reason = reasons.local_only_target, .detail = matched, .pinned_local = true };
    }
    if (findExact(policy.remote_preferred_mnemonics, mnemonic)) |matched| {
        return .{ .route = .remote_preferred, .reason = reasons.remote_preferred_mnemonic, .detail = matched };
    }
    return switch (policy.mode) {
        .remote_first => .{ .route = .remote_preferred, .reason = reasons.remote_first_default },
        .local_first => .{ .route = .either, .reason = reasons.local_first_default },
    };
}

/// The value of the first property named `name` (case-insensitive).
fn property(properties: []const reapi.Platform.Property, name: []const u8) ?[]const u8 {
    for (properties) |entry| {
        if (std.ascii.eqlIgnoreCase(entry.name, name)) return entry.value;
    }
    return null;
}

fn findExact(list: []const []const u8, value: []const u8) ?[]const u8 {
    if (value.len == 0) return null;
    for (list) |entry| {
        if (std.mem.eql(u8, entry, value)) return entry;
    }
    return null;
}

fn findPrefix(list: []const []const u8, value: []const u8) ?[]const u8 {
    if (value.len == 0) return null;
    for (list) |entry| {
        if (entry.len != 0 and std.mem.startsWith(u8, value, entry)) return entry;
    }
    return null;
}

const testing = std.testing;

fn linuxArm(arch: []const u8) [2]reapi.Platform.Property {
    return .{
        .{ .name = "OSFamily", .value = "Linux" },
        .{ .name = "Arch", .value = arch },
    };
}

test "Arch.parse accepts Bazel and BuildBuddy spellings" {
    try testing.expectEqual(Arch.aarch64, Arch.parse("arm64").?);
    try testing.expectEqual(Arch.aarch64, Arch.parse("AArch64").?);
    try testing.expectEqual(Arch.x86_64, Arch.parse("amd64").?);
    try testing.expectEqual(Arch.x86_64, Arch.parse("x86_64").?);
    try testing.expectEqual(@as(?Arch, null), Arch.parse("riscv64"));
}

test "in local-first mode a matching platform with no rule is eligible for either side" {
    const policy = Policy{ .mode = .local_first };
    const properties = linuxArm("arm64");
    const decision = decide(&policy, .{
        .properties = &properties,
        .metadata = .{ .action_mnemonic = "KotlinCompile", .target_id = "//src:lib" },
        .argv0 = "bazel-out/k8-opt-exec/bin/tool",
        .local_arch = .aarch64,
        .upstream = .online,
    });
    try testing.expectEqual(Route.either, decision.route);
    try testing.expectEqualStrings(reasons.local_first_default, decision.reason);
    try testing.expect(!decision.remote_unavailable);

    // No platform properties at all: also either.
    try testing.expectEqual(Route.either, decide(&policy, .{ .local_arch = .aarch64, .upstream = .online }).route);
}

test "remote-first is the default: actions no rule places prefer the upstream" {
    try testing.expectEqual(ExecutionMode.remote_first, Policy.default().mode);
    var parsed = try Policy.parse(testing.allocator, "remote-only-mnemonic=A", null);
    defer parsed.deinit();
    try testing.expectEqual(ExecutionMode.remote_first, parsed.mode);

    const policy = Policy.default();
    const properties = linuxArm("arm64");
    var input = Input{
        .properties = &properties,
        .metadata = .{ .action_mnemonic = "KotlinCompile", .target_id = "//src:lib" },
        .local_arch = .aarch64,
        .upstream = .online,
    };
    const online = decide(&policy, input);
    try testing.expectEqual(Route.remote_preferred, online.route);
    try testing.expectEqualStrings(reasons.remote_first_default, online.reason);
    try testing.expect(!online.pinned_local);

    // Without a usable upstream it runs locally, at once.
    input.upstream = .offline;
    const offline = decide(&policy, input);
    try testing.expectEqual(Route.local_only, offline.route);
    try testing.expectEqualStrings(reasons.upstream_offline, offline.reason);
    try testing.expect(!offline.remote_unavailable);
    try testing.expect(!offline.pinned_local);
    input.upstream = .not_configured;
    try testing.expectEqualStrings(reasons.no_upstream, decide(&policy, input).reason);
}

test "ExecutionMode parses its two names only" {
    try testing.expectEqual(ExecutionMode.remote_first, ExecutionMode.parse("remote-first").?);
    try testing.expectEqual(ExecutionMode.local_first, ExecutionMode.parse("local-first").?);
    try testing.expectEqual(@as(?ExecutionMode, null), ExecutionMode.parse("remote_first"));
    try testing.expectEqual(@as(?ExecutionMode, null), ExecutionMode.parse(""));
    try testing.expectEqualStrings("local-first", ExecutionMode.local_first.name());
}

test "local-only rules pin actions locally, also in remote-first mode" {
    var policy = try Policy.parse(testing.allocator, "local-only-mnemonic=Javac; local-only-target-prefix=//tools/", null);
    defer policy.deinit();
    const properties = linuxArm("arm64");
    const base = Input{ .properties = &properties, .local_arch = .aarch64, .upstream = .online };

    var by_mnemonic = base;
    by_mnemonic.metadata = .{ .action_mnemonic = "Javac", .target_id = "//src:lib" };
    const mnemonic_decision = decide(&policy, by_mnemonic);
    try testing.expectEqual(Route.local_only, mnemonic_decision.route);
    try testing.expectEqualStrings(reasons.local_only_mnemonic, mnemonic_decision.reason);
    try testing.expectEqualStrings("Javac", mnemonic_decision.detail);
    try testing.expect(mnemonic_decision.pinned_local);

    var by_target = base;
    by_target.metadata = .{ .action_mnemonic = "Genrule", .target_id = "//tools/gen:x" };
    const target_decision = decide(&policy, by_target);
    try testing.expectEqual(Route.local_only, target_decision.route);
    try testing.expectEqualStrings(reasons.local_only_target, target_decision.reason);
    try testing.expectEqualStrings("//tools/", target_decision.detail);
    try testing.expect(target_decision.pinned_local);

    // Offline changes nothing for a pinned action.
    by_target.upstream = .offline;
    try testing.expect(decide(&policy, by_target).pinned_local);

    // Neither rule matches: remote-first default.
    var other = base;
    other.metadata = .{ .action_mnemonic = "JavacTurbine", .target_id = "//toolsx:y" };
    try testing.expectEqual(Route.remote_preferred, decide(&policy, other).route);
}

test "rule precedence: platform, remote-only, local-only, remote-preferred, mode" {
    var policy = try Policy.parse(testing.allocator,
        \\remote-only-mnemonic = Both
        \\local-only-mnemonic = Both
        \\local-only-mnemonic = TestRunner
        \\local-only-mnemonic = Pinned
        \\local-only-target-prefix = //pinned/
        \\remote-only-target-prefix = //pinned/remote/
    , null);
    defer policy.deinit();
    const arm = linuxArm("arm64");
    const x86 = linuxArm("amd64");
    const Case = struct {
        properties: []const reapi.Platform.Property,
        mnemonic: []const u8,
        target: []const u8 = "",
        route: Route,
        reason: []const u8,
    };
    const cases = [_]Case{
        // 1-2. A platform the VM cannot run beats a local-only rule.
        .{ .properties = &x86, .mnemonic = "Pinned", .route = .remote_only, .reason = "Arch does not match the local VM" },
        // 3 over 4. Remote-only (cannot run here) beats local-only (prefers here).
        .{ .properties = &arm, .mnemonic = "Both", .route = .remote_only, .reason = "remote-only mnemonic" },
        .{ .properties = &arm, .mnemonic = "Other", .target = "//pinned/remote/x", .route = .remote_only, .reason = "remote-only target" },
        // 4 over 5. Local-only beats the default remote-preferred TestRunner.
        .{ .properties = &arm, .mnemonic = "TestRunner", .route = .local_only, .reason = reasons.local_only_mnemonic },
        .{ .properties = &arm, .mnemonic = "Other", .target = "//pinned/a", .route = .local_only, .reason = reasons.local_only_target },
        // 6. Nothing matches.
        .{ .properties = &arm, .mnemonic = "Other", .target = "//free:a", .route = .remote_preferred, .reason = reasons.remote_first_default },
    };
    for (cases) |case| {
        const decision = decide(&policy, .{
            .properties = case.properties,
            .metadata = .{ .action_mnemonic = case.mnemonic, .target_id = case.target },
            .local_arch = .aarch64,
            .upstream = .online,
        });
        testing.expectEqual(case.route, decision.route) catch |err| {
            std.debug.print("case mnemonic={s} target={s}\n", .{ case.mnemonic, case.target });
            return err;
        };
        try testing.expectEqualStrings(case.reason, decision.reason);
        try testing.expectEqual(case.route == .local_only, decision.pinned_local);
    }

    // Rule 5 beats rule 6 in local-first mode as well.
    const local_first = Policy{ .mode = .local_first };
    const test_runner = decide(&local_first, .{ .properties = &arm, .metadata = .{ .action_mnemonic = "TestRunner" }, .local_arch = .aarch64, .upstream = .online });
    try testing.expectEqual(Route.remote_preferred, test_runner.route);
    try testing.expectEqualStrings(reasons.remote_preferred_mnemonic, test_runner.reason);
}

test "architecture and OS mismatches are remote only" {
    const policy = Policy{ .mode = .local_first };
    const x86 = linuxArm("amd64");
    const by_arch = decide(&policy, .{ .properties = &x86, .local_arch = .aarch64, .upstream = .online });
    try testing.expectEqual(Route.remote_only, by_arch.route);
    try testing.expectEqualStrings("amd64", by_arch.detail);

    const unknown = linuxArm("sparc");
    try testing.expectEqual(Route.remote_only, decide(&policy, .{ .properties = &unknown, .local_arch = .aarch64, .upstream = .online }).route);

    // The same x86 action is local-capable on an x86 VM.
    try testing.expectEqual(Route.either, decide(&policy, .{ .properties = &x86, .local_arch = .x86_64, .upstream = .online }).route);

    const windows = [_]reapi.Platform.Property{.{ .name = "OSFamily", .value = "Windows" }};
    const by_os = decide(&policy, .{ .properties = &windows, .local_arch = .aarch64, .upstream = .online });
    try testing.expectEqual(Route.remote_only, by_os.route);
    try testing.expectEqualStrings("Windows", by_os.detail);
}

test "TestRunner is remote preferred and falls back to local when upstream is unusable" {
    const policy = Policy.default();
    const properties = linuxArm("arm64");
    var input = Input{
        .properties = &properties,
        .metadata = .{ .action_mnemonic = "TestRunner" },
        .local_arch = .aarch64,
        .upstream = .online,
    };
    try testing.expectEqual(Route.remote_preferred, decide(&policy, input).route);

    input.upstream = .offline;
    const offline = decide(&policy, input);
    try testing.expectEqual(Route.local_only, offline.route);
    try testing.expect(!offline.remote_unavailable);
    try testing.expectEqualStrings("upstream offline", offline.reason);

    input.upstream = .not_configured;
    try testing.expectEqual(Route.local_only, decide(&policy, input).route);
}

test "configured mnemonics, argv0 prefixes and targets are remote only" {
    var policy = try Policy.parse(testing.allocator,
        \\# Tools that exist only in the BuildBuddy image.
        \\remote-only-argv0-prefix = /usr/bin/
        \\remote-only-mnemonic = CppLink
        \\remote-only-target-prefix = //docker/
    , null);
    defer policy.deinit();
    policy.mode = .local_first;

    const properties = linuxArm("arm64");
    const base = Input{ .properties = &properties, .local_arch = .aarch64, .upstream = .online };

    var by_argv0 = base;
    by_argv0.argv0 = "/usr/bin/gcc";
    const argv0_decision = decide(&policy, by_argv0);
    try testing.expectEqual(Route.remote_only, argv0_decision.route);
    try testing.expectEqualStrings("/usr/bin/", argv0_decision.detail);

    var by_mnemonic = base;
    by_mnemonic.metadata = .{ .action_mnemonic = "CppLink" };
    try testing.expectEqual(Route.remote_only, decide(&policy, by_mnemonic).route);

    // Mnemonics match exactly, not by prefix.
    by_mnemonic.metadata = .{ .action_mnemonic = "CppLinkStatic" };
    try testing.expectEqual(Route.either, decide(&policy, by_mnemonic).route);

    var by_target = base;
    by_target.metadata = .{ .target_id = "//docker/postgres:image" };
    try testing.expectEqual(Route.remote_only, decide(&policy, by_target).route);

    var local_tool = base;
    local_tool.argv0 = "external/toolchain/bin/gcc";
    try testing.expectEqual(Route.either, decide(&policy, local_tool).route);

    // A remote-only list wins over remote-preferred.
    var test_in_image = base;
    test_in_image.metadata = .{ .action_mnemonic = "TestRunner" };
    test_in_image.argv0 = "/usr/bin/env";
    try testing.expectEqual(Route.remote_only, decide(&policy, test_in_image).route);
}

test "without a usable upstream eligible actions run locally and remote-only ones are flagged" {
    var policy = try Policy.parse(testing.allocator, "remote-only-mnemonic=GccCompile", null);
    defer policy.deinit();
    const properties = linuxArm("arm64");

    const either = decide(&policy, .{ .properties = &properties, .local_arch = .aarch64, .upstream = .not_configured });
    try testing.expectEqual(Route.local_only, either.route);
    try testing.expectEqualStrings("no upstream configured", either.reason);

    const remote = decide(&policy, .{
        .properties = &properties,
        .metadata = .{ .action_mnemonic = "GccCompile" },
        .local_arch = .aarch64,
        .upstream = .offline,
    });
    try testing.expectEqual(Route.remote_only, remote.route);
    try testing.expect(remote.remote_unavailable);
    try testing.expectEqualStrings("needs remote execution but the upstream is offline", remote.reason);
    try testing.expectEqualStrings("GccCompile", remote.detail);

    const x86 = linuxArm("x86_64");
    const wrong_arch = decide(&policy, .{ .properties = &x86, .local_arch = .aarch64, .upstream = .not_configured });
    try testing.expect(wrong_arch.remote_unavailable);
    try testing.expectEqualStrings("needs remote execution but no upstream is configured", wrong_arch.reason);
}

test "Policy.parse handles flag form, comments, clearing and errors" {
    var policy = try Policy.parse(testing.allocator, "remote-preferred-mnemonic = ; remote-preferred-mnemonic=GoTest # mine\n\n  remote-only-mnemonic = A;remote-only-mnemonic=B", null);
    defer policy.deinit();
    try testing.expectEqual(@as(usize, 1), policy.remote_preferred_mnemonics.len);
    try testing.expectEqualStrings("GoTest", policy.remote_preferred_mnemonics[0]);
    try testing.expectEqual(@as(usize, 2), policy.remote_only_mnemonics.len);
    try testing.expectEqualStrings("B", policy.remote_only_mnemonics[1]);

    var local = try Policy.parse(testing.allocator, "local-only-mnemonic=A;local-only-target-prefix=//x/;local-only-mnemonic=B;local-only-mnemonic=", null);
    defer local.deinit();
    try testing.expectEqual(@as(usize, 0), local.local_only_mnemonics.len);
    try testing.expectEqual(@as(usize, 1), local.local_only_target_prefixes.len);
    try testing.expectEqualStrings("//x/", local.local_only_target_prefixes[0]);

    var defaults = try Policy.parse(testing.allocator, "", null);
    defer defaults.deinit();
    try testing.expectEqualStrings("TestRunner", defaults.remote_preferred_mnemonics[0]);

    var diagnostic = Policy.Diagnostic{};
    try testing.expectError(error.UnknownPolicyKey, Policy.parse(testing.allocator, "remote-only-mnemonic=A\nlocal-only=B", &diagnostic));
    try testing.expectEqual(@as(usize, 2), diagnostic.entry);
    try testing.expectError(error.MissingPolicyValue, Policy.parse(testing.allocator, "remote-only-mnemonic", &diagnostic));
    try testing.expectEqual(@as(usize, 1), diagnostic.entry);
}

test "UpstreamState.of reflects configuration and availability" {
    const fake_upstream = @import("fake_upstream.zig");
    var fake = fake_upstream.FakeUpstream.init(testing.allocator);
    defer fake.deinit();
    var up = fake.interface();
    try testing.expectEqual(UpstreamState.not_configured, UpstreamState.of(null, testing.io));
    try testing.expectEqual(UpstreamState.online, UpstreamState.of(&up, testing.io));
    fake.availability.markOffline(upstream.nowNs(testing.io), std.time.ns_per_s * 3600);
    try testing.expectEqual(UpstreamState.offline, UpstreamState.of(&up, testing.io));
}
