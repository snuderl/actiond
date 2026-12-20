//! Server-side runtime defaults: the libc and shell runtimes mounted into an
//! action chroot when the action's platform does not set `libc` or
//! `requires-bash`. The host validates `serve-vm --default-libc` and
//! `--default-shell` and passes them to the guest on the kernel command line.
const std = @import("std");

pub const supported_libc_runtimes = [_][]const u8{ "glibc2.31", "glibc2.35", "glibc2.39" };
pub const supported_shell_runtimes = [_][]const u8{"bash"};

pub const libc_cmdline_prefix = "actiond.default_libc=";
pub const shell_cmdline_prefix = "actiond.default_shell=";

pub const Error = error{
    UnsupportedLibcRuntime,
    UnsupportedShellRuntime,
};

/// Maps a libc runtime name to its canonical static name. Empty and `none`
/// select no runtime.
pub fn parseLibc(value: []const u8) Error!?[]const u8 {
    if (value.len == 0 or std.mem.eql(u8, value, "none")) return null;
    for (supported_libc_runtimes) |name| {
        if (std.mem.eql(u8, value, name)) return name;
    }
    return error.UnsupportedLibcRuntime;
}

/// Maps a shell runtime name to its canonical static name. Empty and `none`
/// select no runtime.
pub fn parseShell(value: []const u8) Error!?[]const u8 {
    if (value.len == 0 or std.mem.eql(u8, value, "none")) return null;
    for (supported_shell_runtimes) |name| {
        if (std.mem.eql(u8, value, name)) return name;
    }
    return error.UnsupportedShellRuntime;
}

pub const RuntimeDefaults = struct {
    libc: ?[]const u8 = null,
    shell: ?[]const u8 = null,

    /// Reads `actiond.default_libc=` and `actiond.default_shell=` from the
    /// kernel command line. An unsupported value is an error, so a guest
    /// never silently runs actions without the runtime the host asked for.
    pub fn fromCmdline(cmdline: []const u8) Error!RuntimeDefaults {
        var defaults: RuntimeDefaults = .{};
        var tokens = std.mem.tokenizeAny(u8, cmdline, " \n\t");
        while (tokens.next()) |token| {
            if (std.mem.startsWith(u8, token, libc_cmdline_prefix)) {
                defaults.libc = try parseLibc(token[libc_cmdline_prefix.len..]);
            } else if (std.mem.startsWith(u8, token, shell_cmdline_prefix)) {
                defaults.shell = try parseShell(token[shell_cmdline_prefix.len..]);
            }
        }
        return defaults;
    }

    /// Kernel command-line arguments carrying these defaults, each preceded
    /// by a space; empty when no default is set.
    pub fn kernelArgs(self: RuntimeDefaults, allocator: std.mem.Allocator) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}{s}{s}{s}", .{
            if (self.libc != null) " " ++ libc_cmdline_prefix else "",
            self.libc orelse "",
            if (self.shell != null) " " ++ shell_cmdline_prefix else "",
            self.shell orelse "",
        });
    }
};

test "parseLibc accepts supported runtimes and none" {
    try std.testing.expectEqualStrings("glibc2.35", (try parseLibc("glibc2.35")).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try parseLibc("none"));
    try std.testing.expectEqual(@as(?[]const u8, null), try parseLibc(""));
    try std.testing.expectError(error.UnsupportedLibcRuntime, parseLibc("glibc2.17"));
    try std.testing.expectError(error.UnsupportedLibcRuntime, parseLibc("musl"));
}

test "parseShell accepts bash and none" {
    try std.testing.expectEqualStrings("bash", (try parseShell("bash")).?);
    try std.testing.expectEqual(@as(?[]const u8, null), try parseShell("none"));
    try std.testing.expectError(error.UnsupportedShellRuntime, parseShell("zsh"));
}

test "RuntimeDefaults round-trips through the kernel command line" {
    const defaults: RuntimeDefaults = .{ .libc = "glibc2.35", .shell = "bash" };
    const args = try defaults.kernelArgs(std.testing.allocator);
    defer std.testing.allocator.free(args);
    try std.testing.expectEqualStrings(" actiond.default_libc=glibc2.35 actiond.default_shell=bash", args);

    const cmdline = try std.fmt.allocPrint(std.testing.allocator, "console=hvc0 init=/init{s} quiet\n", .{args});
    defer std.testing.allocator.free(cmdline);
    const parsed = try RuntimeDefaults.fromCmdline(cmdline);
    try std.testing.expectEqualStrings("glibc2.35", parsed.libc.?);
    try std.testing.expectEqualStrings("bash", parsed.shell.?);
}

test "RuntimeDefaults without defaults adds no kernel arguments" {
    const args = try (RuntimeDefaults{}).kernelArgs(std.testing.allocator);
    defer std.testing.allocator.free(args);
    try std.testing.expectEqualStrings("", args);

    const parsed = try RuntimeDefaults.fromCmdline("console=hvc0 init=/init actiond.format_cas=1");
    try std.testing.expectEqual(@as(?[]const u8, null), parsed.libc);
    try std.testing.expectEqual(@as(?[]const u8, null), parsed.shell);
}

test "RuntimeDefaults.fromCmdline rejects unsupported defaults" {
    try std.testing.expectError(error.UnsupportedLibcRuntime, RuntimeDefaults.fromCmdline("actiond.default_libc=glibc2.17"));
    try std.testing.expectError(error.UnsupportedShellRuntime, RuntimeDefaults.fromCmdline("actiond.default_shell=zsh"));
}
