//! `actiond service ...`: run `serve-vm` as a per-user launchd agent on
//! macOS, one daemon that every Bazel server on the machine shares.
//!
//!   service install [service flags] [serve-vm flags...]
//!   service upgrade | start | stop | restart | status | uninstall [--label=L]
//!
//! `install` copies this (signed, self-contained) binary to the install
//! directory, writes `~/Library/LaunchAgents/<label>.plist` that runs
//! `serve-vm` with the given flags, and (re)loads it with
//! `launchctl bootstrap gui/<uid>`. The plist is the configuration: the
//! other subcommands read the flags back from it, and `install` again
//! replaces it. No credentials belong in it: Bazel sends its auth headers
//! with every request and the daemon forwards them upstream.
//!
//! The agent starts at login (`RunAtLoad`) and after a crash (`KeepAlive`
//! with `SuccessfulExit = false`), not after a clean exit. `stop` is
//! `launchctl bootout`, which sends SIGTERM: the daemon flushes the guest CAS
//! and exits; launchd waits `ExitTimeOut` seconds before SIGKILL.
const builtin = @import("builtin");
const std = @import("std");
const cli_stats = @import("cli_stats.zig");
const root_lock = @import("root_lock.zig");
const unix_socket = @import("unix_socket.zig");
const vm_host = @import("vm_host.zig");

pub const default_label = "dev.actiond";
pub const binary_name = "darwin-actiond";
pub const default_listen = vm_host.default_listen;
/// The socket `install` serves on unless `--listen-unix` says otherwise,
/// under the home directory: short (a socket path is limited to 103 bytes on
/// macOS) and free of spaces, so it can be pasted into `~/.bazelrc` as is.
pub const default_socket_dir = ".actiond";
pub const default_socket_name = "actiond.sock";

/// Seconds launchd waits after SIGTERM before SIGKILL. Its default, 20 s, is
/// too short for the guest flush (sync, then freeze, of a CAS disk image
/// with up to a few GB of dirty pages in a large guest).
pub const exit_timeout_s = 120;
/// How long `install`/`start` wait for the daemon to answer: the first start
/// decompresses the guest assets and formats the CAS image.
const start_wait_ms = 180_000;

pub const usage =
    \\  service install [--label=dev.actiond] [--install-dir=DIR] [--log=FILE] [--no-wait] [serve-vm flags...]
    \\      Copy this binary to DIR (default ~/Library/Application Support/actiond),
    \\      write ~/Library/LaunchAgents/<label>.plist running `serve-vm` with the
    \\      flags (default --root ~/Library/Caches/actiond/vm), and (re)start it.
    \\      It serves on the Unix socket ~/.actiond/actiond.sock (--listen-unix=PATH
    \\      to move it) and opens no TCP port unless you pass --listen=HOST:PORT.
    \\      Installing again replaces the flags. Never put credentials in the flags.
    \\  service upgrade   [--label=L]   Copy this binary over the installed one, keep the flags, restart.
    \\  service start     [--label=L]   Load and start the installed agent.
    \\  service stop      [--label=L]   SIGTERM (the guest CAS is flushed), wait for exit, unload.
    \\  service restart   [--label=L]   stop, then start.
    \\  service status    [--label=L]   State, pid, uptime, whether the socket/port answers, and the Bazel flags.
    \\  service uninstall [--label=L]   stop, then remove the plist (the binary, root and log stay).
    \\
;

pub const Command = enum { install, upgrade, uninstall, start, stop, restart, status };

/// Flags of the service itself (everything else on `install` is a serve-vm
/// flag). `launch_agents_dir` exists for tests that must not touch the
/// user's LaunchAgents.
pub const ServiceFlags = struct {
    label: []const u8 = default_label,
    install_dir: ?[]const u8 = null,
    log: ?[]const u8 = null,
    launch_agents_dir: ?[]const u8 = null,
    wait: bool = true,
};

pub const ParsedArgs = struct {
    command: Command,
    flags: ServiceFlags,
    /// `install` only: serve-vm flags as given.
    serve_args: []const []const u8,
};

pub fn parseArgs(args: []const []const u8) !ParsedArgs {
    if (args.len == 0) return error.MissingServiceCommand;
    const command = std.meta.stringToEnum(Command, args[0]) orelse return error.UnknownServiceCommand;
    var flags: ServiceFlags = .{};
    var serve_start: usize = args.len;
    for (args[1..], 1..) |arg, i| {
        if (valueOf(arg, "--label")) |value| {
            try validateLabel(value);
            flags.label = value;
        } else if (valueOf(arg, "--install-dir")) |value| {
            flags.install_dir = value;
        } else if (valueOf(arg, "--log")) |value| {
            flags.log = value;
        } else if (valueOf(arg, "--launch-agents-dir")) |value| {
            flags.launch_agents_dir = value;
        } else if (std.mem.eql(u8, arg, "--no-wait")) {
            flags.wait = false;
        } else if (command == .install) {
            // The rest are serve-vm flags; service flags come first.
            serve_start = i;
            break;
        } else {
            return error.UnknownServiceArgument;
        }
    }
    return .{ .command = command, .flags = flags, .serve_args = args[serve_start..] };
}

fn valueOf(arg: []const u8, comptime name: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, arg, name ++ "=")) return null;
    return arg[name.len + 1 ..];
}

/// Labels name files: reverse-DNS letters, digits, '.', '-', '_' only.
pub fn validateLabel(label: []const u8) !void {
    if (label.len == 0 or label.len > 128) return error.InvalidLabel;
    for (label) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '-' or c == '_')) return error.InvalidLabel;
    }
}

/// serve-vm flags whose value is a path: made absolute, because launchd
/// starts the agent in `/`.
const path_flags = [_][]const u8{ "root", "cas-image", "kernel", "initramfs", "runtime-image", "actiondfs-stats-path", "listen-unix" };
/// The one serve-vm flag that may stand alone.
const bare_bool_flags = [_][]const u8{"upstream-echo-check"};

/// Rewrites serve-vm flags as `--name=value`, makes path values absolute
/// against `cwd`, adds `--root=<default_root>` and
/// `--listen-unix=<default_socket>` when absent, then validates them with
/// `vm_host.parseServeVmArgs`. So an install serves on the socket, and on
/// TCP only when `--listen` is given. Strings are allocated in `arena`.
pub fn normalizeServeArgs(arena: std.mem.Allocator, args: []const []const u8, cwd: []const u8, default_root: []const u8, default_socket: []const u8) ![]const []const u8 {
    var out: std.ArrayListUnmanaged([]const u8) = .empty;
    var has_root = false;
    var has_socket = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (!std.mem.startsWith(u8, arg, "--")) return error.UnknownServeArgument;
        const equals = std.mem.indexOfScalar(u8, arg, '=');
        const name = arg[2 .. equals orelse arg.len];
        var value: []const u8 = undefined;
        if (equals) |index| {
            value = arg[index + 1 ..];
        } else if (isOneOf(name, &bare_bool_flags)) {
            value = "true";
        } else {
            i += 1;
            if (i >= args.len) return error.MissingServeArgumentValue;
            value = args[i];
        }
        if (isOneOf(name, &path_flags)) {
            if (value.len == 0) return error.InvalidServeArgumentValue;
            value = try std.fs.path.resolve(arena, &.{ cwd, value });
        }
        if (std.mem.eql(u8, name, "root")) has_root = true;
        if (std.mem.eql(u8, name, "listen-unix")) has_socket = true;
        try out.append(arena, try std.fmt.allocPrint(arena, "--{s}={s}", .{ name, value }));
    }
    if (!has_root) try out.append(arena, try std.fmt.allocPrint(arena, "--root={s}", .{default_root}));
    if (!has_socket) try out.append(arena, try std.fmt.allocPrint(arena, "--listen-unix={s}", .{default_socket}));
    _ = try vm_host.parseServeVmArgs(out.items);
    return out.items;
}

fn isOneOf(name: []const u8, comptime names: []const []const u8) bool {
    inline for (names) |candidate| if (std.mem.eql(u8, name, candidate)) return true;
    return false;
}

pub const Paths = struct {
    label: []const u8,
    plist: []const u8,
    install_dir: []const u8,
    binary: []const u8,
    log: []const u8,
    default_root: []const u8,
    default_socket: []const u8,

    /// Defaults under `home`, overridden by `flags`. Allocated in `arena`.
    pub fn init(arena: std.mem.Allocator, home: []const u8, cwd: []const u8, flags: ServiceFlags) !Paths {
        const agents_dir = if (flags.launch_agents_dir) |dir|
            try std.fs.path.resolve(arena, &.{ cwd, dir })
        else
            try std.fs.path.join(arena, &.{ home, "Library", "LaunchAgents" });
        const install_dir = if (flags.install_dir) |dir|
            try std.fs.path.resolve(arena, &.{ cwd, dir })
        else
            try std.fs.path.join(arena, &.{ home, "Library", "Application Support", "actiond" });
        const log = if (flags.log) |path|
            try std.fs.path.resolve(arena, &.{ cwd, path })
        else
            try std.fs.path.join(arena, &.{ home, "Library", "Logs", "actiond", try std.fmt.allocPrint(arena, "{s}.log", .{flags.label}) });
        return .{
            .label = flags.label,
            .plist = try std.fs.path.join(arena, &.{ agents_dir, try std.fmt.allocPrint(arena, "{s}.plist", .{flags.label}) }),
            .install_dir = install_dir,
            .binary = try std.fs.path.join(arena, &.{ install_dir, binary_name }),
            .log = log,
            .default_root = try std.fs.path.join(arena, &.{ home, "Library", "Caches", "actiond", "vm" }),
            .default_socket = try std.fs.path.join(arena, &.{ home, default_socket_dir, default_socket_name }),
        };
    }
};

pub const PlistSpec = struct {
    label: []const u8,
    /// argv: the binary, `serve-vm`, then its flags.
    program_arguments: []const []const u8,
    log: []const u8,
};

/// The LaunchAgent property list.
pub fn renderPlist(allocator: std.mem.Allocator, spec: PlistSpec) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll(
        \\<?xml version="1.0" encoding="UTF-8"?>
        \\<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        \\<plist version="1.0">
        \\<dict>
        \\  <key>Label</key>
        \\
    );
    try writeString(w, "  ", spec.label);
    try w.writeAll("  <key>ProgramArguments</key>\n  <array>\n");
    for (spec.program_arguments) |arg| try writeString(w, "    ", arg);
    try w.writeAll(
        \\  </array>
        \\  <key>RunAtLoad</key>
        \\  <true/>
        \\  <key>KeepAlive</key>
        \\  <dict>
        \\    <key>SuccessfulExit</key>
        \\    <false/>
        \\  </dict>
        \\  <key>ExitTimeOut</key>
        \\
    );
    try w.print("  <integer>{d}</integer>\n", .{exit_timeout_s});
    try w.writeAll(
        \\  <key>ProcessType</key>
        \\  <string>Interactive</string>
        \\  <key>SoftResourceLimits</key>
        \\  <dict>
        \\    <key>NumberOfFiles</key>
        \\    <integer>10240</integer>
        \\  </dict>
        \\  <key>StandardOutPath</key>
        \\
    );
    try writeString(w, "  ", spec.log);
    try w.writeAll("  <key>StandardErrorPath</key>\n");
    try writeString(w, "  ", spec.log);
    try w.writeAll("</dict>\n</plist>\n");
    return out.toOwnedSlice();
}

fn writeString(w: *std.Io.Writer, indent: []const u8, value: []const u8) !void {
    try w.print("{s}<string>", .{indent});
    for (value) |c| switch (c) {
        '&' => try w.writeAll("&amp;"),
        '<' => try w.writeAll("&lt;"),
        '>' => try w.writeAll("&gt;"),
        '"' => try w.writeAll("&quot;"),
        '\'' => try w.writeAll("&apos;"),
        else => try w.writeByte(c),
    };
    try w.writeAll("</string>\n");
}

/// What `renderPlist` wrote, read back. Strings are allocated in `arena`.
pub const Installed = struct {
    program_arguments: []const []const u8,
    log: ?[]const u8,

    /// The serve-vm flags (after the binary and `serve-vm`).
    pub fn serveArgs(self: Installed) []const []const u8 {
        if (self.program_arguments.len < 2) return &.{};
        return self.program_arguments[2..];
    }
};

pub fn parsePlist(arena: std.mem.Allocator, text: []const u8) !Installed {
    const args_key = std.mem.indexOf(u8, text, "<key>ProgramArguments</key>") orelse return error.InvalidPlist;
    const array_start = std.mem.indexOfPos(u8, text, args_key, "<array>") orelse return error.InvalidPlist;
    const array_end = std.mem.indexOfPos(u8, text, array_start, "</array>") orelse return error.InvalidPlist;
    var args: std.ArrayListUnmanaged([]const u8) = .empty;
    var pos = array_start;
    while (std.mem.indexOfPos(u8, text[0..array_end], pos, "<string>")) |open| {
        const close = std.mem.indexOfPos(u8, text, open, "</string>") orelse return error.InvalidPlist;
        try args.append(arena, try unescape(arena, text[open + "<string>".len .. close]));
        pos = close;
    }
    if (args.items.len < 2 or !std.mem.eql(u8, args.items[1], "serve-vm")) return error.InvalidPlist;
    var log: ?[]const u8 = null;
    if (std.mem.indexOf(u8, text, "<key>StandardErrorPath</key>")) |key| {
        const open = std.mem.indexOfPos(u8, text, key, "<string>") orelse return error.InvalidPlist;
        const close = std.mem.indexOfPos(u8, text, open, "</string>") orelse return error.InvalidPlist;
        log = try unescape(arena, text[open + "<string>".len .. close]);
    }
    return .{ .program_arguments = args.items, .log = log };
}

fn unescape(arena: std.mem.Allocator, text: []const u8) ![]const u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    var i: usize = 0;
    outer: while (i < text.len) {
        if (text[i] == '&') {
            const entities = [_]struct { []const u8, u8 }{ .{ "&amp;", '&' }, .{ "&lt;", '<' }, .{ "&gt;", '>' }, .{ "&quot;", '"' }, .{ "&apos;", '\'' } };
            for (entities) |entity| {
                if (std.mem.startsWith(u8, text[i..], entity[0])) {
                    try out.append(arena, entity[1]);
                    i += entity[0].len;
                    continue :outer;
                }
            }
            return error.InvalidPlist;
        }
        try out.append(arena, text[i]);
        i += 1;
    }
    return out.items;
}

/// The parts of `launchctl print gui/<uid>/<label>` status needs.
pub const LaunchdState = struct {
    running: bool = false,
    pid: ?u32 = null,
    /// "(never exited)" or a number, as launchctl prints it.
    last_exit: ?[]const u8 = null,
};

/// Reads the service's own top-level `key = value` lines (one tab deep);
/// nested dictionaries are indented further and ignored.
pub fn parseLaunchctlPrint(text: []const u8) LaunchdState {
    var state: LaunchdState = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len < 2 or line[0] != '\t' or line[1] == '\t') continue;
        const body = std.mem.trimEnd(u8, line[1..], " \r");
        if (std.mem.startsWith(u8, body, "state = ")) state.running = std.mem.eql(u8, body["state = ".len..], "running");
        if (std.mem.startsWith(u8, body, "pid = ")) state.pid = std.fmt.parseInt(u32, body["pid = ".len..], 10) catch null;
        if (std.mem.startsWith(u8, body, "last exit code = ")) state.last_exit = body["last exit code = ".len..];
    }
    if (!state.running) state.pid = null;
    return state;
}

// --- Running it (macOS) --------------------------------------------------

pub const Env = struct {
    io: std.Io,
    /// Freed at exit.
    arena: std.mem.Allocator,
    home: []const u8,
    cwd: []const u8,
    out: *std.Io.Writer,
};

/// Runs `args` (after `service`). Returns the process exit code.
pub fn run(env: Env, args: []const []const u8) !u8 {
    if (comptime builtin.os.tag != .macos) {
        try env.out.writeAll("`service` is not supported on this OS yet (macOS launchd only); run `serve-vm` under your own supervisor\n");
        return 2;
    } else {
        return runLaunchd(env, args);
    }
}

fn runLaunchd(env: Env, args: []const []const u8) !u8 {
    const parsed = parseArgs(args) catch |err| {
        try env.out.print("service: {s}\nusage:\n{s}", .{ @errorName(err), usage });
        return 2;
    };
    const paths = try Paths.init(env.arena, env.home, env.cwd, parsed.flags);
    const launchd = Launchd{ .env = env, .label = paths.label };
    return switch (parsed.command) {
        .install => install(env, launchd, paths, parsed),
        .upgrade => upgrade(env, launchd, paths, parsed.flags),
        .uninstall => uninstall(env, launchd, paths),
        .start => start(env, launchd, paths, parsed.flags.wait),
        .stop => stop(env, launchd, paths),
        .restart => restart(env, launchd, paths, parsed.flags.wait),
        .status => status(env, launchd, paths),
    };
}

const Launchd = struct {
    env: Env,
    label: []const u8,

    fn domain(self: Launchd) ![]const u8 {
        return std.fmt.allocPrint(self.env.arena, "gui/{d}", .{std.c.getuid()});
    }

    fn target(self: Launchd) ![]const u8 {
        return std.fmt.allocPrint(self.env.arena, "gui/{d}/{s}", .{ std.c.getuid(), self.label });
    }

    const Result = struct { ok: bool, stdout: []const u8, stderr: []const u8 };

    fn launchctl(self: Launchd, argv_tail: []const []const u8) !Result {
        var argv: std.ArrayListUnmanaged([]const u8) = .empty;
        try argv.append(self.env.arena, "/bin/launchctl");
        try argv.appendSlice(self.env.arena, argv_tail);
        const result = try std.process.run(self.env.arena, self.env.io, .{ .argv = argv.items, .stdout_limit = .limited(1 << 20), .stderr_limit = .limited(1 << 20) });
        const ok = switch (result.term) {
            .exited => |code| code == 0,
            else => false,
        };
        return .{ .ok = ok, .stdout = result.stdout, .stderr = result.stderr };
    }

    /// Null when the service is not loaded.
    fn print(self: Launchd) !?LaunchdState {
        const result = try self.launchctl(&.{ "print", try self.target() });
        if (!result.ok) return null;
        return parseLaunchctlPrint(result.stdout);
    }

    fn bootstrap(self: Launchd, plist: []const u8) !void {
        const result = try self.launchctl(&.{ "bootstrap", try self.domain(), plist });
        if (!result.ok) {
            try self.env.out.print("launchctl bootstrap failed: {s}", .{result.stderr});
            return error.LaunchctlFailed;
        }
    }

    fn bootout(self: Launchd) !void {
        const result = try self.launchctl(&.{ "bootout", try self.target() });
        // "No such process" / not loaded: nothing to stop.
        if (!result.ok and try self.print() != null) {
            try self.env.out.print("launchctl bootout failed: {s}", .{result.stderr});
            return error.LaunchctlFailed;
        }
    }

    fn kickstart(self: Launchd) !void {
        const result = try self.launchctl(&.{ "kickstart", try self.target() });
        if (!result.ok) {
            try self.env.out.print("launchctl kickstart failed: {s}", .{result.stderr});
            return error.LaunchctlFailed;
        }
    }
};

/// Where `stats` without `--listen` reaches the agent installed under the
/// default label (`unix:PATH` when it has a socket); null when none is
/// installed.
pub fn installedListen(env: Env) ?[]const u8 {
    const paths = Paths.init(env.arena, env.home, env.cwd, .{}) catch return null;
    const installed = (readInstalled(env, paths) catch return null) orelse return null;
    const options = vm_host.parseServeVmArgs(installed.serveArgs()) catch return null;
    return vm_host.clientAddress(env.arena, options) catch null;
}

/// The Bazel flags that send remote execution and caching to the daemon
/// `options` describes: its socket when it has one.
pub fn bazelFlags(arena: std.mem.Allocator, options: vm_host.ServeVmOptions) ![]const u8 {
    const target = if (options.listen_unix) |path|
        try std.fmt.allocPrint(arena, "unix:{s}", .{path})
    else
        try std.fmt.allocPrint(arena, "grpc://{s}", .{options.listen orelse return error.NoListener});
    return std.fmt.allocPrint(arena, "--remote_executor={s} --remote_cache={s}", .{ target, target });
}

fn readInstalled(env: Env, paths: Paths) !?Installed {
    const text = std.Io.Dir.cwd().readFileAlloc(env.io, paths.plist, env.arena, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    return try parsePlist(env.arena, text);
}

fn install(env: Env, launchd: Launchd, paths: Paths, parsed: ParsedArgs) !u8 {
    const serve_args = normalizeServeArgs(env.arena, parsed.serve_args, env.cwd, paths.default_root, paths.default_socket) catch |err| {
        try env.out.print("service install: invalid serve-vm flags: {s}", .{@errorName(err)});
        if (unix_socket.describeError(err)) |text| try env.out.print(" ({s})", .{text});
        try env.out.writeAll("\n");
        return 2;
    };
    try warnAboutSecrets(env, serve_args);
    return installWith(env, launchd, paths, paths.binary, paths.log, serve_args, parsed.flags.wait);
}

/// Copies this binary to `binary`, writes the plist, and (re)loads it.
fn installWith(env: Env, launchd: Launchd, paths: Paths, binary: []const u8, log: []const u8, serve_args: []const []const u8, wait: bool) !u8 {
    const self_path = try std.process.executablePathAlloc(env.io, env.arena);
    if (!std.mem.eql(u8, self_path, binary)) {
        try std.Io.Dir.cwd().createDirPath(env.io, std.fs.path.dirname(binary).?);
        // Atomic replace: a running daemon keeps its old file.
        try std.Io.Dir.copyFileAbsolute(self_path, binary, env.io, .{});
    }
    try std.Io.Dir.cwd().createDirPath(env.io, std.fs.path.dirname(log).?);
    try std.Io.Dir.cwd().createDirPath(env.io, std.fs.path.dirname(paths.plist).?);

    var argv: std.ArrayListUnmanaged([]const u8) = .empty;
    try argv.appendSlice(env.arena, &.{ binary, "serve-vm" });
    try argv.appendSlice(env.arena, serve_args);
    const plist = try renderPlist(env.arena, .{ .label = paths.label, .program_arguments = argv.items, .log = log });

    if (try launchd.print() != null) {
        try env.out.print("stopping the running {s} to apply the new configuration\n", .{paths.label});
        if (try stopLoaded(env, launchd) != 0) return 1;
    }
    try writeFileAtomic(env, paths.plist, plist);
    try env.out.print(
        \\installed {s}
        \\  plist   {s}
        \\  binary  {s}
        \\  log     {s}
        \\  flags
    , .{ paths.label, paths.plist, binary, log });
    for (serve_args) |arg| try env.out.print(" {s}", .{arg});
    try env.out.writeAll("\n");
    try launchd.bootstrap(paths.plist);
    if (!wait) return 0;
    return waitUntilServing(env, launchd, paths);
}

fn upgrade(env: Env, launchd: Launchd, paths: Paths, flags: ServiceFlags) !u8 {
    const installed = (try readInstalled(env, paths)) orelse return notInstalled(env, paths);
    const binary = installed.program_arguments[0];
    try env.out.print("upgrading {s}: copying this binary to {s}, keeping the flags\n", .{ paths.label, binary });
    return installWith(env, launchd, paths, binary, installed.log orelse paths.log, installed.serveArgs(), flags.wait);
}

fn uninstall(env: Env, launchd: Launchd, paths: Paths) !u8 {
    if (try launchd.print() != null) {
        if (try stopLoaded(env, launchd) != 0) return 1;
    }
    std.Io.Dir.cwd().deleteFile(env.io, paths.plist) catch |err| switch (err) {
        error.FileNotFound => {
            try env.out.print("{s} is not installed ({s} does not exist)\n", .{ paths.label, paths.plist });
            return 0;
        },
        else => |e| return e,
    };
    try env.out.print("uninstalled {s}: removed {s}; the binary, --root and log are left in place\n", .{ paths.label, paths.plist });
    return 0;
}

fn start(env: Env, launchd: Launchd, paths: Paths, wait: bool) !u8 {
    if (try launchd.print()) |state| {
        if (state.running) {
            try env.out.print("{s} is already running (pid {d})\n", .{ paths.label, state.pid orelse 0 });
            return 0;
        }
        try launchd.kickstart();
    } else {
        if (try readInstalled(env, paths) == null) return notInstalled(env, paths);
        try launchd.bootstrap(paths.plist);
    }
    if (!wait) return 0;
    return waitUntilServing(env, launchd, paths);
}

fn stop(env: Env, launchd: Launchd, paths: Paths) !u8 {
    if (try launchd.print() == null) {
        try env.out.print("{s} is not loaded\n", .{paths.label});
        return 0;
    }
    return stopLoaded(env, launchd);
}

fn restart(env: Env, launchd: Launchd, paths: Paths, wait: bool) !u8 {
    if (try readInstalled(env, paths) == null) return notInstalled(env, paths);
    if (try launchd.print() != null) {
        if (try stopLoaded(env, launchd) != 0) return 1;
    }
    return start(env, launchd, paths, wait);
}

/// `launchctl bootout` (SIGTERM; the daemon flushes the guest CAS), then
/// waits for the process to be gone.
fn stopLoaded(env: Env, launchd: Launchd) !u8 {
    const state = (try launchd.print()) orelse return 0;
    const started = std.Io.Clock.awake.now(env.io);
    try launchd.bootout();
    if (state.pid) |pid| {
        try env.out.print("stopping {s} (pid {d}): SIGTERM, the guest CAS is flushed before exit\n", .{ launchd.label, pid });
        const deadline_ms = (exit_timeout_s + 15) * 1000;
        while (processAlive(pid)) {
            if (started.durationTo(std.Io.Clock.awake.now(env.io)).toMilliseconds() > deadline_ms) {
                try env.out.print("pid {d} is still alive after {d} s\n", .{ pid, deadline_ms / 1000 });
                return 1;
            }
            try env.io.sleep(.fromMilliseconds(100), .awake);
        }
    }
    const elapsed = started.durationTo(std.Io.Clock.awake.now(env.io)).toMilliseconds();
    try env.out.print("stopped {s} in {f}\n", .{ launchd.label, cli_stats.Duration{ .ms = @intCast(elapsed) } });
    return 0;
}

fn processAlive(pid: u32) bool {
    std.posix.kill(@intCast(pid), @enumFromInt(0)) catch |err| return err == error.PermissionDenied;
    return true;
}

/// Until launchd runs the daemon, it holds the root lock, and the port
/// answers GetCapabilities: the port alone could be another daemon's.
fn waitUntilServing(env: Env, launchd: Launchd, paths: Paths) !u8 {
    const installed = (try readInstalled(env, paths)) orelse return notInstalled(env, paths);
    const options = try vm_host.parseServeVmArgs(installed.serveArgs());
    const address = try vm_host.clientAddress(env.arena, options);
    const started = std.Io.Clock.awake.now(env.io);
    try env.out.print("waiting for {s} to serve on {s} (a first start also unpacks the VM and formats the CAS image)\n", .{ paths.label, address });
    while (started.durationTo(std.Io.Clock.awake.now(env.io)).toMilliseconds() < start_wait_ms) {
        if (try launchd.print()) |state| {
            if (state.pid) |pid| {
                const lock = try probeRoot(env, options.root);
                if (lock != null and lock.?.held and lock.?.pid == pid and cli_stats.answersCapabilities(env.io, env.arena, address)) {
                    try env.out.print("{s} is serving on {s} (pid {d})\n", .{ paths.label, address, pid });
                    try env.out.print("  bazel flags  {s}\n", .{try bazelFlags(env.arena, options)});
                    return 0;
                }
            }
        }
        try env.io.sleep(.fromMilliseconds(500), .awake);
    }
    try env.out.print("{s} did not start serving within {d} s; see `service status` and {s}\n", .{ paths.label, start_wait_ms / 1000, installed.log orelse paths.log });
    return 1;
}

fn probeRoot(env: Env, root: []const u8) !?root_lock.Probe {
    var dir = std.Io.Dir.cwd().openDir(env.io, root, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    defer dir.close(env.io);
    return root_lock.probe(env.io, dir);
}

fn status(env: Env, launchd: Launchd, paths: Paths) !u8 {
    const out = env.out;
    const installed = (try readInstalled(env, paths)) orelse {
        try out.print("{s}: not installed ({s} does not exist)\n", .{ paths.label, paths.plist });
        return 3;
    };
    const options = try vm_host.parseServeVmArgs(installed.serveArgs());
    const state = try launchd.print();
    if (state) |s| {
        if (s.running) {
            try out.print("{s}: loaded, running, pid {d}\n", .{ paths.label, s.pid orelse 0 });
        } else {
            try out.print("{s}: loaded, not running (last exit code {s})\n", .{ paths.label, s.last_exit orelse "unknown" });
        }
    } else {
        try out.print("{s}: installed, not loaded (stopped; `service start` loads it)\n", .{paths.label});
    }
    const address = try vm_host.clientAddress(env.arena, options);
    const answering = cli_stats.answersCapabilities(env.io, env.arena, address);
    if (options.listen_unix) |path| {
        try out.print("  socket     {s} ({s})\n", .{ path, answerText(answering) });
    }
    if (options.listen) |listen| {
        const tcp_answering = if (options.listen_unix == null) answering else cli_stats.answersCapabilities(env.io, env.arena, listen);
        try out.print("  listen     {s} ({s})\n", .{ listen, answerText(tcp_answering) });
    } else {
        try out.writeAll("  listen     no TCP port\n");
    }
    try out.print("  bazel      {s}\n", .{try bazelFlags(env.arena, options)});
    try out.print("  upstream   {s}\n", .{options.upstream orelse "none (local only)"});
    if (options.scheduler) {
        try out.print("  mode       scheduler on, {s}\n", .{if (options.execution_mode) |mode| mode.name() else "remote-first"});
    } else {
        try out.writeAll("  mode       scheduler off (every action runs locally)\n");
    }
    try out.print("  root       {s}\n", .{options.root});
    if (try probeRoot(env, options.root)) |lock| {
        if (lock.held) {
            const now_ns = std.Io.Clock.real.now(env.io).nanoseconds;
            const since_ms: u64 = if (lock.since) |since| @intCast(@max(@divTrunc(now_ns - since.nanoseconds, std.time.ns_per_ms), 0)) else 0;
            try out.print("  uptime     {f} (root locked by pid {d})\n", .{ cli_stats.Duration{ .ms = since_ms }, lock.pid orelse 0 });
            if (state != null and state.?.pid != null and lock.pid != state.?.pid) {
                try out.print("  warning    the root is locked by pid {d}, not by the agent; another daemon is using it\n", .{lock.pid orelse 0});
            }
        }
    }
    try out.print("  binary     {s}\n", .{installed.program_arguments[0]});
    try out.print("  plist      {s}\n", .{paths.plist});
    try out.print("  log        {s}\n", .{installed.log orelse "(none)"});
    const running = state != null and state.?.running;
    return if (running and answering) 0 else 1;
}

fn answerText(answering: bool) []const u8 {
    return if (answering) "answers GetCapabilities" else "not answering";
}

fn notInstalled(env: Env, paths: Paths) !u8 {
    try env.out.print("{s} is not installed ({s} does not exist); run `service install` first\n", .{ paths.label, paths.plist });
    return 3;
}

/// The plist is world-readable on disk; a key in a flag would sit there.
fn warnAboutSecrets(env: Env, serve_args: []const []const u8) !void {
    for (serve_args) |arg| {
        var lower_buffer: [256]u8 = undefined;
        const lower = std.ascii.lowerString(&lower_buffer, arg[0..@min(arg.len, lower_buffer.len)]);
        inline for (.{ "api-key", "apikey", "token", "password", "authorization" }) |word| {
            if (std.mem.indexOf(u8, lower, word) != null) {
                try env.out.print("warning: a flag looks like it carries a credential; flags are stored in the plist. Bazel sends credentials per request, the daemon needs none.\n", .{});
                return;
            }
        }
    }
}

fn writeFileAtomic(env: Env, path: []const u8, data: []const u8) !void {
    const temp = try std.fmt.allocPrint(env.arena, "{s}.tmp", .{path});
    try std.Io.Dir.cwd().writeFile(env.io, .{ .sub_path = temp, .data = data });
    try std.Io.Dir.cwd().rename(temp, std.Io.Dir.cwd(), path, env.io);
}

// --- Tests ---------------------------------------------------------------

const testing = std.testing;

test "parseArgs splits service flags from serve-vm flags" {
    const parsed = try parseArgs(&.{ "install", "--label=dev.actiond.test-1", "--log=/tmp/x.log", "--no-wait", "--listen=127.0.0.1:8831", "--label=not-a-service-flag-anymore" });
    try testing.expectEqual(Command.install, parsed.command);
    try testing.expectEqualStrings("dev.actiond.test-1", parsed.flags.label);
    try testing.expectEqualStrings("/tmp/x.log", parsed.flags.log.?);
    try testing.expect(!parsed.flags.wait);
    // Service flags come first; from the first other flag on, all are serve-vm's.
    try testing.expectEqual(@as(usize, 2), parsed.serve_args.len);
    try testing.expectEqualStrings("--listen=127.0.0.1:8831", parsed.serve_args[0]);

    try testing.expectEqual(Command.status, (try parseArgs(&.{"status"})).command);
    try testing.expectEqualStrings(default_label, (try parseArgs(&.{"stop"})).flags.label);
    try testing.expectError(error.UnknownServiceArgument, parseArgs(&.{ "stop", "--listen=1.2.3.4:1" }));
    try testing.expectError(error.UnknownServiceCommand, parseArgs(&.{"reload"}));
    try testing.expectError(error.MissingServiceCommand, parseArgs(&.{}));
    try testing.expectError(error.InvalidLabel, parseArgs(&.{ "status", "--label=../../evil" }));
    try testing.expectError(error.InvalidLabel, parseArgs(&.{ "status", "--label=" }));
}

test "normalizeServeArgs writes --name=value, absolutizes paths, defaults --root and validates" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const socket = "/Users/me/.actiond/actiond.sock";
    const args = try normalizeServeArgs(arena, &.{ "--listen", "127.0.0.1:8831", "--cas-image", "my cas/cas.ext4", "--upstream-echo-check", "--upstream=remote.buildbuddy.io:443", "--scheduler=on" }, "/Users/me/work dir", "/Users/me/Library/Caches/actiond/vm", socket);
    try testing.expectEqual(@as(usize, 7), args.len);
    try testing.expectEqualStrings("--listen=127.0.0.1:8831", args[0]);
    try testing.expectEqualStrings("--cas-image=/Users/me/work dir/my cas/cas.ext4", args[1]);
    try testing.expectEqualStrings("--upstream-echo-check=true", args[2]);
    try testing.expectEqualStrings("--root=/Users/me/Library/Caches/actiond/vm", args[5]);
    try testing.expectEqualStrings("--listen-unix=/Users/me/.actiond/actiond.sock", args[6]);

    const explicit = try normalizeServeArgs(arena, &.{ "--root=../vm", "--listen-unix", "run/a.sock" }, "/a/b", "/unused", "/unused/s.sock");
    try testing.expectEqual(@as(usize, 2), explicit.len);
    try testing.expectEqualStrings("--root=/a/vm", explicit[0]);
    try testing.expectEqualStrings("--listen-unix=/a/b/run/a.sock", explicit[1]);

    try testing.expectError(error.UnknownServeArgument, normalizeServeArgs(arena, &.{"--frobnicate=1"}, "/", "/r", socket));
    try testing.expectError(error.MissingServeArgumentValue, normalizeServeArgs(arena, &.{"--listen"}, "/", "/r", socket));
    try testing.expectError(error.ExecutionModeRequiresScheduler, normalizeServeArgs(arena, &.{"--execution-mode=local-first"}, "/", "/r", socket));
    try testing.expectError(error.UnknownServeArgument, normalizeServeArgs(arena, &.{"serve-vm"}, "/", "/r", socket));
}

test "bazelFlags send Bazel to the socket when there is one, else to the TCP port" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try testing.expectEqualStrings(
        "--remote_executor=unix:/Users/me/.actiond/actiond.sock --remote_cache=unix:/Users/me/.actiond/actiond.sock",
        try bazelFlags(arena, try vm_host.parseServeVmArgs(&.{ "--listen=127.0.0.1:8831", "--listen-unix=/Users/me/.actiond/actiond.sock" })),
    );
    // A TCP-only plist (what `upgrade` keeps from an older install).
    try testing.expectEqualStrings(
        "--remote_executor=grpc://127.0.0.1:8980 --remote_cache=grpc://127.0.0.1:8980",
        try bazelFlags(arena, try vm_host.parseServeVmArgs(&.{"--root=/r"})),
    );
}

test "install defaults to the socket alone; --listen adds a TCP port" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const paths = try Paths.init(arena, "/Users/me", "/cwd", .{});

    const socket_only = try vm_host.parseServeVmArgs(try normalizeServeArgs(arena, &.{}, "/cwd", paths.default_root, paths.default_socket));
    try testing.expectEqual(@as(?[]const u8, null), socket_only.listen);
    try testing.expectEqualStrings("/Users/me/.actiond/actiond.sock", socket_only.listen_unix.?);

    const both = try vm_host.parseServeVmArgs(try normalizeServeArgs(arena, &.{"--listen=127.0.0.1:8831"}, "/cwd", paths.default_root, paths.default_socket));
    try testing.expectEqualStrings("127.0.0.1:8831", both.listen.?);
    try testing.expectEqualStrings("/Users/me/.actiond/actiond.sock", both.listen_unix.?);

    // A home too deep for a socket path fails at install, not at start.
    var deep_home: [unix_socket.max_path_len]u8 = undefined;
    @memset(&deep_home, 'h');
    deep_home[0] = '/';
    const deep = try Paths.init(arena, &deep_home, "/cwd", .{});
    try testing.expectError(error.UnixSocketPathTooLong, normalizeServeArgs(arena, &.{}, "/cwd", deep.default_root, deep.default_socket));

    // The plist carries the socket flag through a round trip.
    const argv = try std.mem.concat(arena, []const u8, &.{ &.{ paths.binary, "serve-vm" }, try normalizeServeArgs(arena, &.{}, "/cwd", paths.default_root, paths.default_socket) });
    const text = try renderPlist(arena, .{ .label = default_label, .program_arguments = argv, .log = paths.log });
    try testing.expect(std.mem.indexOf(u8, text, "<string>--listen-unix=/Users/me/.actiond/actiond.sock</string>") != null);
    try testing.expect(std.mem.indexOf(u8, text, "--listen=") == null);
    const reparsed = try vm_host.parseServeVmArgs((try parsePlist(arena, text)).serveArgs());
    try testing.expectEqualStrings("/Users/me/.actiond/actiond.sock", reparsed.listen_unix.?);
    try testing.expectEqual(@as(?[]const u8, null), reparsed.listen);
}

test "Paths default under the home directory and follow the overrides" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const defaults = try Paths.init(arena, "/Users/me", "/cwd", .{});
    try testing.expectEqualStrings("/Users/me/Library/LaunchAgents/dev.actiond.plist", defaults.plist);
    try testing.expectEqualStrings("/Users/me/Library/Application Support/actiond/darwin-actiond", defaults.binary);
    try testing.expectEqualStrings("/Users/me/Library/Logs/actiond/dev.actiond.log", defaults.log);
    try testing.expectEqualStrings("/Users/me/Library/Caches/actiond/vm", defaults.default_root);
    try testing.expectEqualStrings("/Users/me/.actiond/actiond.sock", defaults.default_socket);

    const custom = try Paths.init(arena, "/Users/me", "/tmp/t", .{ .label = "dev.actiond.test-7", .install_dir = "inst", .log = "logs/a.log", .launch_agents_dir = "/tmp/t/agents" });
    try testing.expectEqualStrings("/tmp/t/agents/dev.actiond.test-7.plist", custom.plist);
    try testing.expectEqualStrings("/tmp/t/inst/darwin-actiond", custom.binary);
    try testing.expectEqualStrings("/tmp/t/logs/a.log", custom.log);
}

test "the plist escapes XML, keeps paths with spaces whole, and parses back" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const program = [_][]const u8{
        "/Users/me/Library/Application Support/actiond/darwin-actiond",
        "serve-vm",
        "--root=/Users/me/My Caches/vm",
        "--routing-policy=local-only-mnemonic = Genrule; remote-only-target-prefix = //a<b>&\"c'",
    };
    const text = try renderPlist(arena, .{ .label = "dev.actiond.test-1", .program_arguments = &program, .log = "/Users/me/Library/Logs/actiond/a & b.log" });
    try testing.expect(std.mem.indexOf(u8, text, "<string>--routing-policy=local-only-mnemonic = Genrule; remote-only-target-prefix = //a&lt;b&gt;&amp;&quot;c&apos;</string>") != null);
    try testing.expect(std.mem.indexOf(u8, text, "<string>/Users/me/Library/Application Support/actiond/darwin-actiond</string>") != null);
    try testing.expect(std.mem.indexOf(u8, text, "<key>SuccessfulExit</key>\n    <false/>") != null);
    try testing.expect(std.mem.indexOf(u8, text, "<key>ExitTimeOut</key>\n  <integer>120</integer>") != null);
    try testing.expect(std.mem.indexOf(u8, text, "<key>RunAtLoad</key>\n  <true/>") != null);
    // No raw markup characters from a value reach the document.
    try testing.expect(std.mem.indexOf(u8, text, "//a<b") == null);

    const parsed = try parsePlist(arena, text);
    try testing.expectEqual(program.len, parsed.program_arguments.len);
    for (program, parsed.program_arguments) |expected, actual| try testing.expectEqualStrings(expected, actual);
    try testing.expectEqualStrings("/Users/me/Library/Logs/actiond/a & b.log", parsed.log.?);
    try testing.expectEqual(@as(usize, 2), parsed.serveArgs().len);

    try testing.expectError(error.InvalidPlist, parsePlist(arena, "<plist/>"));
    try testing.expectError(error.InvalidPlist, parsePlist(arena, "<key>ProgramArguments</key><array><string>a&bogus;</string><string>serve-vm</string></array>"));
}

test "parseLaunchctlPrint reads the service's own state, pid and last exit code" {
    const running =
        "gui/501/dev.actiond = {\n" ++
        "\tactive count = 1\n" ++
        "\tpath = /Users/me/Library/LaunchAgents/dev.actiond.plist\n" ++
        "\tstate = running\n" ++
        "\n" ++
        "\tprogram = /Users/me/Library/Application Support/actiond/darwin-actiond\n" ++
        "\tenvironment = {\n" ++
        "\t\tpid = 1\n" ++
        "\t\tstate = waiting\n" ++
        "\t}\n" ++
        "\tpid = 4242\n" ++
        "\tlast exit code = (never exited)\n" ++
        "}\n";
    const state = parseLaunchctlPrint(running);
    try testing.expect(state.running);
    try testing.expectEqual(@as(?u32, 4242), state.pid);
    try testing.expectEqualStrings("(never exited)", state.last_exit.?);

    const exited = parseLaunchctlPrint("gui/501/x = {\n\tstate = not running\n\tlast exit code = 1\n}\n");
    try testing.expect(!exited.running);
    try testing.expectEqual(@as(?u32, null), exited.pid);
    try testing.expectEqualStrings("1", exited.last_exit.?);
}
