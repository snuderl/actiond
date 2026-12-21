const std = @import("std");
const Io = std.Io;
const actiond = @import("actiond");
const embedded_assets = @import("actiond_embedded_assets");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    if (args.len > 1 and std.mem.eql(u8, args[1], "serve-vm")) {
        const options = try actiond.vm_host.parseServeVmArgsOrExplain(args[2..]);
        // Every Bazel connection holds a socket and a vsock stream; the
        // default soft limit (256) is too low for a daemon shared by several
        // Bazel servers.
        std.process.raiseFileDescriptorLimit();
        return actiond.darwin_vm_host.serve(io, std.heap.smp_allocator, options, embedded_assets);
    }

    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer = Io.File.stdout().writerStreaming(io, &stdout_buffer);
    const stdout = &stdout_writer.interface;
    defer stdout.flush() catch {};

    if (args.len > 1 and (std.mem.eql(u8, args[1], "service") or std.mem.eql(u8, args[1], "stats"))) {
        const env: actiond.service.Env = .{
            .io = io,
            .arena = arena,
            .home = init.environ_map.get("HOME") orelse return error.HomeNotSet,
            .cwd = try std.process.currentPathAlloc(io, arena),
            .out = stdout,
        };
        const code: u8 = if (std.mem.eql(u8, args[1], "service"))
            try actiond.service.run(env, args[2..])
        else
            runStats(env, args[2..]);
        stdout.flush() catch {};
        if (code != 0) std.process.exit(code);
        return;
    }

    try stdout.print(
        \\darwin-actiond zig={s} bazel={s}
        \\usage:
        \\  darwin-actiond serve-vm [--kernel=/path/Image[.zst]] [--initramfs=/path/initramfs.cpio[.zst]] [--runtime-image=/path/runtimes.sqfs] [--cas-image=/path/cas.ext4] [--listen=127.0.0.1:8980] [--listen-unix=/path/dir/actiond.sock] [--root=/tmp/actiond-vm] [--actiondfs-stats-path=/path/stats.txt] [--default-libc=glibc2.35] [--default-shell=bash]
        \\      --listen-unix serves on a Unix socket in a directory only you can reach (mode 0700);
        \\      with it and no --listen, no TCP port is opened.
        \\{s}{s}
    , .{
        actiond.version.zig,
        actiond.version.bazel,
        actiond.service.usage,
        actiond.cli_stats.usage,
    });
}

fn runStats(env: actiond.service.Env, args: []const []const u8) u8 {
    const parsed = actiond.cli_stats.parseArgs(args) catch |err| {
        env.out.print("stats: {s}\nusage:\n{s}", .{ @errorName(err), actiond.cli_stats.usage }) catch {};
        return 2;
    };
    const default_listen = actiond.service.installedListen(env) orelse actiond.service.default_listen;
    actiond.cli_stats.run(env.io, env.arena, parsed, default_listen, env.out) catch return 1;
    return 0;
}
