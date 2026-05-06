const std = @import("std");
const builtin = @import("builtin");
const debug = @import("debug.zig");

const c = @cImport({
    @cInclude("unistd.h");
    @cInclude("sys/wait.h");
    @cInclude("signal.h");
});

/// Get environment variable using C library
fn getEnv(name: [:0]const u8) ?[]const u8 {
    const result = std.c.getenv(name.ptr);
    if (result) |ptr| {
        return std.mem.span(ptr);
    }
    return null;
}

/// Write data to system clipboard using fork/exec
pub fn writeToClipboard(data: []const u8) !void {
    const os = builtin.os.tag;

    switch (os) {
        .macos => try writeClipboardCmd("pbcopy", data),
        .linux => try writeClipboardLinux(data),
        .windows => return error.UnsupportedPlatform,
        else => return error.UnsupportedPlatform,
    }

    debug.log("Wrote {} bytes to clipboard", .{data.len});
}

/// Clear clipboard
pub fn clearClipboard() !void {
    debug.log("Clearing clipboard", .{});

    const os = builtin.os.tag;

    switch (os) {
        .macos => try writeClipboardCmd("pbcopy", ""),
        .linux => try clearClipboardLinux(),
        .windows => return error.UnsupportedPlatform,
        else => return error.UnsupportedPlatform,
    }
}

/// Spawn detached process to clear clipboard after delay
pub fn spawnClearProcess(allocator: std.mem.Allocator, delay_seconds: u32) !void {
    _ = allocator;
    debug.log("Spawning clipboard clear process, delay: {}s", .{delay_seconds});

    // Fork a child process
    const pid = c.fork();
    if (pid < 0) {
        return error.ForkFailed;
    }

    if (pid == 0) {
        // Child process - sleep then clear
        _ = c.sleep(delay_seconds);

        // Clear clipboard
        clearClipboard() catch {};

        // Exit child
        c._exit(0);
    }
    // Parent process continues - don't wait for child (detached)
}

/// Write to clipboard using fork/exec
fn writeClipboardCmd(cmd: [*:0]const u8, data: []const u8) !void {
    // Create a pipe for stdin
    var pipe_fds: [2]c_int = undefined;
    if (c.pipe(&pipe_fds) != 0) {
        return error.PipeFailed;
    }

    const pid = c.fork();
    if (pid < 0) {
        _ = c.close(pipe_fds[0]);
        _ = c.close(pipe_fds[1]);
        return error.ForkFailed;
    }

    if (pid == 0) {
        // Child process
        // Close write end of pipe
        _ = c.close(pipe_fds[1]);

        // Redirect stdin to read end of pipe
        _ = c.dup2(pipe_fds[0], c.STDIN_FILENO);
        _ = c.close(pipe_fds[0]);

        // Execute the command
        const argv = [_:null]?[*:0]const u8{ cmd, null };
        _ = c.execvp(cmd, @ptrCast(&argv));
        c._exit(1);
    }

    // Parent process
    // Close read end of pipe
    _ = c.close(pipe_fds[0]);

    // Write data to pipe
    if (data.len > 0) {
        _ = c.write(pipe_fds[1], data.ptr, data.len);
    }

    // Close write end of pipe
    _ = c.close(pipe_fds[1]);

    // Wait for child
    var status: c_int = 0;
    _ = c.waitpid(pid, &status, 0);
}

fn writeClipboardLinux(data: []const u8) !void {
    // Check for Wayland
    const is_wayland = getEnv("WAYLAND_DISPLAY") != null;

    if (is_wayland) {
        // Try wl-copy first
        writeClipboardCmdArgs(&[_:null]?[*:0]const u8{ "wl-copy", null }, data) catch {};
        return;
    }

    // Try xclip
    writeClipboardCmdArgs(&[_:null]?[*:0]const u8{ "xclip", "-selection", "clipboard", null }, data) catch {
        // Try xsel
        try writeClipboardCmdArgs(&[_:null]?[*:0]const u8{ "xsel", "--clipboard", "--input", null }, data);
    };
}

fn writeClipboardCmdArgs(argv: [*:null]const ?[*:0]const u8, data: []const u8) !void {
    // Create a pipe for stdin
    var pipe_fds: [2]c_int = undefined;
    if (c.pipe(&pipe_fds) != 0) {
        return error.PipeFailed;
    }

    const pid = c.fork();
    if (pid < 0) {
        _ = c.close(pipe_fds[0]);
        _ = c.close(pipe_fds[1]);
        return error.ForkFailed;
    }

    if (pid == 0) {
        // Child process
        _ = c.close(pipe_fds[1]);
        _ = c.dup2(pipe_fds[0], c.STDIN_FILENO);
        _ = c.close(pipe_fds[0]);

        // Execute the command
        _ = c.execvp(argv[0].?, @ptrCast(argv));
        c._exit(1);
    }

    // Parent process
    _ = c.close(pipe_fds[0]);

    if (data.len > 0) {
        _ = c.write(pipe_fds[1], data.ptr, data.len);
    }

    _ = c.close(pipe_fds[1]);

    var status: c_int = 0;
    _ = c.waitpid(pid, &status, 0);
}

fn clearClipboardLinux() !void {
    // Check for Wayland
    const is_wayland = getEnv("WAYLAND_DISPLAY") != null;

    if (is_wayland) {
        // Try wl-copy -c
        runCommandNoStdin(&[_:null]?[*:0]const u8{ "wl-copy", "-c", null }) catch {};
        return;
    }

    // Try xclip with empty input
    writeClipboardCmdArgs(&[_:null]?[*:0]const u8{ "xclip", "-selection", "clipboard", null }, "") catch {
        // Try xsel --delete
        try runCommandNoStdin(&[_:null]?[*:0]const u8{ "xsel", "--clipboard", "--delete", null });
    };
}

fn runCommandNoStdin(argv: [*:null]const ?[*:0]const u8) !void {
    const pid = c.fork();
    if (pid < 0) {
        return error.ForkFailed;
    }

    if (pid == 0) {
        // Child process
        _ = c.execvp(argv[0].?, @ptrCast(argv));
        c._exit(1);
    }

    // Parent process - wait for child
    var status: c_int = 0;
    _ = c.waitpid(pid, &status, 0);
}

test "clipboard module compiles" {
    // Just verify the module compiles
    _ = writeToClipboard;
    _ = clearClipboard;
    _ = spawnClearProcess;
}
