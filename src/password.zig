const std = @import("std");
const debug = @import("debug.zig");

const c = @cImport({
    @cInclude("unistd.h");
    @cInclude("sys/wait.h");
    @cInclude("sys/stat.h");
    @cInclude("termios.h");
});

/// Resolve password from various sources
pub fn resolvePassword(allocator: std.mem.Allocator, io: std.Io, source: ?[]const u8) ![]u8 {
    if (source) |s| {
        return resolvePasswordFromSource(allocator, io, s);
    }

    // No source specified, try interactive prompt
    return promptPassword(allocator);
}

/// Resolve password from a file or executable
fn resolvePasswordFromSource(allocator: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    debug.log("Resolving password from: {s}", .{path});

    const cwd = std.Io.Dir.cwd();

    // Check if path exists and get file info
    const file = cwd.openFile(io, path, .{}) catch |err| {
        debug.log("Failed to open password source: {}", .{err});
        return error.PasswordSourceNotFound;
    };
    defer file.close(io);

    // Use C stat to check file type
    var stat_buf: c.struct_stat = undefined;
    const path_z = try std.fmt.allocPrintSentinel(allocator, "{s}", .{path}, 0);
    defer allocator.free(path_z);

    if (c.stat(path_z.ptr, &stat_buf) != 0) {
        // Fall back to regular file read
        return readPasswordFromFile(allocator, io, file);
    }

    // Check if it's a named pipe (FIFO)
    if (c.S_ISFIFO(stat_buf.st_mode)) {
        debug.log("Password source is a named pipe", .{});
        return readPasswordFromFile(allocator, io, file);
    }

    // Check if it's executable
    if (stat_buf.st_mode & c.S_IXUSR != 0 or
        stat_buf.st_mode & c.S_IXGRP != 0 or
        stat_buf.st_mode & c.S_IXOTH != 0)
    {
        debug.log("Password source is an executable", .{});
        return executePasswordSource(allocator, path);
    }

    // Regular file
    debug.log("Password source is a regular file", .{});
    return readPasswordFromFile(allocator, io, file);
}

/// Read password from file
fn readPasswordFromFile(allocator: std.mem.Allocator, io: std.Io, file: std.Io.File) ![]u8 {
    var content_buf: [1024 * 1024]u8 = undefined;
    const bytes_read = file.readPositionalAll(io, &content_buf, 0) catch {
        return error.ReadFailed;
    };
    const content = content_buf[0..bytes_read];

    // Trim whitespace
    const trimmed = std.mem.trim(u8, content, " \t\r\n");

    if (trimmed.len == 0) {
        return error.EmptyPassword;
    }

    // Return trimmed content (allocate to exact size)
    return try allocator.dupe(u8, trimmed);
}

/// Execute a password source executable using fork/exec
fn executePasswordSource(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    const path_z = try std.fmt.allocPrintSentinel(allocator, "{s}", .{path}, 0);
    defer allocator.free(path_z);

    // Create a pipe for stdout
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
        // Close read end of pipe
        _ = c.close(pipe_fds[0]);

        // Redirect stdout to write end of pipe
        _ = c.dup2(pipe_fds[1], c.STDOUT_FILENO);
        _ = c.close(pipe_fds[1]);

        // Execute the command
        const argv = [_:null]?[*:0]const u8{ path_z.ptr, null };
        _ = c.execvp(path_z.ptr, @ptrCast(&argv));
        c._exit(1);
    }

    // Parent process
    // Close write end of pipe
    _ = c.close(pipe_fds[1]);

    // Read output from pipe
    var output_buf: [1024 * 1024]u8 = undefined;
    var total_read: usize = 0;

    while (total_read < output_buf.len) {
        const bytes_read = c.read(pipe_fds[0], &output_buf[total_read], output_buf.len - total_read);
        if (bytes_read <= 0) break;
        total_read += @intCast(bytes_read);
    }

    _ = c.close(pipe_fds[0]);

    // Wait for child
    var status: c_int = 0;
    _ = c.waitpid(pid, &status, 0);

    if (!c.WIFEXITED(status) or c.WEXITSTATUS(status) != 0) {
        return error.PasswordExecutableFailed;
    }

    const output = output_buf[0..total_read];

    // Trim whitespace
    const trimmed = std.mem.trim(u8, output, " \t\r\n");

    if (trimmed.len == 0) {
        return error.EmptyPassword;
    }

    return try allocator.dupe(u8, trimmed);
}

/// Prompt for password interactively (no echo)
fn promptPassword(allocator: std.mem.Allocator) ![]u8 {
    // Write prompt to stderr using C
    _ = c.write(c.STDERR_FILENO, "Enter password: ", 16);

    // Check if stdin is a tty
    if (c.isatty(c.STDIN_FILENO) != 0) {
        var original_termios: c.struct_termios = undefined;

        // Get current terminal settings
        if (c.tcgetattr(c.STDIN_FILENO, &original_termios) == 0) {
            // Disable echo
            var new_termios = original_termios;
            new_termios.c_lflag &= ~@as(c_uint, c.ECHO);

            _ = c.tcsetattr(c.STDIN_FILENO, c.TCSAFLUSH, &new_termios);

            defer {
                // Restore original settings
                _ = c.tcsetattr(c.STDIN_FILENO, c.TCSAFLUSH, &original_termios);
                _ = c.write(c.STDERR_FILENO, "\n", 1);
            }

            return readLineC(allocator);
        }
    }

    // Regular read (may show characters)
    return readLineC(allocator);
}

fn readLineC(allocator: std.mem.Allocator) ![]u8 {
    var line: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    errdefer line.deinit(allocator);

    while (true) {
        var byte: u8 = undefined;
        const bytes_read = c.read(c.STDIN_FILENO, &byte, 1);
        if (bytes_read <= 0) break;

        if (byte == '\n') break;
        if (byte == '\r') continue;

        try line.append(allocator, byte);
    }

    if (line.items.len == 0) {
        line.deinit(allocator);
        return error.EmptyPassword;
    }

    return line.toOwnedSlice(allocator);
}

test "readLineC basic" {
    // This test would need stdin mocking which is complex
    // Just verify the function exists
    _ = readLineC;
}
