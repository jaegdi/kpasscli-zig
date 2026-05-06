const std = @import("std");
const clipboard = @import("clipboard.zig");

const c = @cImport({
    @cInclude("unistd.h");
});

/// Write output to stdout
pub fn writeStdout(data: []const u8) !void {
    var written: usize = 0;
    while (written < data.len) {
        const result = c.write(c.STDOUT_FILENO, data.ptr + written, data.len - written);
        if (result < 0) return error.WriteFailed;
        written += @intCast(result);
    }
}

/// Write output to stdout with newline
pub fn writeStdoutLn(data: []const u8) !void {
    try writeStdout(data);
    _ = c.write(c.STDOUT_FILENO, "\n", 1);
}

/// Write output to clipboard
pub fn writeClipboard(data: []const u8) !void {
    try clipboard.writeToClipboard(data);
}

/// Format and print error message to stderr
pub fn writeError(comptime fmt: []const u8, args: anytype) void {
    std.debug.print("Error: " ++ fmt ++ "\n", args);
}

/// Print message to stderr (for non-error output like debug/info)
pub fn writeStderr(comptime fmt: []const u8, args: anytype) void {
    std.debug.print(fmt ++ "\n", args);
}

test "writeStdout" {
    // Just ensure it compiles - actual output testing is integration level
    _ = writeStdout;
    _ = writeStdoutLn;
    _ = writeClipboard;
    _ = writeError;
    _ = writeStderr;
}
