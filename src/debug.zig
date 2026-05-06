const std = @import("std");

var debug_enabled: bool = false;

/// Enable or disable debug logging
pub fn setEnabled(enabled: bool) void {
    debug_enabled = enabled;
}

/// Check if debug logging is enabled
pub fn isEnabled() bool {
    return debug_enabled;
}

/// Log a debug message (only if debug is enabled)
pub fn log(comptime fmt: []const u8, args: anytype) void {
    if (debug_enabled) {
        std.debug.print("[DEBUG] " ++ fmt ++ "\n", args);
    }
}

/// Log with source location
pub fn logWithLocation(comptime src: std.builtin.SourceLocation, comptime fmt: []const u8, args: anytype) void {
    if (debug_enabled) {
        std.debug.print("[DEBUG] {s}:{d}: " ++ fmt ++ "\n", .{ src.file, src.line } ++ args);
    }
}

/// Mask sensitive data in strings for logging
pub fn maskSensitive(data: []const u8) []const u8 {
    if (data.len == 0) return "(empty)";
    if (data.len <= 4) return "****";
    return "****";
}

/// Log hex dump of data (for debugging binary formats)
pub fn hexDump(label: []const u8, data: []const u8, max_len: usize) void {
    if (!debug_enabled) return;

    const len = @min(data.len, max_len);

    std.debug.print("[DEBUG] {s} ({d} bytes): ", .{ label, data.len });

    for (data[0..len]) |byte| {
        std.debug.print("{x:0>2} ", .{byte});
    }

    if (data.len > max_len) {
        std.debug.print("...", .{});
    }

    std.debug.print("\n", .{});
}

test "debug logging disabled by default" {
    try std.testing.expect(!isEnabled());
}

test "debug logging can be enabled" {
    setEnabled(true);
    try std.testing.expect(isEnabled());
    setEnabled(false);
    try std.testing.expect(!isEnabled());
}

test "maskSensitive" {
    try std.testing.expectEqualStrings("(empty)", maskSensitive(""));
    try std.testing.expectEqualStrings("****", maskSensitive("abc"));
    try std.testing.expectEqualStrings("****", maskSensitive("longer_password"));
}
