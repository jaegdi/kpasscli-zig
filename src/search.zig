const std = @import("std");
const kdbx = @import("kdbx/kdbx.zig");
const Entry = kdbx.Entry;
const Group = kdbx.Group;

/// Search options
pub const SearchOptions = struct {
    case_sensitive: bool = false,
    exact_match: bool = false,
};

/// Search result
pub const SearchResult = struct {
    path: []const u8,
    entry: *Entry,
};

/// Find entries matching the query
pub fn findEntry(
    allocator: std.mem.Allocator,
    root: *Group,
    query: []const u8,
    options: SearchOptions,
) !std.ArrayListUnmanaged(SearchResult) {
    var results: std.ArrayListUnmanaged(SearchResult) = .{ .items = &.{}, .capacity = 0 };
    errdefer {
        for (results.items) |r| {
            allocator.free(r.path);
        }
        results.deinit(allocator);
    }

    if (query.len == 0) {
        return results;
    }

    // Determine search mode
    if (std.mem.startsWith(u8, query, "/")) {
        // Absolute path search - strip leading "/" and root name if present
        var path = query[1..];
        // Skip root name prefix (e.g., "Root/" from "/Root/login/entry")
        if (std.mem.startsWith(u8, path, root.name)) {
            path = path[root.name.len..];
            if (path.len > 0 and path[0] == '/') {
                path = path[1..];
            }
        }
        try searchAbsolutePath(allocator, root, path, options, &results);
    } else if (std.mem.indexOf(u8, query, "/") != null) {
        // Relative path search
        const root_path = try std.fmt.allocPrint(allocator, "/{s}", .{root.name});
        defer allocator.free(root_path);
        try searchRelativePath(allocator, root, query, root_path, options, &results);
    } else {
        // Simple name search
        const root_path = try std.fmt.allocPrint(allocator, "/{s}", .{root.name});
        defer allocator.free(root_path);
        try searchByName(allocator, root, query, root_path, options, &results);
    }

    return results;
}

/// Search by absolute path (e.g., /Root/Banking/MyAccount)
fn searchAbsolutePath(
    allocator: std.mem.Allocator,
    root: *Group,
    path: []const u8,
    options: SearchOptions,
    results: *std.ArrayListUnmanaged(SearchResult),
) !void {
    var parts = std.mem.splitScalar(u8, path, '/');

    var current_group = root;
    var current_path: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer current_path.deinit(allocator);

    // Start with root name
    try current_path.append(allocator, '/');
    try current_path.appendSlice(allocator, root.name);

    // Navigate through groups
    while (parts.next()) |part| {
        if (part.len == 0) continue;

        // Check if this is the last part (entry name)
        const remaining = parts.rest();
        const is_last = remaining.len == 0 or std.mem.indexOfNone(u8, remaining, "/") == null;

        if (is_last) {
            // Search for entry in current group
            for (current_group.entries.items) |entry| {
                if (entry.getTitle()) |title| {
                    if (matchString(title, part, options)) {
                        try current_path.append(allocator, '/');
                        try current_path.appendSlice(allocator, title);

                        try results.append(allocator, SearchResult{
                            .path = try allocator.dupe(u8, current_path.items),
                            .entry = entry,
                        });
                    }
                }
            }
            break;
        }

        // Find matching group
        var found_group: ?*Group = null;
        for (current_group.groups.items) |group| {
            if (matchString(group.name, part, options)) {
                found_group = group;
                break;
            }
        }

        if (found_group) |group| {
            try current_path.append(allocator, '/');
            try current_path.appendSlice(allocator, group.name);
            current_group = group;
        } else {
            // Group not found
            return;
        }
    }
}

/// Search by relative path (e.g., Banking/MyAccount)
fn searchRelativePath(
    allocator: std.mem.Allocator,
    group: *Group,
    query: []const u8,
    current_path: []const u8,
    options: SearchOptions,
    results: *std.ArrayListUnmanaged(SearchResult),
) !void {
    // Split query into path components
    var parts_iter = std.mem.splitScalar(u8, query, '/');
    var parts: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer parts.deinit(allocator);

    while (parts_iter.next()) |part| {
        if (part.len > 0) {
            try parts.append(allocator, part);
        }
    }

    if (parts.items.len == 0) return;

    // Try to match starting from this group
    try matchPath(allocator, group, parts.items, 0, current_path, options, results);

    // Recursively search subgroups
    for (group.groups.items) |subgroup| {
        const new_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ current_path, subgroup.name });
        defer allocator.free(new_path);

        try searchRelativePath(allocator, subgroup, query, new_path, options, results);
    }
}

fn matchPath(
    allocator: std.mem.Allocator,
    group: *Group,
    path_parts: []const []const u8,
    part_idx: usize,
    current_path: []const u8,
    options: SearchOptions,
    results: *std.ArrayListUnmanaged(SearchResult),
) !void {
    if (part_idx >= path_parts.len) return;

    const part = path_parts[part_idx];
    const is_last = part_idx == path_parts.len - 1;

    if (is_last) {
        // Search for entry
        for (group.entries.items) |entry| {
            if (entry.getTitle()) |title| {
                if (matchString(title, part, options)) {
                    const entry_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ current_path, title });

                    try results.append(allocator, SearchResult{
                        .path = entry_path,
                        .entry = entry,
                    });
                }
            }
        }
    } else {
        // Search for matching group and continue
        for (group.groups.items) |subgroup| {
            if (matchString(subgroup.name, part, options)) {
                const new_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ current_path, subgroup.name });
                defer allocator.free(new_path);

                try matchPath(allocator, subgroup, path_parts, part_idx + 1, new_path, options, results);
            }
        }
    }
}

/// Search by simple name (search all entries)
fn searchByName(
    allocator: std.mem.Allocator,
    group: *Group,
    name: []const u8,
    current_path: []const u8,
    options: SearchOptions,
    results: *std.ArrayListUnmanaged(SearchResult),
) !void {
    // Search entries in this group
    for (group.entries.items) |entry| {
        if (entry.getTitle()) |title| {
            if (matchString(title, name, options)) {
                const entry_path = if (current_path.len > 0)
                    try std.fmt.allocPrint(allocator, "{s}/{s}", .{ current_path, title })
                else
                    try allocator.dupe(u8, title);

                try results.append(allocator, SearchResult{
                    .path = entry_path,
                    .entry = entry,
                });
            }
        }
    }

    // Search subgroups
    for (group.groups.items) |subgroup| {
        const new_path = if (current_path.len > 0)
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ current_path, subgroup.name })
        else
            try allocator.dupe(u8, subgroup.name);
        defer allocator.free(new_path);

        try searchByName(allocator, subgroup, name, new_path, options, results);
    }
}

/// Match string based on options
fn matchString(haystack: []const u8, needle: []const u8, options: SearchOptions) bool {
    if (options.exact_match) {
        if (options.case_sensitive) {
            return std.mem.eql(u8, haystack, needle);
        } else {
            return std.ascii.eqlIgnoreCase(haystack, needle);
        }
    } else {
        if (options.case_sensitive) {
            return std.mem.indexOf(u8, haystack, needle) != null;
        } else {
            // Case-insensitive contains
            return containsIgnoreCase(haystack, needle);
        }
    }
}

/// Case-insensitive contains check
fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len > haystack.len) return false;
    if (needle.len == 0) return true;

    var i: usize = 0;
    while (i <= haystack.len - needle.len) : (i += 1) {
        var match = true;
        for (needle, 0..) |c, j| {
            if (std.ascii.toLower(haystack[i + j]) != std.ascii.toLower(c)) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

test "matchString exact case-sensitive" {
    try std.testing.expect(matchString("Test", "Test", .{ .exact_match = true, .case_sensitive = true }));
    try std.testing.expect(!matchString("Test", "test", .{ .exact_match = true, .case_sensitive = true }));
    try std.testing.expect(!matchString("Testing", "Test", .{ .exact_match = true, .case_sensitive = true }));
}

test "matchString exact case-insensitive" {
    try std.testing.expect(matchString("Test", "test", .{ .exact_match = true, .case_sensitive = false }));
    try std.testing.expect(matchString("TEST", "test", .{ .exact_match = true, .case_sensitive = false }));
    try std.testing.expect(!matchString("Testing", "test", .{ .exact_match = true, .case_sensitive = false }));
}

test "matchString partial case-insensitive" {
    try std.testing.expect(matchString("MyBankAccount", "bank", .{ .exact_match = false, .case_sensitive = false }));
    try std.testing.expect(matchString("BANKING", "bank", .{ .exact_match = false, .case_sensitive = false }));
    try std.testing.expect(!matchString("MyAccount", "bank", .{ .exact_match = false, .case_sensitive = false }));
}

test "containsIgnoreCase" {
    try std.testing.expect(containsIgnoreCase("Hello World", "world"));
    try std.testing.expect(containsIgnoreCase("Hello World", "HELLO"));
    try std.testing.expect(!containsIgnoreCase("Hello", "World"));
    try std.testing.expect(containsIgnoreCase("test", ""));
}
