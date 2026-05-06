const std = @import("std");

/// KeePass Entry containing field values
pub const Entry = struct {
    allocator: std.mem.Allocator,
    uuid: [16]u8 = undefined,
    fields: std.StringHashMapUnmanaged([]const u8) = .{},
    _allocated_values: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },

    pub fn init(allocator: std.mem.Allocator) Entry {
        return Entry{
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *Entry) void {
        // Free all allocated field values
        for (self._allocated_values.items) |val| {
            self.allocator.free(val);
        }
        self._allocated_values.deinit(self.allocator);

        // Free field keys
        var it = self.fields.keyIterator();
        while (it.next()) |key| {
            self.allocator.free(key.*);
        }
        self.fields.deinit(self.allocator);
    }

    /// Set a field value (takes ownership of duped strings)
    pub fn setField(self: *Entry, key: []const u8, value: []const u8) !void {
        const key_dupe = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_dupe);

        const value_dupe = try self.allocator.dupe(u8, value);
        self._allocated_values.append(self.allocator, value_dupe) catch {
            self.allocator.free(value_dupe);
            self.allocator.free(key_dupe);
            return error.OutOfMemory;
        };

        self.fields.put(self.allocator, key_dupe, value_dupe) catch {
            self.allocator.free(key_dupe);
            return error.OutOfMemory;
        };
    }

    /// Get a field value (case-insensitive lookup)
    pub fn getField(self: *const Entry, name: []const u8) ![]const u8 {
        // Try exact match first
        if (self.fields.get(name)) |value| {
            return value;
        }

        // Try case-insensitive match
        var it = self.fields.iterator();
        while (it.next()) |entry| {
            if (std.ascii.eqlIgnoreCase(entry.key_ptr.*, name)) {
                return entry.value_ptr.*;
            }
        }

        return error.FieldNotFound;
    }

    /// Get title (shorthand)
    pub fn getTitle(self: *const Entry) ?[]const u8 {
        return self.getField("Title") catch null;
    }

    /// Get password (shorthand)
    pub fn getPassword(self: *const Entry) ?[]const u8 {
        return self.getField("Password") catch null;
    }

    /// Get username (shorthand)
    pub fn getUsername(self: *const Entry) ?[]const u8 {
        return self.getField("UserName") catch null;
    }

    /// Get URL (shorthand)
    pub fn getUrl(self: *const Entry) ?[]const u8 {
        return self.getField("URL") catch null;
    }

    /// Get TOTP secret field (checks common field names)
    pub fn getTotpSecret(self: *const Entry) ?[]const u8 {
        // Try common TOTP field names
        const totp_fields = [_][]const u8{
            "otp",
            "TimeOtp-Secret-Base32",
            "TOTP Seed",
            "TOTP",
            "totp-secret",
        };

        for (totp_fields) |field| {
            if (self.getField(field) catch null) |value| {
                return value;
            }
        }
        return null;
    }
};

/// KeePass Group containing entries and subgroups
pub const Group = struct {
    allocator: std.mem.Allocator,
    name: []const u8 = "",
    uuid: [16]u8 = undefined,
    groups: std.ArrayListUnmanaged(*Group) = .{ .items = &.{}, .capacity = 0 },
    entries: std.ArrayListUnmanaged(*Entry) = .{ .items = &.{}, .capacity = 0 },
    _name_allocated: bool = false,

    pub fn init(allocator: std.mem.Allocator) Group {
        return Group{
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *Group) void {
        // Free subgroups recursively
        for (self.groups.items) |group| {
            group.deinit();
            self.allocator.destroy(group);
        }
        self.groups.deinit(self.allocator);

        // Free entries
        for (self.entries.items) |entry| {
            entry.deinit();
            self.allocator.destroy(entry);
        }
        self.entries.deinit(self.allocator);

        // Free name if allocated
        if (self._name_allocated and self.name.len > 0) {
            self.allocator.free(self.name);
        }
    }

    /// Set group name
    pub fn setName(self: *Group, name: []const u8) !void {
        if (self._name_allocated and self.name.len > 0) {
            self.allocator.free(self.name);
        }
        self.name = try self.allocator.dupe(u8, name);
        self._name_allocated = true;
    }

    /// Add a subgroup
    pub fn addGroup(self: *Group, group: *Group) !void {
        try self.groups.append(self.allocator, group);
    }

    /// Add an entry
    pub fn addEntry(self: *Group, entry: *Entry) !void {
        try self.entries.append(self.allocator, entry);
    }

    /// Find subgroup by name
    pub fn findGroup(self: *const Group, name: []const u8) ?*Group {
        for (self.groups.items) |group| {
            if (std.mem.eql(u8, group.name, name)) {
                return group;
            }
        }
        return null;
    }

    /// Find subgroup by name (case-insensitive)
    pub fn findGroupIgnoreCase(self: *const Group, name: []const u8) ?*Group {
        for (self.groups.items) |group| {
            if (std.ascii.eqlIgnoreCase(group.name, name)) {
                return group;
            }
        }
        return null;
    }

    /// Count total entries (recursive)
    pub fn countEntries(self: *const Group) usize {
        var count = self.entries.items.len;
        for (self.groups.items) |group| {
            count += group.countEntries();
        }
        return count;
    }

    /// Count total groups (recursive)
    pub fn countGroups(self: *const Group) usize {
        var count = self.groups.items.len;
        for (self.groups.items) |group| {
            count += group.countGroups();
        }
        return count;
    }
};

test "Entry basic operations" {
    const allocator = std.testing.allocator;
    var entry = Entry.init(allocator);
    defer entry.deinit();

    try entry.setField("Title", "My Entry");
    try entry.setField("Password", "secret123");
    try entry.setField("UserName", "testuser");

    try std.testing.expectEqualStrings("My Entry", try entry.getField("Title"));
    try std.testing.expectEqualStrings("secret123", try entry.getField("Password"));
    try std.testing.expectEqualStrings("testuser", try entry.getField("UserName"));
}

test "Entry case-insensitive lookup" {
    const allocator = std.testing.allocator;
    var entry = Entry.init(allocator);
    defer entry.deinit();

    try entry.setField("UserName", "testuser");

    try std.testing.expectEqualStrings("testuser", try entry.getField("username"));
    try std.testing.expectEqualStrings("testuser", try entry.getField("USERNAME"));
    try std.testing.expectEqualStrings("testuser", try entry.getField("UserName"));
}

test "Entry shorthand methods" {
    const allocator = std.testing.allocator;
    var entry = Entry.init(allocator);
    defer entry.deinit();

    try entry.setField("Title", "Test");
    try entry.setField("Password", "pass");
    try entry.setField("UserName", "user");
    try entry.setField("URL", "https://example.com");

    try std.testing.expectEqualStrings("Test", entry.getTitle().?);
    try std.testing.expectEqualStrings("pass", entry.getPassword().?);
    try std.testing.expectEqualStrings("user", entry.getUsername().?);
    try std.testing.expectEqualStrings("https://example.com", entry.getUrl().?);
}

test "Group basic operations" {
    const allocator = std.testing.allocator;
    var group = Group.init(allocator);
    defer group.deinit();

    try group.setName("Root");
    try std.testing.expectEqualStrings("Root", group.name);

    // Add entry
    const entry = try allocator.create(Entry);
    entry.* = Entry.init(allocator);
    try entry.setField("Title", "Test Entry");
    try group.addEntry(entry);

    try std.testing.expect(group.entries.items.len == 1);
    try std.testing.expect(group.countEntries() == 1);
}

test "Group nested structure" {
    const allocator = std.testing.allocator;
    var root = Group.init(allocator);
    defer root.deinit();

    try root.setName("Root");

    // Add subgroup
    const subgroup = try allocator.create(Group);
    subgroup.* = Group.init(allocator);
    try subgroup.setName("Banking");
    try root.addGroup(subgroup);

    // Add entry to subgroup
    const entry = try allocator.create(Entry);
    entry.* = Entry.init(allocator);
    try entry.setField("Title", "My Bank");
    try subgroup.addEntry(entry);

    try std.testing.expect(root.countGroups() == 1);
    try std.testing.expect(root.countEntries() == 1);

    const found = root.findGroup("Banking");
    try std.testing.expect(found != null);
    try std.testing.expectEqualStrings("Banking", found.?.name);
}
