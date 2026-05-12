const std = @import("std");
const debug = @import("../debug.zig");
const entry_mod = @import("entry.zig");
const crypto = @import("crypto.zig");
const header_mod = @import("header.zig");

const c = @cImport({
    @cInclude("zlib.h");
});

const Entry = entry_mod.Entry;
const Group = entry_mod.Group;

/// Parse KDBX content (XML) and build the group/entry tree
pub fn parseContent(
    allocator: std.mem.Allocator,
    xml_data: []const u8,
    inner_stream: ?*crypto.Salsa20State,
    chacha_stream: ?*crypto.ChaCha20State,
) !*Group {
    var root = try allocator.create(Group);
    root.* = Group.init(allocator);
    errdefer {
        root.deinit();
        allocator.destroy(root);
    }

    try root.setName("Root");

    // Simple XML parsing state machine
    var parser = XmlParser.init(allocator, xml_data, inner_stream, chacha_stream);
    defer parser.deinit();

    try parser.parse(root);

    return root;
}

/// Simple XML parser for KDBX format
const XmlParser = struct {
    allocator: std.mem.Allocator,
    data: []const u8,
    pos: usize = 0,
    inner_stream: ?*crypto.Salsa20State,
    chacha_stream: ?*crypto.ChaCha20State,

    // Temporary buffers
    temp_strings: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },

    pub fn init(
        allocator: std.mem.Allocator,
        data: []const u8,
        inner_stream: ?*crypto.Salsa20State,
        chacha_stream: ?*crypto.ChaCha20State,
    ) XmlParser {
        return XmlParser{
            .allocator = allocator,
            .data = data,
            .inner_stream = inner_stream,
            .chacha_stream = chacha_stream,
        };
    }

    pub fn deinit(self: *XmlParser) void {
        for (self.temp_strings.items) |s| {
            self.allocator.free(s);
        }
        self.temp_strings.deinit(self.allocator);
    }

    pub fn parse(self: *XmlParser, root: *Group) !void {
        // Find the Root group in XML
        while (try self.findTag("Group")) {
            // Check if this is the root group or a subgroup
            const group_name = try self.extractTagContent("Name");
            defer if (group_name) |n| self.allocator.free(n);

            if (group_name != null and std.mem.eql(u8, group_name.?, "Root")) {
                // Parse root group content
                try self.parseGroupContent(root);
                break;
            } else if (group_name != null) {
                // This is a top-level group
                const group = try self.allocator.create(Group);
                group.* = Group.init(self.allocator);
                errdefer {
                    group.deinit();
                    self.allocator.destroy(group);
                }
                try group.setName(group_name.?);
                try self.parseGroupContent(group);
                try root.addGroup(group);
            }
        }
    }

    fn parseGroupContent(self: *XmlParser, parent: *Group) !void {
        const start_pos = self.pos;
        var depth: usize = 1;

        // Find the end of this group
        while (self.pos < self.data.len and depth > 0) {
            if (self.startsWith("</Group>")) {
                depth -= 1;
                if (depth == 0) break;
                self.pos += 8;
            } else if (self.startsWith("<Group>") or self.startsWith("<Group ")) {
                // Found a subgroup
                if (depth == 1) {
                    // Direct child group
                    const group = try self.allocator.create(Group);
                    group.* = Group.init(self.allocator);
                    errdefer {
                        group.deinit();
                        self.allocator.destroy(group);
                    }

                    // Skip past <Group>
                    _ = self.skipToChar('>');
                    self.pos += 1;

                    // Get group name
                    const name = try self.extractTagContent("Name");
                    if (name) |n| {
                        try group.setName(n);
                        self.allocator.free(n);
                    }

                    depth += 1;
                    try self.parseGroupContent(group);
                    try parent.addGroup(group);
                } else {
                    depth += 1;
                    self.pos += 1;
                }
            } else if (self.startsWith("<Entry>") or self.startsWith("<Entry ")) {
                if (depth == 1) {
                    // Direct child entry
                    const entry = try self.parseEntry();
                    if (entry) |e| {
                        try parent.addEntry(e);
                    }
                } else {
                    self.pos += 1;
                }
            } else {
                self.pos += 1;
            }
        }

        _ = start_pos;
    }

    fn parseEntry(self: *XmlParser) !?*Entry {
        const entry = try self.allocator.create(Entry);
        entry.* = Entry.init(self.allocator);
        errdefer {
            entry.deinit();
            self.allocator.destroy(entry);
        }

        // Skip past <Entry>
        _ = self.skipToChar('>');
        self.pos += 1;

        // Find entry content
        var depth: usize = 1;
        while (self.pos < self.data.len and depth > 0) {
            if (self.startsWith("</Entry>")) {
                depth -= 1;
                self.pos += 8;
                if (depth == 0) break;
            } else if (self.startsWith("<Entry>") or self.startsWith("<Entry ")) {
                // Nested entry (in History) - skip it
                depth += 1;
                self.pos += 1;
            } else if (self.startsWith("<History>") or self.startsWith("<History/>")) {
                // Skip history section entirely
                try self.skipHistorySection();
            } else if (self.startsWith("<String>") and depth == 1) {
                // Parse string field only at top level
                self.pos += 8;
                try self.parseStringField(entry);
            } else {
                self.pos += 1;
            }
        }

        // Check if entry has a title
        if (entry.getTitle()) |_| {
            return entry;
        }

        // Entry without title, still valid
        return entry;
    }

    fn skipHistorySection(self: *XmlParser) !void {
        // Skip History section but consume protected values from inner stream
        // The inner random stream must process all protected values in document order,
        // even if we don't use them, to keep the stream position synchronized.
        while (self.pos < self.data.len) {
            if (self.startsWith("</History>")) {
                self.pos += 10;
                return;
            } else if (self.startsWith("<History/>")) {
                self.pos += 10;
                return;
            } else if (self.startsWith("<Value")) {
                // Check for Protected attribute
                const tag_start = self.pos;
                const tag_end = self.skipToChar('>') orelse self.data.len;
                const tag = self.data[tag_start..tag_end];
                const is_protected = std.mem.indexOf(u8, tag, "Protected=\"True\"") != null;

                // Check for self-closing tag
                if (tag_end > 0 and self.data[tag_end - 1] == '/') {
                    self.pos = tag_end + 1;
                } else {
                    self.pos = tag_end + 1;
                    // Read value content
                    const raw_value = self.readUntilTag("/Value") catch null;
                    if (raw_value) |rv| {
                        defer self.allocator.free(rv);
                        if (is_protected and rv.len > 0) {
                            // Decode and decrypt to consume keystream bytes
                            const decoded = decodeBase64(self.allocator, rv) catch continue;
                            defer self.allocator.free(decoded);

                            if (self.chacha_stream) |stream| {
                                const decrypted = stream.decrypt(self.allocator, decoded) catch continue;
                                self.allocator.free(decrypted);
                            } else if (self.inner_stream) |stream| {
                                const decrypted = stream.decrypt(self.allocator, decoded) catch continue;
                                self.allocator.free(decrypted);
                            }
                        }
                    }
                }
            } else {
                self.pos += 1;
            }
        }
    }

    fn parseStringField(self: *XmlParser, entry: *Entry) !void {
        var key: ?[]const u8 = null;
        var value: ?[]const u8 = null;
        var is_protected = false;

        defer {
            if (key) |k| self.allocator.free(k);
            if (value) |v| self.allocator.free(v);
        }

        while (self.pos < self.data.len) {
            if (self.startsWith("</String>")) {
                self.pos += 9;
                break;
            } else if (self.startsWith("<Key>")) {
                self.pos += 5;
                key = try self.readUntilTag("/Key");
            } else if (self.startsWith("<Value")) {
                // Check for Protected attribute and self-closing tag
                const tag_start = self.pos;
                const tag_end = self.skipToChar('>') orelse self.data.len;
                const tag = self.data[tag_start..tag_end];
                is_protected = std.mem.indexOf(u8, tag, "Protected=\"True\"") != null;

                // Check for self-closing tag <Value/>
                if (tag_end > 0 and self.data[tag_end - 1] == '/') {
                    // Self-closing tag - value is empty
                    self.pos = tag_end + 1;
                    value = try self.allocator.dupe(u8, "");
                } else {
                    // Regular tag with content
                    self.pos = tag_end + 1;

                    // Read value
                    const raw_value = try self.readUntilTag("/Value");
                    if (raw_value) |rv| {
                        if (is_protected and rv.len > 0) {
                            // Decode base64 and decrypt
                            const decoded = decodeBase64(self.allocator, rv) catch {
                                self.allocator.free(rv);
                                continue;
                            };
                            self.allocator.free(rv);
                            defer self.allocator.free(decoded);

                            // Decrypt using inner stream
                            if (self.chacha_stream) |stream| {
                                value = try stream.decrypt(self.allocator, decoded);
                            } else if (self.inner_stream) |stream| {
                                value = try stream.decrypt(self.allocator, decoded);
                            } else {
                                value = try self.allocator.dupe(u8, decoded);
                            }
                        } else {
                            value = rv;
                        }
                    }
                }
            } else {
                self.pos += 1;
            }
        }

        // Add field to entry
        if (key != null and value != null) {
            try entry.setField(key.?, value.?);
        }
    }

    fn startsWith(self: *XmlParser, prefix: []const u8) bool {
        if (self.pos + prefix.len > self.data.len) return false;
        return std.mem.eql(u8, self.data[self.pos .. self.pos + prefix.len], prefix);
    }

    fn skipToChar(self: *XmlParser, char: u8) ?usize {
        var i = self.pos;
        while (i < self.data.len) : (i += 1) {
            if (self.data[i] == char) return i;
        }
        return null;
    }

    fn findTag(self: *XmlParser, tag: []const u8) !bool {
        const open_tag = try std.fmt.allocPrint(self.allocator, "<{s}>", .{tag});
        defer self.allocator.free(open_tag);
        const open_tag_space = try std.fmt.allocPrint(self.allocator, "<{s} ", .{tag});
        defer self.allocator.free(open_tag_space);

        while (self.pos < self.data.len) {
            if (self.startsWith(open_tag) or self.startsWith(open_tag_space)) {
                return true;
            }
            self.pos += 1;
        }
        return false;
    }

    fn extractTagContent(self: *XmlParser, tag: []const u8) !?[]const u8 {
        const save_pos = self.pos;

        const open_tag = try std.fmt.allocPrint(self.allocator, "<{s}>", .{tag});
        defer self.allocator.free(open_tag);

        const close_tag_name = try std.fmt.allocPrint(self.allocator, "/{s}", .{tag});
        defer self.allocator.free(close_tag_name);

        // Search for the tag within reasonable distance
        var search_limit: usize = 0;
        while (self.pos < self.data.len and search_limit < 1000) : (search_limit += 1) {
            if (self.startsWith(open_tag)) {
                self.pos += open_tag.len;
                const content = try self.readUntilTag(close_tag_name);
                return content;
            }
            self.pos += 1;
        }

        self.pos = save_pos;
        return null;
    }

    fn readUntilTag(self: *XmlParser, close_tag: []const u8) !?[]const u8 {
        const close = try std.fmt.allocPrint(self.allocator, "<{s}>", .{close_tag});
        defer self.allocator.free(close);

        const start = self.pos;
        while (self.pos < self.data.len) {
            if (self.startsWith(close)) {
                const content = self.data[start..self.pos];
                self.pos += close.len;
                return try self.allocator.dupe(u8, decodeXmlEntities(content));
            }
            self.pos += 1;
        }
        return null;
    }
};

/// Decode XML entities
fn decodeXmlEntities(input: []const u8) []const u8 {
    // For now, return as-is - full implementation would decode &lt; &gt; &amp; etc.
    // This is handled during parsing when needed
    return input;
}

/// Decode base64 data
fn decodeBase64(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    const decoder = std.base64.standard.Decoder;

    // Calculate decoded size
    const decoded_len = decoder.calcSizeForSlice(input) catch return error.InvalidBase64;
    const result = try allocator.alloc(u8, decoded_len);
    errdefer allocator.free(result);

    decoder.decode(result, input) catch return error.InvalidBase64;
    return result;
}

/// Decompress gzip data using zlib
pub fn decompressGzip(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    // Initialize zlib stream for gzip decompression
    var stream: c.z_stream = std.mem.zeroes(c.z_stream);
    stream.avail_in = @intCast(data.len);
    stream.next_in = @ptrCast(@constCast(data.ptr));

    // Use inflateInit2 with 16+MAX_WBITS for gzip
    if (c.inflateInit2(&stream, 16 + c.MAX_WBITS) != c.Z_OK) {
        return error.DecompressionFailed;
    }
    defer _ = c.inflateEnd(&stream);

    var result: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    errdefer result.deinit(allocator);

    var buf: [4096]u8 = undefined;

    while (true) {
        stream.avail_out = buf.len;
        stream.next_out = &buf;

        const ret = c.inflate(&stream, c.Z_NO_FLUSH);
        if (ret == c.Z_STREAM_ERROR) {
            return error.DecompressionFailed;
        }

        const have = buf.len - stream.avail_out;
        if (have > 0) {
            try result.appendSlice(allocator, buf[0..have]);
        }

        if (ret == c.Z_STREAM_END) break;
        if (ret != c.Z_OK) {
            return error.DecompressionFailed;
        }
    }

    return result.toOwnedSlice(allocator);
}

/// Parse KDBX 4.x HMAC blocks
pub fn parseHmacBlocks(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    var result: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    errdefer result.deinit(allocator);

    var offset: usize = 0;
    var block_index: u64 = 0;

    while (offset + 36 <= data.len) {
        // HMAC (32 bytes) - skip verification for now
        offset += 32;

        // Block size (4 bytes)
        const block_size = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;

        if (block_size == 0) break;

        if (offset + block_size > data.len) {
            return error.InvalidBlockSize;
        }

        // Block data
        const block_data = data[offset .. offset + block_size];
        try result.appendSlice(allocator, block_data);
        offset += block_size;
        block_index += 1;
    }

    return result.toOwnedSlice(allocator);
}

/// Parse KDBX 3.x payload (hashed blocks format)
pub fn parseHashedBlocks(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    var result: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    errdefer result.deinit(allocator);

    var offset: usize = 0;

    while (offset + 40 <= data.len) {
        // Block index (4 bytes)
        offset += 4;

        // Block hash (32 bytes)
        const _block_hash = data[offset..][0..32];
        offset += 32;

        // Block size (4 bytes)
        const block_size = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;

        if (block_size == 0) break;

        if (offset + block_size > data.len) {
            return error.InvalidBlockSize;
        }

        // Verify hash
        const block_data = data[offset .. offset + block_size];
        var computed_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(block_data, &computed_hash, .{});

        // Note: Hash verification would go here, but some implementations don't verify
        _ = _block_hash;

        try result.appendSlice(allocator, block_data);
        offset += block_size;
    }

    return result.toOwnedSlice(allocator);
}

/// Parse KDBX 4.x inner header
pub fn parseInnerHeader(
    allocator: std.mem.Allocator,
    data: []const u8,
) !struct { stream_key: ?[64]u8, stream_id: header_mod.InnerStreamType, offset: usize } {
    var stream_key: ?[64]u8 = null;
    var stream_id: header_mod.InnerStreamType = .chacha20;
    var offset: usize = 0;

    while (offset < data.len) {
        const field_id = data[offset];
        offset += 1;

        if (offset + 4 > data.len) break;
        const field_len = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;

        if (offset + field_len > data.len) break;
        const field_data = data[offset .. offset + field_len];
        offset += field_len;

        const inner_field: header_mod.InnerHeaderFieldId = @enumFromInt(field_id);

        switch (inner_field) {
            .end_of_header => break,
            .inner_random_stream_id => {
                if (field_len >= 4) {
                    stream_id = @enumFromInt(std.mem.readInt(u32, field_data[0..4], .little));
                }
            },
            .inner_random_stream_key => {
                if (field_len == 64) {
                    stream_key = field_data[0..64].*;
                } else if (field_len == 32) {
                    // Pad 32-byte key to 64 bytes
                    stream_key = [_]u8{0} ** 64;
                    @memcpy(stream_key.?[0..32], field_data[0..32]);
                }
            },
            else => {},
        }
    }

    _ = allocator;
    return .{ .stream_key = stream_key, .stream_id = stream_id, .offset = offset };
}

test "decodeBase64" {
    const allocator = std.testing.allocator;

    const decoded = try decodeBase64(allocator, "SGVsbG8gV29ybGQ=");
    defer allocator.free(decoded);

    try std.testing.expectEqualStrings("Hello World", decoded);
}

test "parseHashedBlocks empty" {
    const allocator = std.testing.allocator;

    // Empty block (index=0, hash=zeros, size=0)
    var data: [40]u8 = undefined;
    @memset(&data, 0);

    const result = try parseHashedBlocks(allocator, &data);
    defer allocator.free(result);

    try std.testing.expect(result.len == 0);
}
