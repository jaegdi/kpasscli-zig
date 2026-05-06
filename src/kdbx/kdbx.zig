const std = @import("std");
const debug = @import("../debug.zig");

pub const header = @import("header.zig");
pub const crypto = @import("crypto.zig");
pub const content = @import("content.zig");
pub const entry = @import("entry.zig");

pub const Header = header.Header;
pub const Entry = entry.Entry;
pub const Group = entry.Group;

/// KDBX Database
pub const Database = struct {
    allocator: std.mem.Allocator,
    header: Header,
    root: *Group,

    pub fn deinit(self: *Database) void {
        self.root.deinit();
        self.allocator.destroy(self.root);
        self.header.deinit();
    }
};

/// Open and decrypt a KDBX database
pub fn openDatabase(allocator: std.mem.Allocator, io: std.Io, path: []const u8, password: []const u8) !Database {
    debug.log("Opening database: {s}", .{path});

    const cwd = std.Io.Dir.cwd();

    // Read file
    const file = cwd.openFile(io, path, .{}) catch |err| {
        debug.log("Failed to open file: {}", .{err});
        return error.FileOpenFailed;
    };
    defer file.close(io);

    const file_stat = file.stat(io) catch {
        return error.StatFailed;
    };
    const file_size = file_stat.size;

    if (file_size > 100 * 1024 * 1024) { // 100MB limit
        return error.FileTooLarge;
    }

    const data = try allocator.alloc(u8, @intCast(file_size));
    defer allocator.free(data);

    const bytes_read = file.readPositionalAll(io, data, 0) catch {
        return error.ReadFailed;
    };
    if (bytes_read != file_size) {
        return error.IncompleteRead;
    }

    return openDatabaseFromMemory(allocator, data, password);
}

/// Open database from memory buffer
pub fn openDatabaseFromMemory(allocator: std.mem.Allocator, data: []const u8, password: []const u8) !Database {
    // Parse header
    const header_result = try header.parseHeader(allocator, data);
    var hdr = header_result.header;
    errdefer hdr.deinit();

    debug.log("KDBX version: {}.{}", .{ hdr.version_major, hdr.version_minor });
    debug.log("Cipher: {}", .{hdr.cipher_id});
    debug.log("Compression: {}", .{hdr.compression});

    // Derive master key
    const master_key = try crypto.deriveMasterKey(password, &hdr);
    debug.log("Master key derived", .{});

    // Get encrypted payload
    var payload_offset = header_result.offset;

    // For KDBX 4.x, skip header hash and HMAC
    if (hdr.version == .kdbx4) {
        // SHA-256 of header (32 bytes) + HMAC-SHA-256 (32 bytes)
        payload_offset += 64;
    }

    if (payload_offset >= data.len) {
        return error.InvalidPayload;
    }

    const raw_payload = data[payload_offset..];

    // For KDBX 4.x, parse HMAC blocks first
    var encrypted_payload: []u8 = undefined;
    var should_free_encrypted: bool = false;

    if (hdr.version == .kdbx4) {
        encrypted_payload = try content.parseHmacBlocks(allocator, raw_payload);
        should_free_encrypted = true;
    } else {
        encrypted_payload = @constCast(raw_payload);
    }
    defer if (should_free_encrypted) allocator.free(encrypted_payload);

    debug.log("Encrypted payload size: {} bytes", .{encrypted_payload.len});

    // Decrypt payload
    var decrypted: []u8 = undefined;

    switch (hdr.cipher_id) {
        .aes256_cbc => {
            decrypted = try crypto.decryptAes256Cbc(allocator, encrypted_payload, master_key, hdr.encryption_iv);
        },
        .chacha20 => {
            // ChaCha20 decryption
            if (hdr.encryption_iv.len < 12) {
                return error.InvalidIV;
            }
            var cipher = crypto.ChaCha20State.init(master_key, hdr.encryption_iv[0..12].*);
            decrypted = try cipher.decrypt(allocator, encrypted_payload);
        },
        else => {
            return error.UnsupportedCipher;
        },
    }
    defer allocator.free(decrypted);

    debug.log("Decrypted payload size: {} bytes", .{decrypted.len});

    // Process based on version
    var xml_data: []u8 = undefined;
    var inner_stream_key: ?[64]u8 = null;
    var inner_stream_id: header.InnerStreamType = .salsa20;

    switch (hdr.version) {
        .kdbx3 => {
            // Verify stream start bytes
            if (hdr.stream_start_bytes) |expected| {
                if (decrypted.len < 32) {
                    return error.InvalidPayload;
                }
                if (!std.mem.eql(u8, decrypted[0..32], &expected)) {
                    return error.WrongPassword;
                }
            }

            // Parse hashed blocks (skip first 32 bytes)
            const block_data = try content.parseHashedBlocks(allocator, decrypted[32..]);
            defer allocator.free(block_data);

            // Decompress if needed
            if (hdr.compression == .gzip) {
                xml_data = try content.decompressGzip(allocator, block_data);
            } else {
                xml_data = try allocator.dupe(u8, block_data);
            }

            // Set up inner stream key
            if (hdr.protected_stream_key) |key| {
                // For KDBX 3.x, hash the key to get 32 bytes for Salsa20
                var hash: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(&key, &hash, .{});
                inner_stream_key = [_]u8{0} ** 64;
                @memcpy(inner_stream_key.?[0..32], &hash);
            }
            inner_stream_id = hdr.inner_random_stream_id;
        },
        .kdbx4 => {
            // KDBX 4.x: Decrypt → Decompress → Parse inner header → Parse XML

            // Decompress first
            var decompressed_data: []u8 = undefined;
            if (hdr.compression == .gzip) {
                decompressed_data = try content.decompressGzip(allocator, decrypted);
            } else {
                decompressed_data = try allocator.dupe(u8, decrypted);
            }
            defer allocator.free(decompressed_data);

            debug.log("Decompressed data size: {}", .{decompressed_data.len});

            // Parse inner header from decompressed data
            const inner_result = try content.parseInnerHeader(allocator, decompressed_data);
            inner_stream_key = inner_result.stream_key;
            inner_stream_id = inner_result.stream_id;

            // Rest is XML
            xml_data = try allocator.dupe(u8, decompressed_data[inner_result.offset..]);
        },
        .unknown => return error.UnsupportedVersion,
    }
    defer allocator.free(xml_data);

    debug.log("XML data size: {} bytes", .{xml_data.len});

    // Set up inner random stream for protected values
    var salsa_stream: ?crypto.Salsa20State = null;
    var chacha_stream: ?crypto.ChaCha20State = null;

    if (inner_stream_key) |key| {
        switch (inner_stream_id) {
            .salsa20 => {
                // Salsa20 nonce is fixed: E830094B97205D2A
                const nonce = [_]u8{ 0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A };
                salsa_stream = crypto.Salsa20State.init(key[0..32].*, nonce);
            },
            .chacha20 => {
                // ChaCha20: key = SHA512(inner_key)[0..32], nonce = SHA512(inner_key)[32..44]
                var hash: [64]u8 = undefined;
                std.crypto.hash.sha2.Sha512.hash(&key, &hash, .{});
                chacha_stream = crypto.ChaCha20State.init(hash[0..32].*, hash[32..44].*);
            },
            else => {},
        }
    }

    // Parse XML content
    const salsa_ptr: ?*crypto.Salsa20State = if (salsa_stream != null) &salsa_stream.? else null;
    const chacha_ptr: ?*crypto.ChaCha20State = if (chacha_stream != null) &chacha_stream.? else null;

    const root = try content.parseContent(allocator, xml_data, salsa_ptr, chacha_ptr);
    errdefer {
        root.deinit();
        allocator.destroy(root);
    }

    debug.log("Parsed {} groups, {} entries", .{ root.countGroups(), root.countEntries() });

    return Database{
        .allocator = allocator,
        .header = hdr,
        .root = root,
    };
}

test "module imports" {
    _ = header;
    _ = crypto;
    _ = content;
    _ = entry;
}
