const std = @import("std");
const debug = @import("../debug.zig");

/// KDBX file signatures
pub const SIGNATURE_1: u32 = 0x9AA2D903;
pub const SIGNATURE_2_KDBX: u32 = 0xB54BFB67;

/// KDBX versions
pub const Version = enum {
    kdbx3,
    kdbx4,
    unknown,
};

/// Cipher IDs
pub const CipherId = enum {
    aes256_cbc,
    chacha20,
    twofish,
    unknown,

    pub fn fromUuid(uuid: [16]u8) CipherId {
        // AES-256: 31c1f2e6-bf71-4350-be58-05216afc5aff
        const aes_uuid = [16]u8{ 0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff };
        // ChaCha20: d6038a2b-8b6f-4cb5-a524-339a31dbb59a
        const chacha_uuid = [16]u8{ 0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a };
        // Twofish: ad68f29f-576f-4bb9-a36a-d47af965346c
        const twofish_uuid = [16]u8{ 0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c };

        if (std.mem.eql(u8, &uuid, &aes_uuid)) return .aes256_cbc;
        if (std.mem.eql(u8, &uuid, &chacha_uuid)) return .chacha20;
        if (std.mem.eql(u8, &uuid, &twofish_uuid)) return .twofish;
        return .unknown;
    }
};

/// Key Derivation Function type
pub const KdfType = enum {
    aes_kdf,
    argon2d,
    argon2id,
    unknown,

    pub fn fromUuid(uuid: [16]u8) KdfType {
        // AES-KDF: c9d9f39a-628a-4460-bf74-0d08c18a4fea
        const aes_uuid = [16]u8{ 0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea };
        // Argon2d: ef636ddf-8c29-444b-91f7-a9a403e30a0c
        const argon2d_uuid = [16]u8{ 0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c };
        // Argon2id: 9e298b19-56db-4773-b23d-fc3ec6f0a1e6
        const argon2id_uuid = [16]u8{ 0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6 };

        if (std.mem.eql(u8, &uuid, &aes_uuid)) return .aes_kdf;
        if (std.mem.eql(u8, &uuid, &argon2d_uuid)) return .argon2d;
        if (std.mem.eql(u8, &uuid, &argon2id_uuid)) return .argon2id;
        return .unknown;
    }
};

/// Compression type
pub const Compression = enum(u32) {
    none = 0,
    gzip = 1,
    _,
};

/// Inner random stream type
pub const InnerStreamType = enum(u32) {
    none = 0,
    arc4_variant = 1,
    salsa20 = 2,
    chacha20 = 3,
    _,
};

/// KDBX Header field IDs
pub const HeaderFieldId = enum(u8) {
    end_of_header = 0,
    comment = 1,
    cipher_id = 2,
    compression_flags = 3,
    master_seed = 4,
    transform_seed = 5, // KDBX 3.x only
    transform_rounds = 6, // KDBX 3.x only
    encryption_iv = 7,
    protected_stream_key = 8, // KDBX 3.x only
    stream_start_bytes = 9, // KDBX 3.x only
    inner_random_stream_id = 10, // KDBX 3.x only
    kdf_parameters = 11, // KDBX 4.x
    public_custom_data = 12, // KDBX 4.x
    _,
};

/// KDBX Inner Header field IDs (KDBX 4.x)
pub const InnerHeaderFieldId = enum(u8) {
    end_of_header = 0,
    inner_random_stream_id = 1,
    inner_random_stream_key = 2,
    binary = 3,
    _,
};

/// KDF Parameters (for KDBX 4.x Argon2)
pub const KdfParameters = struct {
    kdf_type: KdfType = .aes_kdf,
    // AES-KDF parameters
    transform_seed: ?[32]u8 = null,
    transform_rounds: u64 = 6000,
    // Argon2 parameters
    salt: ?[]const u8 = null,
    parallelism: u32 = 2,
    memory: u64 = 1024 * 1024, // 1MB default
    iterations: u64 = 2,
    version: u32 = 0x13,
    secret_key: ?[]const u8 = null,
    assoc_data: ?[]const u8 = null,

    _salt_allocated: bool = false,
    _allocator: ?std.mem.Allocator = null,

    pub fn deinit(self: *KdfParameters) void {
        if (self._salt_allocated) {
            if (self.salt) |s| {
                if (self._allocator) |alloc| {
                    alloc.free(s);
                }
            }
        }
    }
};

/// KDBX File Header
pub const Header = struct {
    allocator: std.mem.Allocator,
    version: Version = .unknown,
    version_major: u16 = 0,
    version_minor: u16 = 0,

    cipher_id: CipherId = .aes256_cbc,
    compression: Compression = .gzip,

    master_seed: [32]u8 = undefined,
    encryption_iv: []const u8 = &[_]u8{},

    // KDBX 3.x specific
    transform_seed: ?[32]u8 = null,
    transform_rounds: u64 = 6000,
    protected_stream_key: ?[32]u8 = null,
    stream_start_bytes: ?[32]u8 = null,
    inner_random_stream_id: InnerStreamType = .salsa20,

    // KDBX 4.x specific
    kdf_params: KdfParameters = .{},

    // Header hash (for KDBX 4.x verification)
    header_hash: ?[32]u8 = null,

    // Track allocated memory
    _iv_allocated: bool = false,

    pub fn init(allocator: std.mem.Allocator) Header {
        return Header{
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *Header) void {
        if (self._iv_allocated and self.encryption_iv.len > 0) {
            self.allocator.free(self.encryption_iv);
        }
        self.kdf_params.deinit();
    }
};

/// Parse KDBX header from file data
pub fn parseHeader(allocator: std.mem.Allocator, data: []const u8) !struct { header: Header, offset: usize } {
    var header = Header.init(allocator);
    errdefer header.deinit();

    var offset: usize = 0;

    // Check signatures (8 bytes)
    if (data.len < 12) return error.InvalidHeader;

    const sig1 = std.mem.readInt(u32, data[0..4], .little);
    const sig2 = std.mem.readInt(u32, data[4..8], .little);

    if (sig1 != SIGNATURE_1 or sig2 != SIGNATURE_2_KDBX) {
        return error.InvalidSignature;
    }
    offset = 8;

    // Version (4 bytes)
    header.version_minor = std.mem.readInt(u16, data[offset..][0..2], .little);
    header.version_major = std.mem.readInt(u16, data[offset + 2 ..][0..2], .little);
    offset += 4;

    debug.log("KDBX version: {}.{}", .{ header.version_major, header.version_minor });

    if (header.version_major == 3) {
        header.version = .kdbx3;
    } else if (header.version_major == 4) {
        header.version = .kdbx4;
    } else {
        return error.UnsupportedVersion;
    }

    // Parse header fields
    while (offset < data.len) {
        if (data.len - offset < 3) return error.InvalidHeader;

        const field_id_byte = data[offset];
        offset += 1;

        // Length depends on version
        var field_len: u32 = undefined;
        if (header.version == .kdbx4) {
            if (data.len - offset < 4) return error.InvalidHeader;
            field_len = std.mem.readInt(u32, data[offset..][0..4], .little);
            offset += 4;
        } else {
            if (data.len - offset < 2) return error.InvalidHeader;
            field_len = std.mem.readInt(u16, data[offset..][0..2], .little);
            offset += 2;
        }

        if (data.len - offset < field_len) return error.InvalidHeader;

        const field_data = data[offset .. offset + field_len];
        offset += field_len;

        const field_id: HeaderFieldId = @enumFromInt(field_id_byte);

        debug.log("Header field: {} (len={})", .{ field_id, field_len });

        switch (field_id) {
            .end_of_header => break,
            .cipher_id => {
                if (field_len == 16) {
                    header.cipher_id = CipherId.fromUuid(field_data[0..16].*);
                }
            },
            .compression_flags => {
                if (field_len >= 4) {
                    header.compression = @enumFromInt(std.mem.readInt(u32, field_data[0..4], .little));
                }
            },
            .master_seed => {
                if (field_len == 32) {
                    @memcpy(&header.master_seed, field_data[0..32]);
                }
            },
            .transform_seed => {
                if (field_len == 32) {
                    header.transform_seed = field_data[0..32].*;
                }
            },
            .transform_rounds => {
                if (field_len == 8) {
                    header.transform_rounds = std.mem.readInt(u64, field_data[0..8], .little);
                }
            },
            .encryption_iv => {
                header.encryption_iv = try allocator.dupe(u8, field_data);
                header._iv_allocated = true;
            },
            .protected_stream_key => {
                if (field_len == 32) {
                    header.protected_stream_key = field_data[0..32].*;
                }
            },
            .stream_start_bytes => {
                if (field_len == 32) {
                    header.stream_start_bytes = field_data[0..32].*;
                }
            },
            .inner_random_stream_id => {
                if (field_len >= 4) {
                    header.inner_random_stream_id = @enumFromInt(std.mem.readInt(u32, field_data[0..4], .little));
                }
            },
            .kdf_parameters => {
                try parseKdfParameters(allocator, field_data, &header.kdf_params);
            },
            else => {
                // Skip unknown fields
            },
        }
    }

    // For KDBX 4.x, compute header hash
    if (header.version == .kdbx4) {
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(data[0..offset], &hash, .{});
        header.header_hash = hash;
    }

    return .{ .header = header, .offset = offset };
}

/// Parse KDF parameters (VariantMap format for KDBX 4.x)
fn parseKdfParameters(allocator: std.mem.Allocator, data: []const u8, params: *KdfParameters) !void {
    params._allocator = allocator;

    var offset: usize = 0;

    // Skip version (2 bytes)
    if (data.len < 2) return;
    offset = 2;

    while (offset + 5 <= data.len) {
        const value_type = data[offset];
        offset += 1;

        // Key length (4 bytes)
        if (data.len - offset < 4) break;
        const key_len = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;

        if (data.len - offset < key_len) break;
        const key = data[offset .. offset + key_len];
        offset += key_len;

        // Value length (4 bytes)
        if (data.len - offset < 4) break;
        const value_len = std.mem.readInt(u32, data[offset..][0..4], .little);
        offset += 4;

        if (data.len - offset < value_len) break;
        const value = data[offset .. offset + value_len];
        offset += value_len;

        // Null-terminated key, strip the null
        const key_str = if (key.len > 0 and key[key.len - 1] == 0)
            key[0 .. key.len - 1]
        else
            key;

        // Parse known parameters
        if (std.mem.eql(u8, key_str, "$UUID")) {
            if (value_len == 16) {
                params.kdf_type = KdfType.fromUuid(value[0..16].*);
            }
        } else if (std.mem.eql(u8, key_str, "R") or std.mem.eql(u8, key_str, "I")) {
            // Rounds/Iterations
            if (value_type == 0x05 and value_len == 8) { // UInt64
                params.iterations = std.mem.readInt(u64, value[0..8], .little);
                params.transform_rounds = params.iterations;
            }
        } else if (std.mem.eql(u8, key_str, "S")) {
            // Salt
            params.salt = try allocator.dupe(u8, value);
            params._salt_allocated = true;
        } else if (std.mem.eql(u8, key_str, "P")) {
            // Parallelism
            if (value_type == 0x04 and value_len == 4) { // UInt32
                params.parallelism = std.mem.readInt(u32, value[0..4], .little);
            }
        } else if (std.mem.eql(u8, key_str, "M")) {
            // Memory
            if (value_type == 0x05 and value_len == 8) { // UInt64
                params.memory = std.mem.readInt(u64, value[0..8], .little);
            }
        } else if (std.mem.eql(u8, key_str, "V")) {
            // Version
            if (value_type == 0x04 and value_len == 4) { // UInt32
                params.version = std.mem.readInt(u32, value[0..4], .little);
            }
        }
    }

    debug.log("KDF type: {}", .{params.kdf_type});
    if (params.kdf_type == .argon2d or params.kdf_type == .argon2id) {
        debug.log("Argon2: iterations={}, memory={}, parallelism={}", .{
            params.iterations,
            params.memory,
            params.parallelism,
        });
    }
}

test "parseHeader signatures" {
    const allocator = std.testing.allocator;

    // Invalid signature should fail
    const bad_data = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const result = parseHeader(allocator, &bad_data);
    try std.testing.expectError(error.InvalidSignature, result);
}

test "CipherId.fromUuid" {
    // AES-256 UUID
    const aes_uuid = [16]u8{ 0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff };
    try std.testing.expect(CipherId.fromUuid(aes_uuid) == .aes256_cbc);

    // Unknown UUID
    const unknown_uuid = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try std.testing.expect(CipherId.fromUuid(unknown_uuid) == .unknown);
}

test "KdfType.fromUuid" {
    // Argon2d UUID
    const argon2d_uuid = [16]u8{ 0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c };
    try std.testing.expect(KdfType.fromUuid(argon2d_uuid) == .argon2d);
}
