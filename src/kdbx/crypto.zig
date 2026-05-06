const std = @import("std");
const debug = @import("../debug.zig");
const header_mod = @import("header.zig");

const c = @cImport({
    @cInclude("argon2.h");
});

/// Derive the master key using AES-KDF
pub fn deriveKeyAesKdf(composite_key: []const u8, seed: [32]u8, rounds: u64) ![32]u8 {
    debug.log("AES-KDF: {} rounds", .{rounds});

    // Start with the composite key directly (already hashed)
    var key: [32]u8 = undefined;
    @memcpy(&key, composite_key[0..32]);

    // AES-256-ECB encryption rounds
    // Note: Zig's AES implementation
    const aes = std.crypto.core.aes.Aes256.initEnc(seed);

    var i: u64 = 0;
    while (i < rounds) : (i += 1) {
        // Encrypt the key in place (ECB mode, 16 bytes at a time)
        var block1: [16]u8 = key[0..16].*;
        var block2: [16]u8 = key[16..32].*;

        aes.encrypt(&block1, &block1);
        aes.encrypt(&block2, &block2);

        @memcpy(key[0..16], &block1);
        @memcpy(key[16..32], &block2);
    }

    // Final SHA-256
    var result: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&key, &result, .{});

    return result;
}

/// Derive the master key using Argon2d/Argon2id
pub fn deriveKeyArgon2(
    password: []const u8,
    salt: []const u8,
    kdf_type: header_mod.KdfType,
    iterations: u64,
    memory: u64,
    parallelism: u32,
) ![32]u8 {
    debug.log("Argon2: iterations={}, memory={} KB, parallelism={}", .{
        iterations,
        memory / 1024,
        parallelism,
    });

    var key: [32]u8 = undefined;

    // Use libargon2
    const argon_type: c_uint = if (kdf_type == .argon2id) c.Argon2_id else c.Argon2_d;

    const result = c.argon2_hash(
        @intCast(iterations),
        @intCast(memory / 1024), // Memory in KB
        parallelism,
        password.ptr,
        password.len,
        salt.ptr,
        salt.len,
        &key,
        key.len,
        null, // No encoded output
        0,
        argon_type,
        c.ARGON2_VERSION_13,
    );

    if (result != c.ARGON2_OK) {
        debug.log("Argon2 error: {}", .{result});
        return error.Argon2Failed;
    }

    return key;
}

/// Compute the composite key from password
/// KeePass uses SHA256(SHA256(password)) for the composite key
pub fn computeCompositeKey(password: []const u8) [32]u8 {
    // First hash the password
    var password_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(password, &password_hash, .{});

    // Then hash the hash to get the composite key
    var result: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&password_hash, &result, .{});
    return result;
}

/// Derive the final master key for decryption
pub fn deriveMasterKey(
    password: []const u8,
    header: *const header_mod.Header,
) ![32]u8 {
    // Compute composite key from password
    const composite_key = computeCompositeKey(password);

    // Derive transformed key using KDF
    var transformed_key: [32]u8 = undefined;

    switch (header.version) {
        .kdbx3 => {
            // KDBX 3.x uses AES-KDF
            if (header.transform_seed) |seed| {
                transformed_key = try deriveKeyAesKdf(&composite_key, seed, header.transform_rounds);
            } else {
                return error.MissingTransformSeed;
            }
        },
        .kdbx4 => {
            // KDBX 4.x uses Argon2 or AES-KDF
            switch (header.kdf_params.kdf_type) {
                .aes_kdf => {
                    if (header.kdf_params.salt) |salt| {
                        if (salt.len >= 32) {
                            transformed_key = try deriveKeyAesKdf(&composite_key, salt[0..32].*, header.kdf_params.transform_rounds);
                        } else {
                            return error.InvalidSalt;
                        }
                    } else {
                        return error.MissingSalt;
                    }
                },
                .argon2d, .argon2id => {
                    if (header.kdf_params.salt) |salt| {
                        transformed_key = try deriveKeyArgon2(
                            &composite_key,
                            salt,
                            header.kdf_params.kdf_type,
                            header.kdf_params.iterations,
                            header.kdf_params.memory,
                            header.kdf_params.parallelism,
                        );
                    } else {
                        return error.MissingSalt;
                    }
                },
                .unknown => return error.UnsupportedKdf,
            }
        },
        .unknown => return error.UnsupportedVersion,
    }

    // Combine with master seed
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(&header.master_seed);
    hasher.update(&transformed_key);
    return hasher.finalResult();
}

/// Decrypt AES-256-CBC data
pub fn decryptAes256Cbc(
    allocator: std.mem.Allocator,
    data: []const u8,
    key: [32]u8,
    iv: []const u8,
) ![]u8 {
    if (iv.len != 16) return error.InvalidIV;
    if (data.len == 0 or data.len % 16 != 0) return error.InvalidDataSize;

    const result = try allocator.alloc(u8, data.len);
    errdefer allocator.free(result);

    const aes = std.crypto.core.aes.Aes256.initDec(key);

    var prev_block: [16]u8 = iv[0..16].*;
    var offset: usize = 0;

    while (offset < data.len) : (offset += 16) {
        const cipher_block: *const [16]u8 = @ptrCast(data[offset..][0..16]);
        var plain_block: [16]u8 = undefined;

        // Decrypt block
        aes.decrypt(&plain_block, cipher_block);

        // XOR with previous ciphertext block (CBC mode)
        for (&plain_block, prev_block) |*p, c_byte| {
            p.* ^= c_byte;
        }

        @memcpy(result[offset..][0..16], &plain_block);
        prev_block = cipher_block.*;
    }

    // Remove PKCS#7 padding
    const padding_len = result[result.len - 1];
    if (padding_len == 0 or padding_len > 16) {
        return error.InvalidPadding;
    }

    // Verify padding
    for (result[result.len - padding_len ..]) |byte| {
        if (byte != padding_len) {
            return error.InvalidPadding;
        }
    }

    // Resize to remove padding
    return allocator.realloc(result, result.len - padding_len);
}

/// Initialize Salsa20 cipher for protected values
pub const Salsa20State = struct {
    state: [16]u32 = undefined,
    block: [64]u8 = undefined,
    block_pos: usize = 64,

    const SIGMA = "expand 32-byte k";

    pub fn init(key: [32]u8, nonce: [8]u8) Salsa20State {
        var self = Salsa20State{};

        // Initialize state
        self.state[0] = std.mem.readInt(u32, SIGMA[0..4], .little);
        self.state[1] = std.mem.readInt(u32, key[0..4], .little);
        self.state[2] = std.mem.readInt(u32, key[4..8], .little);
        self.state[3] = std.mem.readInt(u32, key[8..12], .little);
        self.state[4] = std.mem.readInt(u32, key[12..16], .little);
        self.state[5] = std.mem.readInt(u32, SIGMA[4..8], .little);
        self.state[6] = std.mem.readInt(u32, nonce[0..4], .little);
        self.state[7] = std.mem.readInt(u32, nonce[4..8], .little);
        self.state[8] = 0; // Counter low
        self.state[9] = 0; // Counter high
        self.state[10] = std.mem.readInt(u32, SIGMA[8..12], .little);
        self.state[11] = std.mem.readInt(u32, key[16..20], .little);
        self.state[12] = std.mem.readInt(u32, key[20..24], .little);
        self.state[13] = std.mem.readInt(u32, key[24..28], .little);
        self.state[14] = std.mem.readInt(u32, key[28..32], .little);
        self.state[15] = std.mem.readInt(u32, SIGMA[12..16], .little);

        return self;
    }

    fn generateBlock(self: *Salsa20State) void {
        var x = self.state;

        // 20 rounds (10 double rounds)
        comptime var i: usize = 0;
        inline while (i < 10) : (i += 1) {
            // Column round
            x[4] ^= std.math.rotl(u32, x[0] +% x[12], 7);
            x[8] ^= std.math.rotl(u32, x[4] +% x[0], 9);
            x[12] ^= std.math.rotl(u32, x[8] +% x[4], 13);
            x[0] ^= std.math.rotl(u32, x[12] +% x[8], 18);

            x[9] ^= std.math.rotl(u32, x[5] +% x[1], 7);
            x[13] ^= std.math.rotl(u32, x[9] +% x[5], 9);
            x[1] ^= std.math.rotl(u32, x[13] +% x[9], 13);
            x[5] ^= std.math.rotl(u32, x[1] +% x[13], 18);

            x[14] ^= std.math.rotl(u32, x[10] +% x[6], 7);
            x[2] ^= std.math.rotl(u32, x[14] +% x[10], 9);
            x[6] ^= std.math.rotl(u32, x[2] +% x[14], 13);
            x[10] ^= std.math.rotl(u32, x[6] +% x[2], 18);

            x[3] ^= std.math.rotl(u32, x[15] +% x[11], 7);
            x[7] ^= std.math.rotl(u32, x[3] +% x[15], 9);
            x[11] ^= std.math.rotl(u32, x[7] +% x[3], 13);
            x[15] ^= std.math.rotl(u32, x[11] +% x[7], 18);

            // Row round
            x[1] ^= std.math.rotl(u32, x[0] +% x[3], 7);
            x[2] ^= std.math.rotl(u32, x[1] +% x[0], 9);
            x[3] ^= std.math.rotl(u32, x[2] +% x[1], 13);
            x[0] ^= std.math.rotl(u32, x[3] +% x[2], 18);

            x[6] ^= std.math.rotl(u32, x[5] +% x[4], 7);
            x[7] ^= std.math.rotl(u32, x[6] +% x[5], 9);
            x[4] ^= std.math.rotl(u32, x[7] +% x[6], 13);
            x[5] ^= std.math.rotl(u32, x[4] +% x[7], 18);

            x[11] ^= std.math.rotl(u32, x[10] +% x[9], 7);
            x[8] ^= std.math.rotl(u32, x[11] +% x[10], 9);
            x[9] ^= std.math.rotl(u32, x[8] +% x[11], 13);
            x[10] ^= std.math.rotl(u32, x[9] +% x[8], 18);

            x[12] ^= std.math.rotl(u32, x[15] +% x[14], 7);
            x[13] ^= std.math.rotl(u32, x[12] +% x[15], 9);
            x[14] ^= std.math.rotl(u32, x[13] +% x[12], 13);
            x[15] ^= std.math.rotl(u32, x[14] +% x[13], 18);
        }

        // Add original state
        for (&x, self.state) |*xi, si| {
            xi.* +%= si;
        }

        // Convert to bytes
        for (x, 0..) |word, idx| {
            const offset = idx * 4;
            std.mem.writeInt(u32, self.block[offset..][0..4], word, .little);
        }

        // Increment counter
        self.state[8] +%= 1;
        if (self.state[8] == 0) {
            self.state[9] +%= 1;
        }

        self.block_pos = 0;
    }

    pub fn decrypt(self: *Salsa20State, allocator: std.mem.Allocator, data: []const u8) ![]u8 {
        const result = try allocator.alloc(u8, data.len);
        errdefer allocator.free(result);

        for (data, 0..) |byte, i| {
            if (self.block_pos >= 64) {
                self.generateBlock();
            }
            result[i] = byte ^ self.block[self.block_pos];
            self.block_pos += 1;
        }

        return result;
    }
};

/// ChaCha20 state for KDBX 4.x protected values
pub const ChaCha20State = struct {
    key: [32]u8,
    nonce: [12]u8,
    counter: u32,
    block: [64]u8,
    block_pos: usize,

    pub fn init(key: [32]u8, nonce: [12]u8) ChaCha20State {
        return ChaCha20State{
            .key = key,
            .nonce = nonce,
            .counter = 0,
            .block = undefined,
            .block_pos = 64, // Start exhausted to trigger block generation
        };
    }

    fn generateBlock(self: *ChaCha20State) void {
        // Generate a block of keystream
        const zeroes = [_]u8{0} ** 64;
        std.crypto.stream.chacha.ChaCha20IETF.xor(&self.block, &zeroes, self.counter, self.key, self.nonce);
        self.counter +%= 1;
        self.block_pos = 0;
    }

    pub fn decrypt(self: *ChaCha20State, allocator: std.mem.Allocator, data: []const u8) ![]u8 {
        const result = try allocator.alloc(u8, data.len);
        errdefer allocator.free(result);

        for (data, 0..) |byte, i| {
            if (self.block_pos >= 64) {
                self.generateBlock();
            }
            result[i] = byte ^ self.block[self.block_pos];
            self.block_pos += 1;
        }

        return result;
    }
};

test "computeCompositeKey" {
    const key = computeCompositeKey("password");
    // SHA-256(SHA-256("password"))
    // SHA-256("password") = 5e884898da280471...
    // SHA-256(that) = 7364...
    const expected = [32]u8{
        0x73, 0x64, 0x1c, 0x99, 0xf7, 0x71, 0x9f, 0x57,
        0xd8, 0xf4, 0xbe, 0xb1, 0x1a, 0x30, 0x3a, 0xfc,
        0xd1, 0x90, 0x24, 0x3a, 0x51, 0xce, 0xd8, 0x78,
        0x2c, 0xa6, 0xd3, 0xdb, 0xe0, 0x14, 0xd1, 0x46,
    };
    try std.testing.expectEqualSlices(u8, &expected, &key);
}

test "Salsa20 basic" {
    const allocator = std.testing.allocator;

    const key = [_]u8{0} ** 32;
    const nonce = [_]u8{0} ** 8;

    var salsa = Salsa20State.init(key, nonce);
    const plaintext = "Hello, World!";
    const encrypted = try salsa.decrypt(allocator, plaintext);
    defer allocator.free(encrypted);

    // Encrypt again to decrypt
    var salsa2 = Salsa20State.init(key, nonce);
    const decrypted = try salsa2.decrypt(allocator, encrypted);
    defer allocator.free(decrypted);

    try std.testing.expectEqualStrings(plaintext, decrypted);
}
