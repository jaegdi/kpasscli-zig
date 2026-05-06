const std = @import("std");
const kdbx = @import("kdbx/kdbx.zig");
const Entry = kdbx.Entry;

const libc = @cImport({
    @cInclude("time.h");
});

/// Generate TOTP token from entry
pub fn generateToken(allocator: std.mem.Allocator, entry: *Entry) ![]const u8 {
    // Get TOTP secret from entry
    const secret_str = entry.getTotpSecret() orelse {
        return error.TotpSecretNotFound;
    };

    // Parse secret (may be raw or otpauth URI)
    const secret = try parseSecret(allocator, secret_str);
    defer allocator.free(secret);

    // Generate TOTP token
    const token = try generateTotp(secret, 6, 30);

    // Format as 6-digit string
    return std.fmt.allocPrint(allocator, "{d:0>6}", .{token});
}

/// Parse TOTP secret from various formats
fn parseSecret(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    // Check if it's an otpauth URI
    if (std.mem.startsWith(u8, input, "otpauth://")) {
        return parseOtpAuthUri(allocator, input);
    }

    // Assume raw base32 encoded secret
    return decodeBase32(allocator, input);
}

/// Parse otpauth:// URI and extract secret
fn parseOtpAuthUri(allocator: std.mem.Allocator, uri: []const u8) ![]u8 {
    // Find query string
    const query_start = std.mem.indexOf(u8, uri, "?") orelse return error.InvalidOtpAuthUri;

    const query = uri[query_start + 1 ..];

    // Parse query parameters
    var params = std.mem.splitScalar(u8, query, '&');
    while (params.next()) |param| {
        if (std.mem.startsWith(u8, param, "secret=")) {
            const secret_encoded = param[7..];
            return decodeBase32(allocator, secret_encoded);
        }
    }

    return error.SecretNotFoundInUri;
}

/// Decode base32 encoded data
fn decodeBase32(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    // Remove padding and whitespace
    var clean: std.ArrayListUnmanaged(u8) = .{ .items = &.{}, .capacity = 0 };
    defer clean.deinit(allocator);

    for (input) |c| {
        if (c != '=' and c != ' ' and c != '\n' and c != '\r') {
            try clean.append(allocator, std.ascii.toUpper(c));
        }
    }

    if (clean.items.len == 0) {
        return error.EmptyInput;
    }

    // Calculate output size
    const output_len = (clean.items.len * 5) / 8;
    const result = try allocator.alloc(u8, output_len);
    errdefer allocator.free(result);

    var buffer: u64 = 0;
    var bits_in_buffer: u32 = 0;
    var output_idx: usize = 0;

    for (clean.items) |c| {
        const value = try base32CharToValue(c);
        buffer = (buffer << 5) | value;
        bits_in_buffer += 5;

        if (bits_in_buffer >= 8) {
            bits_in_buffer -= 8;
            if (output_idx < result.len) {
                result[output_idx] = @truncate(buffer >> @intCast(bits_in_buffer));
                output_idx += 1;
            }
        }
    }

    return result[0..output_idx];
}

fn base32CharToValue(c: u8) !u5 {
    if (c >= 'A' and c <= 'Z') {
        return @truncate(c - 'A');
    } else if (c >= '2' and c <= '7') {
        return @truncate(c - '2' + 26);
    } else {
        return error.InvalidBase32Character;
    }
}

/// Generate TOTP token using HMAC-SHA1
fn generateTotp(secret: []const u8, digits: u8, period: u64) !u32 {
    // Get current time counter
    const timestamp = @as(u64, @intCast(libc.time(null)));
    const counter = timestamp / period;

    // Convert counter to big-endian bytes
    var counter_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &counter_bytes, counter, .big);

    // HMAC-SHA1
    var hmac: [20]u8 = undefined;
    var h = std.crypto.auth.hmac.HmacSha1.init(secret);
    h.update(&counter_bytes);
    h.final(&hmac);

    // Dynamic truncation
    const offset = hmac[19] & 0x0F;
    const binary = (@as(u32, hmac[offset]) & 0x7F) << 24 |
        @as(u32, hmac[offset + 1]) << 16 |
        @as(u32, hmac[offset + 2]) << 8 |
        @as(u32, hmac[offset + 3]);

    // Generate token
    var modulo: u32 = 1;
    var i: u8 = 0;
    while (i < digits) : (i += 1) {
        modulo *= 10;
    }

    return binary % modulo;
}

/// Get remaining seconds until token expires
pub fn getTimeRemaining(period: u64) u64 {
    const timestamp = @as(u64, @intCast(libc.time(null)));
    return period - (timestamp % period);
}

test "decodeBase32" {
    const allocator = std.testing.allocator;

    // Test vector: "JBSWY3DPEE" = "Hello!"
    const decoded = try decodeBase32(allocator, "JBSWY3DPEE");
    defer allocator.free(decoded);

    try std.testing.expectEqualStrings("Hello!", decoded);
}

test "decodeBase32 lowercase" {
    const allocator = std.testing.allocator;

    // Should handle lowercase
    const decoded = try decodeBase32(allocator, "jbswy3dpee");
    defer allocator.free(decoded);

    try std.testing.expectEqualStrings("Hello!", decoded);
}

test "decodeBase32 with padding" {
    const allocator = std.testing.allocator;

    // With padding
    const decoded = try decodeBase32(allocator, "JBSWY3DPEE======");
    defer allocator.free(decoded);

    try std.testing.expectEqualStrings("Hello!", decoded);
}

test "parseOtpAuthUri" {
    const allocator = std.testing.allocator;

    const uri = "otpauth://totp/Example:user@example.com?secret=JBSWY3DPEE&issuer=Example";
    const secret = try parseOtpAuthUri(allocator, uri);
    defer allocator.free(secret);

    try std.testing.expectEqualStrings("Hello!", secret);
}

test "base32CharToValue" {
    try std.testing.expect(try base32CharToValue('A') == 0);
    try std.testing.expect(try base32CharToValue('Z') == 25);
    try std.testing.expect(try base32CharToValue('2') == 26);
    try std.testing.expect(try base32CharToValue('7') == 31);
}
