# kpasscli-zig Developer Documentation

This document provides technical details for developers who want to understand, modify, or contribute to kpasscli-zig.

## Architecture Overview

```
kpasscli-zig/
├── build.zig           # Build configuration
├── build.zig.zon       # Package manifest
├── src/
│   ├── main.zig        # Entry point & application orchestration
│   ├── cli.zig         # CLI argument parsing
│   ├── config.zig      # YAML configuration loading
│   ├── search.zig      # Entry search algorithms
│   ├── totp.zig        # TOTP token generation
│   ├── clipboard.zig   # Cross-platform clipboard operations
│   ├── password.zig    # Password resolution
│   ├── output.zig      # Output handlers
│   ├── debug.zig       # Debug logging utilities
│   └── kdbx/
│       ├── kdbx.zig    # Main KDBX module (facade)
│       ├── header.zig  # KDBX header parsing
│       ├── crypto.zig  # Cryptographic operations
│       ├── content.zig # XML content parsing
│       └── entry.zig   # Entry/Group data structures
├── scripts/
│   ├── build.sh        # Build script
│   ├── install.sh      # Installation script
│   ├── update.sh       # Update script
│   └── test.sh         # Test runner
└── test/               # Integration test files
```

## Module Descriptions

### main.zig

The entry point that orchestrates the application flow:

1. Parse CLI arguments
2. Handle special commands (help, man, create-config)
3. Load configuration
4. Resolve database path and password
5. Open and decrypt database
6. Search for entry
7. Retrieve field value (with optional TOTP)
8. Output result

### cli.zig

CLI argument parsing with support for:
- Short and long flag forms (`-p`, `--kdbpath`, `-kdbpath`)
- Value flags and boolean flags
- The `Flags` struct containing all parsed options

Key types:
```zig
pub const OutputType = enum { stdout, clipboard };
pub const Flags = struct { ... };
pub fn parseArgs(allocator) !Flags;
```

### config.zig

Simple YAML parser for configuration files:
- Supports `key: value` format
- Handles quoted strings
- Ignores comments and empty lines

Key functions:
```zig
pub fn loadConfig(allocator, path) !Config;
pub fn createExampleConfig(allocator) !void;
pub fn printConfig(cfg, flags) void;
```

### kdbx/ Module

The KDBX parser is the most complex component.

#### header.zig

Parses the KDBX file header:
- File signatures and version detection
- Header fields (cipher, compression, seeds, IVs)
- KDF parameters (AES-KDF, Argon2d/Argon2id)

Key types:
```zig
pub const Version = enum { kdbx3, kdbx4, unknown };
pub const CipherId = enum { aes256_cbc, chacha20, twofish, unknown };
pub const KdfType = enum { aes_kdf, argon2d, argon2id, unknown };
pub const Header = struct { ... };
pub fn parseHeader(allocator, data) !{ header: Header, offset: usize };
```

#### crypto.zig

Cryptographic operations:
- Key derivation (AES-KDF, Argon2d/Argon2id via libargon2)
- AES-256-CBC decryption
- Salsa20 and ChaCha20 for protected values

Key functions:
```zig
pub fn deriveMasterKey(password, header) ![32]u8;
pub fn decryptAes256Cbc(allocator, data, key, iv) ![]u8;
pub const Salsa20State = struct { ... };
pub const ChaCha20State = struct { ... };
```

#### content.zig

Handles the decrypted content:
- Gzip decompression
- KDBX 3.x hashed blocks parsing
- KDBX 4.x inner header parsing
- XML parsing for entries and groups

Key functions:
```zig
pub fn parseContent(allocator, xml, inner_stream, chacha_stream) !*Group;
pub fn decompressGzip(allocator, data) ![]u8;
pub fn parseHashedBlocks(allocator, data) ![]u8;
pub fn parseInnerHeader(allocator, data) !{ stream_key, stream_id, offset };
```

#### entry.zig

Data structures for KeePass entries:

```zig
pub const Entry = struct {
    fields: StringHashMap([]const u8),

    pub fn getField(self, name) ![]const u8;
    pub fn getTitle(self) ?[]const u8;
    pub fn getTotpSecret(self) ?[]const u8;
};

pub const Group = struct {
    name: []const u8,
    groups: ArrayList(*Group),
    entries: ArrayList(*Entry),

    pub fn findGroup(self, name) ?*Group;
    pub fn countEntries(self) usize;
};
```

### search.zig

Entry search with three modes:

1. **Absolute path** (`/Root/Banking/Entry`): Navigate exact hierarchy
2. **Relative path** (`Banking/Entry`): Match pattern anywhere
3. **Simple name** (`Entry`): Search all entries by title

Key types:
```zig
pub const SearchOptions = struct {
    case_sensitive: bool,
    exact_match: bool,
};

pub const SearchResult = struct {
    path: []const u8,
    entry: *Entry,
};

pub fn findEntry(allocator, root, query, options) !ArrayList(SearchResult);
```

### totp.zig

TOTP token generation (RFC 6238):
- Base32 decoding
- HMAC-SHA1
- otpauth:// URI parsing

```zig
pub fn generateToken(allocator, entry) ![]const u8;
fn parseSecret(allocator, input) ![]u8;
fn parseOtpAuthUri(allocator, uri) ![]u8;
fn decodeBase32(allocator, input) ![]u8;
fn generateTotp(secret, digits, period) !u32;
```

### clipboard.zig

Cross-platform clipboard operations:
- Platform detection
- External command execution (pbcopy, xclip, xsel, wl-copy, clip)
- Background process spawning for auto-clear

```zig
pub fn writeToClipboard(data) !void;
pub fn clearClipboard() !void;
pub fn spawnClearProcess(allocator, delay_seconds) !void;
```

### password.zig

Password resolution from multiple sources:
- File reading
- Executable execution
- Interactive prompt (with echo disabled)
- Named pipe support

```zig
pub fn resolvePassword(allocator, source) ![]u8;
```

### debug.zig

Debug logging utilities:
```zig
pub fn setEnabled(enabled: bool) void;
pub fn log(comptime fmt, args) void;
pub fn hexDump(label, data, max_len) void;
pub fn maskSensitive(data) []const u8;
```

## KDBX Format Details

### KDBX 3.x Structure

```
+------------------+
| Signature (8B)   | 0x9AA2D903, 0xB54BFB67
| Version (4B)     | 3.x
+------------------+
| Header Fields    | TLV format (ID, Length 2B, Value)
| ...              |
| End of Header    | ID=0
+------------------+
| Stream Start (32B)| Verification bytes
| Hashed Blocks    | Index(4B) + Hash(32B) + Size(4B) + Data
| ...              |
| Empty Block      | Size=0
+------------------+
| (Compressed XML) | If compression enabled
+------------------+
```

### KDBX 4.x Structure

```
+------------------+
| Signature (8B)   |
| Version (4B)     | 4.x
+------------------+
| Header Fields    | TLV format (ID, Length 4B, Value)
| ...              |
| End of Header    |
+------------------+
| Header Hash (32B)|
| Header HMAC (32B)|
+------------------+
| HMAC Blocks      | HMAC(32B) + Size(4B) + Data
| ...              |
+------------------+
| Inner Header     | Stream ID, Stream Key, Binaries
+------------------+
| (Compressed XML) |
+------------------+
```

## Key Derivation

### AES-KDF (KDBX 3.x default)

1. SHA-256 of password
2. Repeat N times: AES-ECB encrypt with transform seed
3. SHA-256 of result
4. SHA-256(master_seed || transformed_key)

### Argon2d/id (KDBX 4.x default)

1. SHA-256 of password
2. Argon2 with parameters from header
3. SHA-256(master_seed || argon2_result)

## Adding New Features

### Adding a New CLI Flag

1. Add field to `Flags` struct in `cli.zig`
2. Add parsing logic in `parseArgs()`
3. Add to help text in `printHelp()`
4. Handle in `main.zig`

### Adding a New Output Format

1. Implement handler in `output.zig`
2. Add enum variant to `OutputType` in `cli.zig`
3. Update switch in `main.zig`

### Adding KDBX Feature Support

1. Update header parsing in `header.zig` if needed
2. Add crypto support in `crypto.zig`
3. Update content parsing in `content.zig`
4. Update main parsing flow in `kdbx.zig`

## Testing

### Unit Tests

Each module contains inline tests. Run with:
```bash
zig build test
```

### Writing Tests

```zig
test "description of test" {
    const allocator = std.testing.allocator;
    // Test code
    try std.testing.expect(condition);
    try std.testing.expectEqual(expected, actual);
    try std.testing.expectEqualStrings(expected, actual);
}
```

### Integration Tests

Create test files in `test/` and run with:
```bash
./scripts/test.sh --integration
```

## Debugging

Enable debug output:
```bash
kpasscli -d -i "Entry" -p database.kdbx
```

Debug logs show:
- Header parsing details
- Key derivation parameters
- Decryption stages
- Search operations

## Performance Considerations

- Use `std.ArrayList` for dynamic arrays
- Avoid reallocations in hot paths
- Use `errdefer` for cleanup on errors
- Prefer stack allocation when size is known

## Memory Management

- All modules use explicit allocators
- `deinit()` methods free owned memory
- Use `errdefer` for cleanup paths
- Track allocations in structs with `_allocated_*` flags

## Error Handling

Use Zig error unions:
```zig
pub const Error = error{
    InvalidHeader,
    WrongPassword,
    EntryNotFound,
    // ...
};

pub fn function() Error!Result { ... }
```

## Dependencies

### System Libraries

- **libargon2**: Argon2d/id key derivation
- **zlib**: Gzip decompression (via Zig's std.compress)

### Zig Standard Library

- `std.crypto`: AES, SHA-256, HMAC-SHA1, ChaCha20
- `std.compress`: Gzip decompression
- `std.process`: Process spawning
- `std.fs`: File operations

## Build Configuration

The `build.zig` configures:
- Target platforms
- System library linking
- Test targets
- Optimization levels

## Contributing

1. Follow Zig style guide
2. Add tests for new features
3. Update documentation
4. Run full test suite before submitting

## Resources

- [Zig Documentation](https://ziglang.org/documentation/master/)
- [KDBX File Format](https://keepass.info/help/kb/kdbx_4.html)
- [RFC 6238 (TOTP)](https://tools.ietf.org/html/rfc6238)
- [Argon2 Spec](https://github.com/P-H-C/phc-winner-argon2)
