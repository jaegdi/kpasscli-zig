# kpasscli-zig

A command-line interface for KeePass databases, written in Zig. This is a port of the [kpasscli](../README.md) Go application.

**Note:** This implementation targets Zig 0.16.x. Uses C library bindings for zlib and argon2.

## Features

- Read and decrypt KeePass KDBX databases (version 3.x and 4.x)
- Support for AES-256 and ChaCha20 encryption
- Argon2d/Argon2id and AES-KDF key derivation
- Flexible entry search (absolute path, relative path, or simple name)
- TOTP token generation (RFC 6238)
- Cross-platform clipboard support with auto-clear
- Secure password handling (never exposed in command line)
- YAML configuration files

## Installation

### Prerequisites

- [Zig](https://ziglang.org/download/) (0.16.0 or later)
- libargon2 development files:
  - **macOS**: `brew install argon2`
  - **Debian/Ubuntu**: `apt install libargon2-dev`
  - **Fedora**: `dnf install libargon2-devel`
  - **Arch**: `pacman -S argon2`
- zlib development files:
  - **macOS**: Usually pre-installed
  - **Debian/Ubuntu**: `apt install zlib1g-dev`
  - **Fedora**: `dnf install zlib-devel`
  - **Arch**: `pacman -S zlib`

### Building from Source

```bash
# Clone the repository
git clone https://github.com/youruser/kpasscli.git
cd kpasscli/kpasscli-zig

# Build
./scripts/build.sh

# Or build with optimizations
./scripts/build.sh --release

# Install
./scripts/install.sh
```

### Cross-Compilation

Build for all supported platforms:

```bash
./scripts/build.sh --all
```

Or for a specific target:

```bash
./scripts/build.sh --target x86_64-linux-gnu --release
./scripts/build.sh --target aarch64-macos --release
./scripts/build.sh --target x86_64-windows-gnu --release
```

## Usage

### Basic Usage

```bash
# Get password for an entry
kpasscli -p database.kdbx -i "MyEntry"

# Copy password to clipboard
kpasscli -p database.kdbx -i "MyEntry" -c

# Get a specific field
kpasscli -p database.kdbx -i "MyEntry" -f UserName

# Get TOTP token
kpasscli -p database.kdbx -i "MyEntry" -t

# Get password with TOTP appended
kpasscli -p database.kdbx -i "MyEntry" -pt
```

### Search Modes

**Absolute Path** (starts with `/`):
```bash
kpasscli -i "/Root/Banking/MyAccount"
```

**Relative Path** (contains `/`):
```bash
kpasscli -i "Banking/MyAccount"
```

**Simple Name** (no `/`):
```bash
kpasscli -i "MyAccount"
```

### Command-Line Options

```
DATABASE & PASSWORD:
  -p, --kdbpath <path>      Path to KeePass database file
  -w, --kdbpassword <path>  Password file or executable
  -cf, --config <path>      Config file path

SEARCH:
  -i, --item <name>         Entry name or path (required)
  -f, --fieldname <name>    Field to retrieve (default: Password)
  -cs, --case-sensitive     Enable case-sensitive matching
  -e, --exact-match         Enable exact match (no partial)

OUTPUT:
  -o, --out <type>          Output type: stdout or clipboard
  -c, --clipboard           Shortcut for -o clipboard
  -ca, --clear-after <s>    Clear clipboard after N seconds (default: 20)

TOTP:
  -t, --totp                Output only TOTP token
  -pt, --password-totp      Append TOTP to password

CONFIG:
  -cc, --create-config      Create example config file
  -pc, --print-config       Print loaded configuration

OTHER:
  -h, --help                Show help message
  -m, --man                 Show full manual
  -v, --verify              Show found entry path
  -d, --debug               Enable debug logging
```

### Configuration File

Default location: `~/.config/kpasscli/config.yaml`

Create a config file:
```bash
kpasscli --create-config
```

Example configuration:
```yaml
# Path to KeePass database
database_path: /path/to/database.kdbx

# Default output type: stdout or clipboard
default_output: stdout

# Password from file
password_file: /path/to/password.txt

# Or password from executable
# password_executable: /path/to/get_password.sh
```

### Environment Variables

| Variable | Description |
|----------|-------------|
| `KPASSCLI_KDBPATH` | Override database path |
| `KPASSCLI_kdbpassword` | Password source file/executable |
| `KPASSCLI_KDBPASS` | Alias for password source |
| `KPASSCLI_OUT` | Default output type |

## Password Resolution

Password is resolved in order (first found wins):

1. `-w/--kdbpassword` command-line flag
2. `KPASSCLI_kdbpassword` or `KPASSCLI_KDBPASS` environment variable
3. `password_file` from config file
4. `password_executable` from config file
5. Interactive prompt (terminal required)

If the source is executable, it will be run and its stdout used as the password.

## TOTP Support

kpasscli can generate TOTP tokens from secrets stored in entry fields:

- Field names: `otp`, `TimeOtp-Secret-Base32`, `TOTP Seed`, `TOTP`
- Supported formats:
  - Raw base32: `JBSWY3DPEHPK3PXP`
  - OTPAuth URI: `otpauth://totp/account?secret=...`

## Security

- Passwords are **never** passed via command-line arguments
- Clipboard auto-clears after configurable delay (default: 20 seconds)
- Debug logs mask sensitive values
- Uses Argon2d/Argon2id for modern KDBX 4.x databases

## Supported Platforms

- Linux (x86_64, ARM64)
- macOS (x86_64, ARM64/Apple Silicon)
- Windows (x86_64)

## Clipboard Tools

The following clipboard tools are used per platform:

| Platform | Tool |
|----------|------|
| macOS | `pbcopy` (built-in) |
| Linux/X11 | `xclip` or `xsel` |
| Linux/Wayland | `wl-copy` |
| Windows | `clip.exe` (built-in) |

## Testing

```bash
# Run unit tests
./scripts/test.sh

# Verbose output
./scripts/test.sh --verbose

# With integration tests
./scripts/test.sh --integration
```

## License

Same license as the parent kpasscli project.

## See Also

- [DEVELOPERS.md](DEVELOPERS.md) - Developer documentation
- [Original Go implementation](../) - The Go version of kpasscli
