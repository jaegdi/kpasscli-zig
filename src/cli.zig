const std = @import("std");

pub const OutputType = enum {
    stdout,
    clipboard,
};

pub const Flags = struct {
    // Database & Password
    kdbpath: ?[]const u8 = null,
    kdbpassword: ?[]const u8 = null,
    config_path: ?[]const u8 = null,

    // Search & Retrieval
    item: ?[]const u8 = null,
    fieldname: []const u8 = "Password",
    case_sensitive: bool = false,
    exact_match: bool = false,

    // Output Control
    output_type: OutputType = .stdout,
    clear_after: u32 = 20,

    // TOTP/2FA
    totp_only: bool = false,
    password_totp: bool = false,

    // Configuration Commands
    create_config: bool = false,
    print_config: bool = false,

    // Documentation
    help: bool = false,
    man: bool = false,

    // Debug/Internal
    verify: bool = false,
    debug: bool = false,
    clear_clipboard: bool = false,

    // Allocated strings tracking
    _allocated_kdbpath: bool = false,
    _allocated_kdbpassword: bool = false,
    _allocated_config: bool = false,
    _allocated_item: bool = false,
    _allocated_fieldname: bool = false,

    pub fn deinit(self: *const Flags, allocator: std.mem.Allocator) void {
        if (self._allocated_kdbpath) if (self.kdbpath) |p| allocator.free(p);
        if (self._allocated_kdbpassword) if (self.kdbpassword) |p| allocator.free(p);
        if (self._allocated_config) if (self.config_path) |p| allocator.free(p);
        if (self._allocated_item) if (self.item) |p| allocator.free(p);
        if (self._allocated_fieldname and !std.mem.eql(u8, self.fieldname, "Password")) {
            allocator.free(self.fieldname);
        }
    }
};

/// Parse command-line arguments from a list of strings
pub fn parseArgsFromList(args: []const []const u8) !Flags {
    var flags = Flags{};
    var i: usize = 1; // Skip program name

    while (i < args.len) : (i += 1) {
        const arg = args[i];

        // Database path
        if (matchFlag(arg, "-p", "--kdbpath", "-kdbpath")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            flags.kdbpath = args[i];
        }
        // Password file
        else if (matchFlag(arg, "-w", "--kdbpassword", "-kdbpassword")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            flags.kdbpassword = args[i];
        }
        // Config file
        else if (matchFlag(arg, "-cf", "--config", "-config")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            flags.config_path = args[i];
        }
        // Item name
        else if (matchFlag(arg, "-i", "--item", "-item")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            flags.item = args[i];
        }
        // Field name
        else if (matchFlag(arg, "-f", "--fieldname", "-fieldname")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            flags.fieldname = args[i];
        }
        // Case sensitive
        else if (matchFlag(arg, "-cs", "--case-sensitive", "-case-sensitive")) {
            flags.case_sensitive = true;
        }
        // Exact match
        else if (matchFlag(arg, "-e", "--exact-match", "-exact-match")) {
            flags.exact_match = true;
        }
        // Output type
        else if (matchFlag(arg, "-o", "--out", "-out")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            const val = args[i];
            if (std.mem.eql(u8, val, "clipboard")) {
                flags.output_type = .clipboard;
            } else if (std.mem.eql(u8, val, "stdout")) {
                flags.output_type = .stdout;
            } else {
                return error.InvalidOutputType;
            }
        }
        // Clipboard shortcut
        else if (matchFlag(arg, "-c", "--clipboard", "-clipboard")) {
            flags.output_type = .clipboard;
        }
        // Clear after
        else if (matchFlag(arg, "-ca", "--clear-after", "-clear-after")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            const val = args[i];
            flags.clear_after = std.fmt.parseInt(u32, val, 10) catch return error.InvalidNumber;
        }
        // TOTP only
        else if (matchFlag(arg, "-t", "--totp", "-totp")) {
            flags.totp_only = true;
        }
        // Password + TOTP
        else if (matchFlag(arg, "-pt", "--password-totp", "-password-totp")) {
            flags.password_totp = true;
        }
        // Create config
        else if (matchFlag(arg, "-cc", "--create-config", "-create-config")) {
            flags.create_config = true;
        }
        // Print config
        else if (matchFlag(arg, "-pc", "--print-config", "-print-config")) {
            flags.print_config = true;
        }
        // Help
        else if (matchFlag(arg, "-h", "--help", "-help")) {
            flags.help = true;
        }
        // Manual
        else if (matchFlag(arg, "-m", "--man", "-man")) {
            flags.man = true;
        }
        // Verify
        else if (matchFlag(arg, "-v", "--verify", "-verify")) {
            flags.verify = true;
        }
        // Debug
        else if (matchFlag(arg, "-d", "--debug", "-debug")) {
            flags.debug = true;
        }
        // Internal: clear clipboard
        else if (std.mem.eql(u8, arg, "--clear-clipboard")) {
            flags.clear_clipboard = true;
        }
        // Unknown flag
        else if (std.mem.startsWith(u8, arg, "-")) {
            std.debug.print("Unknown flag: {s}\n", .{arg});
            return error.UnknownFlag;
        }
    }

    return flags;
}

fn matchFlag(arg: []const u8, short: []const u8, long: []const u8, alt: []const u8) bool {
    return std.mem.eql(u8, arg, short) or
        std.mem.eql(u8, arg, long) or
        std.mem.eql(u8, arg, alt);
}

pub fn printHelp() void {
    const help_text =
        \\kpasscli - KeePass CLI for secure password retrieval
        \\
        \\USAGE:
        \\    kpasscli -i <entry> [OPTIONS]
        \\
        \\REQUIRED:
        \\    -i, --item <name>       Entry name or path to retrieve
        \\
        \\DATABASE:
        \\    -p, --kdbpath <path>    Path to KeePass database file
        \\    -w, --kdbpassword <p>   Password file or executable
        \\    -cf, --config <path>    Config file path
        \\
        \\SEARCH:
        \\    -f, --fieldname <name>  Field to retrieve (default: Password)
        \\    -cs, --case-sensitive   Enable case-sensitive matching
        \\    -e, --exact-match       Enable exact match (no partial)
        \\
        \\OUTPUT:
        \\    -o, --out <type>        Output type: stdout or clipboard
        \\    -c, --clipboard         Shortcut for -o clipboard
        \\    -ca, --clear-after <s>  Clear clipboard after N seconds (default: 20)
        \\
        \\TOTP:
        \\    -t, --totp              Output only TOTP token
        \\    -pt, --password-totp    Append TOTP to password
        \\
        \\CONFIG:
        \\    -cc, --create-config    Create example config file
        \\    -pc, --print-config     Print loaded configuration
        \\
        \\OTHER:
        \\    -h, --help              Show this help
        \\    -m, --man               Show full manual
        \\    -v, --verify            Show found entry path
        \\    -d, --debug             Enable debug logging
        \\
        \\EXAMPLES:
        \\    kpasscli -p db.kdbx -i "Banking/MyBank" -c
        \\    kpasscli -i "/Root/Email/Gmail" -f UserName
        \\    kpasscli -i "MyEntry" -t
        \\
        \\Version: 1.0.0
        \\
    ;
    std.debug.print("{s}", .{help_text});
}

pub fn printManual() void {
    const manual =
        \\KPASSCLI(1)                    User Commands                    KPASSCLI(1)
        \\
        \\NAME
        \\    kpasscli - KeePass command-line interface for secure password retrieval
        \\
        \\SYNOPSIS
        \\    kpasscli -i <entry> [-p <database>] [-f <field>] [OPTIONS]
        \\
        \\DESCRIPTION
        \\    kpasscli is a command-line tool for retrieving entries from KeePass
        \\    databases (KDBX format). It is designed for secure automation without
        \\    exposing passwords in command-line arguments or process lists.
        \\
        \\    Passwords are never passed via command-line. Instead, they are read
        \\    from files, executables, or interactive prompts.
        \\
        \\SEARCH MODES
        \\    Absolute Path (starts with "/")
        \\        Searches the exact group hierarchy.
        \\        Example: /Root/Banking/MyAccount
        \\
        \\    Relative Path (contains "/" but doesn't start with "/")
        \\        Searches for the path pattern anywhere in the database.
        \\        Example: Banking/MyAccount
        \\
        \\    Simple Name (no "/" in query)
        \\        Searches all entries by title.
        \\        Example: MyAccount
        \\
        \\PASSWORD RESOLUTION
        \\    Password is resolved in the following order (first found wins):
        \\    1. -w/--kdbpassword command-line flag
        \\    2. KPASSCLI_kdbpassword or KPASSCLI_KDBPASS environment variable
        \\    3. password_file from config file
        \\    4. password_executable from config file
        \\    5. Interactive prompt (terminal required)
        \\
        \\    If the password source is an executable (has execute permission),
        \\    it will be run and its stdout used as the password.
        \\
        \\CONFIG FILE
        \\    Default location: ~/.config/kpasscli/config.yaml
        \\
        \\    Example:
        \\        database_path: /path/to/database.kdbx
        \\        default_output: stdout
        \\        password_file: /path/to/password.txt
        \\
        \\ENVIRONMENT VARIABLES
        \\    KPASSCLI_KDBPATH          Override database path
        \\    KPASSCLI_kdbpassword      Password source file/executable
        \\    KPASSCLI_KDBPASS          Alias for KPASSCLI_kdbpassword
        \\    KPASSCLI_OUT              Default output type (stdout/clipboard)
        \\
        \\TOTP SUPPORT
        \\    kpasscli can generate TOTP tokens from secrets stored in entries.
        \\    Supported field names: "otp", "TimeOtp-Secret-Base32"
        \\    Supported formats:
        \\      - Raw base32: JBSWY3DPEHPK3PXP
        \\      - OTPAuth URI: otpauth://totp/account?secret=...
        \\
        \\SECURITY
        \\    - Passwords never appear in command-line arguments
        \\    - Clipboard auto-clears after configurable delay
        \\    - Debug logs mask sensitive values
        \\
        \\EXIT STATUS
        \\    0   Success
        \\    1   Error (database error, entry not found, etc.)
        \\
        \\EXAMPLES
        \\    Get password for entry "Gmail":
        \\        kpasscli -p ~/passwords.kdbx -i Gmail
        \\
        \\    Copy password to clipboard:
        \\        kpasscli -i "Email/Gmail" -c
        \\
        \\    Get TOTP token only:
        \\        kpasscli -i "Banking/MyBank" -t
        \\
        \\    Get password with TOTP appended:
        \\        kpasscli -i "Banking/MyBank" -pt
        \\
        \\    Get username field:
        \\        kpasscli -i "MyEntry" -f UserName
        \\
        \\VERSION
        \\    1.0.0 (Zig implementation)
        \\
        \\AUTHORS
        \\    Port of kpasscli Go implementation.
        \\
    ;
    std.debug.print("{s}", .{manual});
}

test "parse empty args returns defaults" {
    // Test basic flag structure
    const flags = Flags{};
    try std.testing.expect(flags.help == false);
    try std.testing.expect(flags.debug == false);
    try std.testing.expectEqualStrings("Password", flags.fieldname);
}

test "matchFlag" {
    try std.testing.expect(matchFlag("-p", "-p", "--kdbpath", "-kdbpath"));
    try std.testing.expect(matchFlag("--kdbpath", "-p", "--kdbpath", "-kdbpath"));
    try std.testing.expect(matchFlag("-kdbpath", "-p", "--kdbpath", "-kdbpath"));
    try std.testing.expect(!matchFlag("-x", "-p", "--kdbpath", "-kdbpath"));
}
