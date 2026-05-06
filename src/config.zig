const std = @import("std");
const cli = @import("cli.zig");

pub const Config = struct {
    database_path: ?[]const u8 = null,
    default_output: cli.OutputType = .stdout,
    password_file: ?[]const u8 = null,
    password_executable: ?[]const u8 = null,
    output_format: []const u8 = "text",

    // Track what needs to be freed
    _allocated: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 },
    _allocator: ?std.mem.Allocator = null,

    pub fn init(allocator: std.mem.Allocator) Config {
        return Config{
            ._allocated = .{ .items = &.{}, .capacity = 0 },
            ._allocator = allocator,
        };
    }

    pub fn deinit(self: *Config) void {
        if (self._allocator) |alloc| {
            for (self._allocated.items) |ptr| {
                alloc.free(ptr);
            }
            self._allocated.deinit(alloc);
        }
    }

    fn trackAllocation(self: *Config, ptr: []const u8) void {
        if (self._allocator) |alloc| {
            self._allocated.append(alloc, ptr) catch {};
        }
    }
};

/// Get environment variable using C library
fn getEnv(name: [:0]const u8) ?[]const u8 {
    const result = std.c.getenv(name.ptr);
    if (result) |ptr| {
        return std.mem.span(ptr);
    }
    return null;
}

/// Load configuration from YAML file
pub fn loadConfig(allocator: std.mem.Allocator, io: std.Io, config_path: ?[]const u8) !Config {
    var cfg = Config.init(allocator);
    errdefer cfg.deinit();

    const path = config_path orelse blk: {
        const default_path = getDefaultConfigPath(allocator) catch |err| {
            if (err == error.EnvironmentVariableNotFound) {
                return cfg;
            }
            return err;
        };
        break :blk default_path;
    };
    defer if (config_path == null) allocator.free(path);

    const cwd = std.Io.Dir.cwd();
    const file = cwd.openFile(io, path, .{}) catch |err| {
        if (err == error.FileNotFound) {
            return cfg;
        }
        return err;
    };
    defer file.close(io);

    var content_buf: [1024 * 1024]u8 = undefined;
    const bytes_read = file.readPositionalAll(io, &content_buf, 0) catch {
        return cfg;
    };
    const content = content_buf[0..bytes_read];

    try parseYaml(allocator, content, &cfg);

    return cfg;
}

fn getDefaultConfigPath(allocator: std.mem.Allocator) ![]const u8 {
    const home = getEnv("HOME") orelse return error.EnvironmentVariableNotFound;
    return std.fmt.allocPrint(allocator, "{s}/.config/kpasscli/config.yaml", .{home});
}

/// Simple YAML parser for our specific config format
fn parseYaml(allocator: std.mem.Allocator, content: []const u8, cfg: *Config) !void {
    var lines = std.mem.splitScalar(u8, content, '\n');

    while (lines.next()) |line| {
        // Skip empty lines and comments
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        // Find colon separator
        const colon_idx = std.mem.indexOf(u8, trimmed, ":") orelse continue;

        const key = std.mem.trim(u8, trimmed[0..colon_idx], " \t");
        var value = std.mem.trim(u8, trimmed[colon_idx + 1 ..], " \t");

        // Remove quotes if present
        if (value.len >= 2) {
            if ((value[0] == '"' and value[value.len - 1] == '"') or
                (value[0] == '\'' and value[value.len - 1] == '\''))
            {
                value = value[1 .. value.len - 1];
            }
        }

        // Skip empty values
        if (value.len == 0) continue;

        // Map keys to config fields
        if (std.mem.eql(u8, key, "database_path")) {
            cfg.database_path = try allocator.dupe(u8, value);
            cfg.trackAllocation(cfg.database_path.?);
        } else if (std.mem.eql(u8, key, "default_output")) {
            if (std.mem.eql(u8, value, "clipboard")) {
                cfg.default_output = .clipboard;
            } else {
                cfg.default_output = .stdout;
            }
        } else if (std.mem.eql(u8, key, "password_file")) {
            cfg.password_file = try allocator.dupe(u8, value);
            cfg.trackAllocation(cfg.password_file.?);
        } else if (std.mem.eql(u8, key, "password_executable")) {
            cfg.password_executable = try allocator.dupe(u8, value);
            cfg.trackAllocation(cfg.password_executable.?);
        } else if (std.mem.eql(u8, key, "output_format")) {
            cfg.output_format = try allocator.dupe(u8, value);
            cfg.trackAllocation(cfg.output_format);
        }
    }
}

/// Create example configuration file
pub fn createExampleConfig(allocator: std.mem.Allocator, io: std.Io) !void {
    const home = getEnv("HOME") orelse {
        std.debug.print("Error: HOME environment variable not set\n", .{});
        return error.EnvironmentVariableNotFound;
    };

    const dir_path = try std.fmt.allocPrint(allocator, "{s}/.config/kpasscli", .{home});
    defer allocator.free(dir_path);

    const file_path = try std.fmt.allocPrint(allocator, "{s}/config.yaml", .{dir_path});
    defer allocator.free(file_path);

    // Create directory if it doesn't exist
    const cwd = std.Io.Dir.cwd();
    cwd.createDirPath(io, dir_path) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };

    // Check if file already exists
    if (cwd.openFile(io, file_path, .{})) |f| {
        f.close(io);
        std.debug.print("Config file already exists: {s}\n", .{file_path});
        return;
    } else |_| {}

    const example_config =
        \\# kpasscli Configuration File
        \\#
        \\# This file configures default settings for kpasscli.
        \\# Command-line arguments take precedence over these settings.
        \\
        \\# Path to KeePass database file
        \\# database_path: /path/to/your/database.kdbx
        \\
        \\# Default output type: stdout or clipboard
        \\default_output: stdout
        \\
        \\# Path to file containing database password
        \\# password_file: /path/to/password.txt
        \\
        \\# Path to executable that outputs database password
        \\# The executable will be run and its stdout used as password
        \\# password_executable: /path/to/get_password.sh
        \\
        \\# Output format for --show-all: text or json
        \\output_format: text
        \\
    ;

    const file = try cwd.createFile(io, file_path, .{});
    defer file.close(io);

    try file.writeStreamingAll(io, example_config);

    std.debug.print("Created config file: {s}\n", .{file_path});
}

/// Print current configuration
pub fn printConfig(cfg: Config, flags: cli.Flags) void {
    std.debug.print("=== Configuration ===\n", .{});
    std.debug.print("\n[Config File]\n", .{});

    if (cfg.database_path) |p| {
        std.debug.print("  database_path: {s}\n", .{p});
    } else {
        std.debug.print("  database_path: (not set)\n", .{});
    }

    std.debug.print("  default_output: {s}\n", .{@tagName(cfg.default_output)});

    if (cfg.password_file) |p| {
        std.debug.print("  password_file: {s}\n", .{p});
    }
    if (cfg.password_executable) |p| {
        std.debug.print("  password_executable: {s}\n", .{p});
    }

    std.debug.print("\n[CLI Flags]\n", .{});
    if (flags.kdbpath) |p| {
        std.debug.print("  kdbpath: {s}\n", .{p});
    }
    if (flags.item) |i| {
        std.debug.print("  item: {s}\n", .{i});
    }
    std.debug.print("  fieldname: {s}\n", .{flags.fieldname});
    std.debug.print("  output: {s}\n", .{@tagName(flags.output_type)});
    std.debug.print("  clear_after: {} seconds\n", .{flags.clear_after});
    std.debug.print("  case_sensitive: {}\n", .{flags.case_sensitive});
    std.debug.print("  exact_match: {}\n", .{flags.exact_match});
}

test "parseYaml basic" {
    const allocator = std.testing.allocator;

    const yaml =
        \\database_path: /path/to/db.kdbx
        \\default_output: clipboard
        \\password_file: /path/to/pass.txt
    ;

    var cfg = Config.init(allocator);
    defer cfg.deinit();

    try parseYaml(allocator, yaml, &cfg);

    try std.testing.expectEqualStrings("/path/to/db.kdbx", cfg.database_path.?);
    try std.testing.expect(cfg.default_output == .clipboard);
    try std.testing.expectEqualStrings("/path/to/pass.txt", cfg.password_file.?);
}

test "parseYaml with quotes" {
    const allocator = std.testing.allocator;

    const yaml =
        \\database_path: "/path/with spaces/db.kdbx"
        \\password_file: '/another/path.txt'
    ;

    var cfg = Config.init(allocator);
    defer cfg.deinit();

    try parseYaml(allocator, yaml, &cfg);

    try std.testing.expectEqualStrings("/path/with spaces/db.kdbx", cfg.database_path.?);
    try std.testing.expectEqualStrings("/another/path.txt", cfg.password_file.?);
}

test "parseYaml with comments" {
    const allocator = std.testing.allocator;

    const yaml =
        \\# This is a comment
        \\database_path: /path/to/db.kdbx
        \\# Another comment
        \\
        \\default_output: stdout
    ;

    var cfg = Config.init(allocator);
    defer cfg.deinit();

    try parseYaml(allocator, yaml, &cfg);

    try std.testing.expectEqualStrings("/path/to/db.kdbx", cfg.database_path.?);
    try std.testing.expect(cfg.default_output == .stdout);
}
