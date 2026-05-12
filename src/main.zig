const std = @import("std");
const cli = @import("cli.zig");
const config = @import("config.zig");
const kdbx = @import("kdbx/kdbx.zig");
const search = @import("search.zig");
const totp = @import("totp.zig");
const clipboard = @import("clipboard.zig");
const output = @import("output.zig");
const password_mod = @import("password.zig");
const debug = @import("debug.zig");

pub const std_options: std.Options = .{
    .log_level = .info,
};

const version = "1.0.0";

/// Get environment variable using C library
fn getEnv(name: [:0]const u8) ?[]const u8 {
    const result = std.c.getenv(name.ptr);
    if (result) |ptr| {
        return std.mem.span(ptr);
    }
    return null;
}

pub fn main(init: std.process.Init.Minimal) !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // Initialize threaded I/O
    var threaded = std.Io.Threaded.init(allocator, .{
        .argv0 = std.Io.Threaded.Argv0.init(init.args),
        .environ = init.environ,
    });
    const io = threaded.io();

    // Get arguments using the managed version
    var args_list: std.ArrayListUnmanaged([]const u8) = .{ .items = &.{}, .capacity = 0 };
    defer args_list.deinit(allocator);

    // Create iterator using initAllocator for cross-platform compatibility
    var args_iter = try std.process.Args.Iterator.initAllocator(init.args, allocator);
    defer args_iter.deinit();

    while (args_iter.next()) |arg| {
        try args_list.append(allocator, arg);
    }

    // Parse CLI arguments
    const flags = cli.parseArgsFromList(args_list.items) catch |err| {
        if (err == error.HelpRequested) {
            return;
        }
        std.debug.print("Error parsing arguments: {}\n", .{err});
        std.process.exit(1);
    };
    defer flags.deinit(allocator);

    // Initialize debug logging
    debug.setEnabled(flags.debug);

    // Handle special commands
    if (flags.help) {
        cli.printHelp();
        return;
    }

    if (flags.man) {
        cli.printManual();
        return;
    }

    if (flags.create_config) {
        config.createExampleConfig(allocator, io) catch |err| {
            std.debug.print("Error creating config: {}\n", .{err});
            std.process.exit(1);
        };
        return;
    }

    // Handle internal clipboard clear command
    if (flags.clear_clipboard) {
        clipboard.clearClipboard() catch |err| {
            debug.log("Failed to clear clipboard: {}", .{err});
        };
        return;
    }

    // Run main application
    runApp(allocator, io, flags) catch |err| {
        std.debug.print("Error: {}\n", .{err});
        std.process.exit(1);
    };
}

fn runApp(allocator: std.mem.Allocator, io: std.Io, flags: cli.Flags) !void {
    // Load configuration
    var cfg: config.Config = config.loadConfig(allocator, io, flags.config_path) catch config.Config{};
    defer @constCast(&cfg).deinit();

    // Print config if requested
    if (flags.print_config) {
        config.printConfig(cfg, flags);
        return;
    }

    // Resolve database path (CLI > ENV > Config)
    const db_path = flags.kdbpath orelse
        getEnv("KPASSCLI_KDBPATH") orelse
        cfg.database_path orelse {
        return error.DatabasePathRequired;
    };

    // Validate item parameter
    const item = flags.item orelse {
        return error.ItemRequired;
    };

    debug.log("Database path: {s}", .{db_path});
    debug.log("Item query: {s}", .{item});

    // Resolve password
    const password_source = flags.kdbpassword orelse
        getEnv("KPASSCLI_kdbpassword") orelse
        getEnv("KPASSCLI_KDBPASS") orelse
        cfg.password_file orelse
        cfg.password_executable;

    const password_str = try password_mod.resolvePassword(allocator, io, password_source);
    defer allocator.free(password_str);

    debug.log("Password resolved (length: {})", .{password_str.len});

    // Open and decrypt database
    var database = try kdbx.openDatabase(allocator, io, db_path, password_str);
    defer database.deinit();

    debug.log("Database opened successfully", .{});

    // Search for entry
    const search_opts = search.SearchOptions{
        .case_sensitive = flags.case_sensitive,
        .exact_match = flags.exact_match,
    };

    var results = try search.findEntry(allocator, database.root, item, search_opts);
    defer {
        for (results.items) |r| {
            allocator.free(r.path);
        }
        results.deinit(allocator);
    }

    if (results.items.len == 0) {
        return error.EntryNotFound;
    }

    // If multiple entries found, check for exact path match
    var selected_result: ?search.SearchResult = null;
    if (results.items.len == 1) {
        selected_result = results.items[0];
    } else {
        // Try to find exact path match
        for (results.items) |r| {
            if (std.mem.eql(u8, r.path, item)) {
                selected_result = r;
                break;
            }
        }

        if (selected_result == null) {
            std.debug.print("Multiple entries found:\n", .{});
            for (results.items) |r| {
                std.debug.print("  {s}\n", .{r.path});
            }
            return error.MultipleEntriesFound;
        }
    }

    const result = selected_result.?;

    if (flags.verify) {
        std.debug.print("Found: {s}\n", .{result.path});
    }

    // Get field value
    var field_value: []const u8 = undefined;
    var should_free_field: bool = false;

    if (flags.totp_only) {
        // Output only TOTP token
        field_value = try totp.generateToken(allocator, result.entry);
        should_free_field = true;
    } else {
        // Get specified field
        field_value = try result.entry.getField(flags.fieldname);

        if (flags.password_totp) {
            // Append TOTP token to password
            const token = try totp.generateToken(allocator, result.entry);
            defer allocator.free(token);

            const combined = try std.fmt.allocPrint(allocator, "{s}{s}", .{ field_value, token });
            field_value = combined;
            should_free_field = true;
        }
    }
    defer if (should_free_field) allocator.free(field_value);

    // Output result
    switch (flags.output_type) {
        .stdout => {
            try output.writeStdout(field_value);
        },
        .clipboard => {
            try clipboard.writeToClipboard(field_value);

            if (flags.clear_after > 0) {
                try clipboard.spawnClearProcess(allocator, flags.clear_after);
            }
        },
    }
}

test "main module imports" {
    _ = cli;
    _ = config;
    _ = kdbx;
    _ = search;
    _ = totp;
    _ = clipboard;
    _ = output;
    _ = password_mod;
    _ = debug;
}
