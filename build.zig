const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Main executable module
    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    // Add Homebrew library paths for macOS
    exe_mod.addLibraryPath(.{ .cwd_relative = "/opt/homebrew/lib" });
    exe_mod.addIncludePath(.{ .cwd_relative = "/opt/homebrew/include" });

    // Link system libraries
    exe_mod.linkSystemLibrary("argon2", .{});
    exe_mod.linkSystemLibrary("z", .{});
    exe_mod.linkSystemLibrary("pthread", .{});

    // Main executable
    const exe = b.addExecutable(.{
        .name = "kpasscli",
        .root_module = exe_mod,
    });

    b.installArtifact(exe);

    // Run command
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());

    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    const run_step = b.step("run", "Run kpasscli");
    run_step.dependOn(&run_cmd.step);

    // Unit test module
    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    test_mod.addLibraryPath(.{ .cwd_relative = "/opt/homebrew/lib" });
    test_mod.addIncludePath(.{ .cwd_relative = "/opt/homebrew/include" });
    test_mod.linkSystemLibrary("argon2", .{});
    test_mod.linkSystemLibrary("z", .{});
    test_mod.linkSystemLibrary("pthread", .{});

    // Unit tests
    const unit_tests = b.addTest(.{
        .root_module = test_mod,
    });

    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    // KDBX test module
    const kdbx_test_mod = b.createModule(.{
        .root_source_file = b.path("src/kdbx/kdbx.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    kdbx_test_mod.addLibraryPath(.{ .cwd_relative = "/opt/homebrew/lib" });
    kdbx_test_mod.addIncludePath(.{ .cwd_relative = "/opt/homebrew/include" });
    kdbx_test_mod.linkSystemLibrary("argon2", .{});
    kdbx_test_mod.linkSystemLibrary("z", .{});
    kdbx_test_mod.linkSystemLibrary("pthread", .{});

    // KDBX tests
    const kdbx_tests = b.addTest(.{
        .root_module = kdbx_test_mod,
    });

    const run_kdbx_tests = b.addRunArtifact(kdbx_tests);
    const kdbx_test_step = b.step("test-kdbx", "Run KDBX parser tests");
    kdbx_test_step.dependOn(&run_kdbx_tests.step);
}
