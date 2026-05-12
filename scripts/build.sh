#!/bin/bash
# Build script for kpasscli-zig
# Supports cross-compilation for Linux, macOS, and Windows

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$PROJECT_DIR/zig-out"

cd "$PROJECT_DIR"

# Parse arguments
TARGET=""
RELEASE=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --release)
            RELEASE="-Doptimize=ReleaseSafe"
            shift
            ;;
        --fast)
            RELEASE="-Doptimize=ReleaseFast"
            shift
            ;;
        --target)
            TARGET="-Dtarget=$2"
            shift 2
            ;;
        --all)
            # Build for all platforms
            echo "Building for all platforms..."

            # Linux x86_64
            echo "Building for Linux x86_64..."
            zig build -Dtarget=x86_64-linux-gnu -Doptimize=ReleaseSafe
            mkdir -p "$BUILD_DIR/linux-amd64"
            cp "$BUILD_DIR/bin/kpasscli" "$BUILD_DIR/linux-amd64/" 2>/dev/null || true

            # Linux ARM64
            echo "Building for Linux ARM64..."
            zig build -Dtarget=aarch64-linux-gnu -Doptimize=ReleaseSafe
            mkdir -p "$BUILD_DIR/linux-arm64"
            cp "$BUILD_DIR/bin/kpasscli" "$BUILD_DIR/linux-arm64/" 2>/dev/null || true

            # macOS x86_64
            echo "Building for macOS x86_64..."
            zig build -Dtarget=x86_64-macos -Doptimize=ReleaseSafe
            mkdir -p "$BUILD_DIR/darwin-amd64"
            cp "$BUILD_DIR/bin/kpasscli" "$BUILD_DIR/darwin-amd64/" 2>/dev/null || true

            # macOS ARM64
            echo "Building for macOS ARM64..."
            zig build -Dtarget=aarch64-macos -Doptimize=ReleaseSafe
            mkdir -p "$BUILD_DIR/darwin-arm64"
            cp "$BUILD_DIR/bin/kpasscli" "$BUILD_DIR/darwin-arm64/" 2>/dev/null || true

            # Windows x86_64
            echo "Building for Windows x86_64..."
            zig build -Dtarget=x86_64-windows-gnu -Doptimize=ReleaseSafe
            mkdir -p "$BUILD_DIR/windows-amd64"
            cp "$BUILD_DIR/bin/kpasscli.exe" "$BUILD_DIR/windows-amd64/" 2>/dev/null || true

            echo "Build complete. Binaries in: $BUILD_DIR/"
            exit 0
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --release       Build with release optimizations (safe)"
            echo "  --fast          Build for maximum speed (no safety checks)"
            echo "  --target <T>    Cross-compile for target (e.g., x86_64-linux-gnu)"
            echo "  --all           Build for all supported platforms"
            echo "  --help          Show this help"
            echo ""
            echo "Targets:"
            echo "  x86_64-linux-gnu      Linux x86_64"
            echo "  aarch64-linux-gnu     Linux ARM64"
            echo "  x86_64-macos          macOS x86_64"
            echo "  aarch64-macos         macOS ARM64"
            echo "  x86_64-windows-gnu    Windows x86_64"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# Build
echo "Building kpasscli..."
zig build $TARGET $RELEASE

echo "Build complete."
echo "Binary: $BUILD_DIR/bin/kpasscli"
