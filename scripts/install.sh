#!/bin/bash
# Install script for kpasscli-zig
# Installs the binary to /usr/local/bin (or custom location)

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Default install location
INSTALL_DIR="/usr/local/bin"
BINARY_NAME="kpasscli"

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --prefix)
            INSTALL_DIR="$2/bin"
            shift 2
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --prefix <path>    Install prefix (default: /usr/local)"
            echo "  --help             Show this help"
            echo ""
            echo "This script will:"
            echo "  1. Build kpasscli with release optimizations"
            echo "  2. Install the binary to $INSTALL_DIR"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

cd "$PROJECT_DIR"

# Check for required dependencies
echo "Checking dependencies..."

# Check for Zig
if ! command -v zig &> /dev/null; then
    echo "Error: Zig compiler not found."
    echo "Install Zig: https://ziglang.org/download/"
    exit 1
fi

# Check for libargon2
if ! pkg-config --exists libargon2 2>/dev/null; then
    echo "Warning: libargon2 not found via pkg-config"
    echo "Install libargon2:"
    echo "  macOS:  brew install argon2"
    echo "  Debian: apt install libargon2-dev"
    echo "  Fedora: dnf install libargon2-devel"
fi

# Build with release optimizations
echo "Building kpasscli..."
zig build -Doptimize=ReleaseSafe

# Check if binary was built
BINARY="$PROJECT_DIR/zig-out/bin/$BINARY_NAME"
if [[ ! -f "$BINARY" ]]; then
    echo "Error: Build failed. Binary not found at $BINARY"
    exit 1
fi

# Create install directory if needed
if [[ ! -d "$INSTALL_DIR" ]]; then
    echo "Creating directory: $INSTALL_DIR"
    sudo mkdir -p "$INSTALL_DIR"
fi

# Install binary
echo "Installing to $INSTALL_DIR/$BINARY_NAME"
if [[ -w "$INSTALL_DIR" ]]; then
    cp "$BINARY" "$INSTALL_DIR/$BINARY_NAME"
    chmod +x "$INSTALL_DIR/$BINARY_NAME"
else
    sudo cp "$BINARY" "$INSTALL_DIR/$BINARY_NAME"
    sudo chmod +x "$INSTALL_DIR/$BINARY_NAME"
fi

# Verify installation
if command -v "$BINARY_NAME" &> /dev/null; then
    echo ""
    echo "Installation complete!"
    echo "Run 'kpasscli --help' to get started."
else
    echo ""
    echo "Installation complete!"
    echo "Binary installed to: $INSTALL_DIR/$BINARY_NAME"
    echo "Make sure $INSTALL_DIR is in your PATH."
fi
