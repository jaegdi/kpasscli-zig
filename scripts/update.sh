#!/bin/bash
# Update script for kpasscli-zig
# Pulls latest changes and rebuilds

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

echo "Updating kpasscli-zig..."

# Check if we're in a git repository
if [[ -d ".git" ]]; then
    echo "Fetching latest changes..."

    # Stash any local changes
    STASH_OUTPUT=$(git stash 2>&1) || true

    # Pull latest
    git pull --rebase origin master || git pull --rebase origin main

    # Pop stash if we stashed something
    if [[ "$STASH_OUTPUT" != "No local changes to save" ]]; then
        git stash pop || true
    fi

    echo "Repository updated."
else
    echo "Warning: Not a git repository. Skipping git pull."
fi

# Clean build artifacts
echo "Cleaning old build..."
rm -rf zig-out zig-cache

# Rebuild
echo "Building..."
./scripts/build.sh --release

echo ""
echo "Update complete!"
echo "Run './scripts/install.sh' to install the updated binary."
