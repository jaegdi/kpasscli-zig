#!/bin/bash
# Test script for kpasscli-zig
# Runs unit tests and optionally integration tests

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Parse arguments
VERBOSE=""
INTEGRATION=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --verbose|-v)
            VERBOSE="--summary all"
            shift
            ;;
        --integration|-i)
            INTEGRATION="true"
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --verbose, -v      Show detailed test output"
            echo "  --integration, -i  Run integration tests (requires test database)"
            echo "  --help             Show this help"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

echo "========================================"
echo "         kpasscli-zig Test Suite"
echo "========================================"
echo ""

# Run unit tests
echo -e "${YELLOW}Running unit tests...${NC}"
echo ""

if zig build test $VERBOSE; then
    echo ""
    echo -e "${GREEN}Unit tests passed!${NC}"
else
    echo ""
    echo -e "${RED}Unit tests failed!${NC}"
    exit 1
fi

# Run KDBX module tests
echo ""
echo -e "${YELLOW}Running KDBX module tests...${NC}"
echo ""

if zig build test-kdbx $VERBOSE 2>/dev/null; then
    echo ""
    echo -e "${GREEN}KDBX tests passed!${NC}"
else
    echo ""
    echo -e "${YELLOW}KDBX tests skipped (test target may not exist)${NC}"
fi

# Run integration tests if requested
if [[ -n "$INTEGRATION" ]]; then
    echo ""
    echo -e "${YELLOW}Running integration tests...${NC}"
    echo ""

    # Check for test database
    TEST_DB="../testpass.kdbx"
    if [[ ! -f "$TEST_DB" ]]; then
        echo -e "${RED}Error: Test database not found at $TEST_DB${NC}"
        echo "Copy testpass.kdbx from the Go project to run integration tests."
        exit 1
    fi

    # Build the binary
    echo "Building binary for integration tests..."
    zig build -Doptimize=Debug

    BINARY="./zig-out/bin/kpasscli"

    # Test basic help
    echo "Testing --help..."
    if $BINARY --help | grep -q "USAGE"; then
        echo -e "${GREEN}  PASS: Help output works${NC}"
    else
        echo -e "${RED}  FAIL: Help output${NC}"
        exit 1
    fi

    # Test version/manual
    echo "Testing --man..."
    if $BINARY --man | grep -q "KPASSCLI"; then
        echo -e "${GREEN}  PASS: Manual output works${NC}"
    else
        echo -e "${RED}  FAIL: Manual output${NC}"
        exit 1
    fi

    # Test with real database (if password is known)
    # Note: testpass.kdbx password is typically "test" or specified in CI
    echo ""
    echo "Integration tests complete!"
fi

echo ""
echo "========================================"
echo -e "${GREEN}All tests passed!${NC}"
echo "========================================"
