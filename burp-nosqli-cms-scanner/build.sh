#!/usr/bin/env bash
# ==============================================================================
# Linux Build Script for ZR7 NoSQLi & CMS Burp Suite Pro Extension
# ==============================================================================
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build_classes"
DIST_DIR="$SCRIPT_DIR/dist"

echo "[*] Compiling ZR7 NoSQLi & CMS Scanner (Java 8+ bytecode for Linux/macOS/Windows Burp Suite)..."
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR" "$DIST_DIR"

javac -source 1.8 -target 1.8 -d "$BUILD_DIR" "$SCRIPT_DIR"/src/burp/*.java

jar cf "$DIST_DIR/zr7-nosqli-cms-scanner.jar" -C "$BUILD_DIR" .
rm -rf "$BUILD_DIR"

echo "[+] Built Linux/Cross-Platform JAR: $DIST_DIR/zr7-nosqli-cms-scanner.jar"
