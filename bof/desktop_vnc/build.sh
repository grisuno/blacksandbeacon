#!/bin/bash
# Build the desktop_vnc ELF BOF for BlackSandBeacon and stage it in the C2 upload dir.
# Usage: ./bof/desktop_vnc/build.sh [destination-dir]
set -e

NAME="desktop_vnc"
DEST="${1:-../../../sessions/uploads}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

mkdir -p build/bof "$DEST"
gcc -c -fPIC -nostdlib -m64 -O2 -Wall -Wextra -fno-builtin \
    -I bof/include "bof/${NAME}/bof.c" -o "build/bof/${NAME}.x64.o"
cp "build/bof/${NAME}.x64.o" "$DEST/"
echo "built build/bof/${NAME}.x64.o -> $DEST/${NAME}.x64.o"
