#!/bin/bash
# Build Macaron (static aarch64 Android binary) with embedded post-ex assets
# (Singularity Magisk APK + scripts) and runtime target JSONs.
# Run from WSL:  bash /mnt/c/QuestLPE/cve-2026-98276_exploit/build.sh [output-name]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NDK=${NDK:-/home/henry/q3cfw/toolchains/android-sdk/ndk/27.3.13750724}
TOOLS="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC="$TOOLS/clang"
OBJCOPY="$TOOLS/llvm-objcopy"
SYSROOT="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot"
OUT=${1:-macaron}

cd "$ROOT"
mkdir -p build

# 1. Turn the post-ex assets into linkable AArch64 objects (_binary_* symbols).
cp -f postex/assets/singularity-Magisk.apk build/singularity-Magisk.apk
cp -f postex/assets/singularity_magisk.sh build/singularity_magisk.sh
cp -f postex/postex.sh build/postex.sh
(
	cd build
	"$OBJCOPY" -I binary -O elf64-littleaarch64 -B aarch64 \
		singularity-Magisk.apk singularity-Magisk.o
	"$OBJCOPY" -I binary -O elf64-littleaarch64 -B aarch64 \
		singularity_magisk.sh singularity_magisk.o
	"$OBJCOPY" -I binary -O elf64-littleaarch64 -B aarch64 \
		postex.sh postex.o
)

# 2. Build the static aarch64 exploit.  Target JSONs are NOT embedded: pass
#    -t <target.json|targets-dir> on the device.
"$CC" --target=aarch64-linux-android30 --sysroot="$SYSROOT" \
	-static -O2 -pthread -Wall -Wextra \
	-o "$OUT" macaron.c \
	build/singularity-Magisk.o build/singularity_magisk.o build/postex.o

chmod 755 "$OUT"
file "$OUT"
ls -l "$OUT"
