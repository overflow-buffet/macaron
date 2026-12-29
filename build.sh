#!/bin/bash
# Build Macaron (static aarch64 Android binary) with embedded post-ex assets
# (Singularity Magisk APK + scripts) and embedded runtime target JSONs.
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

# 1b. Regenerate targets_gen.h from targets/*.json (embedded target bundle).
#     If the script or targets/ dir is missing, remove any stale header so the
#     binary is built WITHOUT embedded targets (then -t is required at runtime).
EMBED="$ROOT/tools/embed_targets_macaron.py"
if [ -f "$EMBED" ] && [ -d "$ROOT/targets" ]; then
	python3 "$EMBED" "$ROOT/targets" "$ROOT/targets_gen.h"
else
	echo "[!] skipping embedded targets (need tools/embed_targets_macaron.py + targets/)"
	rm -f "$ROOT/targets_gen.h"
fi

# 2. Build the static aarch64 exploit.  Target JSONs are embedded when
#    targets_gen.h is present; otherwise pass -t <target.json|targets-dir>
#    on the device.
"$CC" --target=aarch64-linux-android30 --sysroot="$SYSROOT" \
	-static -O2 -pthread -Wall -Wextra \
	-o "$OUT" macaron.c \
	build/singularity-Magisk.o build/singularity_magisk.o build/postex.o

chmod 755 "$OUT"
file "$OUT"
ls -l "$OUT"
