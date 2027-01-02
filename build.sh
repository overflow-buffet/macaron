#!/bin/bash
# Build Macaron (static aarch64 Android binary) with optional embedded
# Singularity Magisk APK, post-ex scripts, and embedded runtime target JSONs.
#
# Usage:
#   bash build.sh [--no-magisk-apk] [output-name]
#
# The Magisk APK is not stored in this repository. By default it is fetched
# from the pinned Lumince/singularity-Magisk release and verified by SHA-256.
# With --no-magisk-apk (or NO_MAGISK_APK=1), the APK is omitted and the built
# binary refuses -M while normal root/cleanup still works.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${NDK:-}" ]; then
	if [ -n "${ANDROID_NDK_ROOT:-}" ]; then
		NDK=$ANDROID_NDK_ROOT
	elif [ -n "${ANDROID_NDK_HOME:-}" ]; then
		NDK=$ANDROID_NDK_HOME
	else
		NDK=/home/henry/q3cfw/toolchains/android-sdk/ndk/27.3.13750724
	fi
fi
TOOLS="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
CC="$TOOLS/clang"
OBJCOPY="$TOOLS/llvm-objcopy"
SYSROOT="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot"

OUT="macaron"
OUT_SET=0
BUNDLE_APK=1
if [ "${NO_MAGISK_APK:-0}" = "1" ]; then
	BUNDLE_APK=0
fi

for arg in "$@"; do
	case "$arg" in
		--no-magisk-apk)
			BUNDLE_APK=0
			;;
		-h|--help)
			echo "usage: bash build.sh [--no-magisk-apk] [output-name]"
			echo "  env: NDK=... NO_MAGISK_APK=1 MAGISK_APK_URL=... MAGISK_APK_SHA256=..."
			exit 0
			;;
		--*)
			echo "[-] unknown build option: $arg" >&2
			exit 2
			;;
		*)
			if [ "$OUT_SET" = 1 ]; then
				echo "[-] multiple output names given" >&2
				exit 2
			fi
			OUT="$arg"
			OUT_SET=1
			;;
	esac
done

cd "$ROOT"
mkdir -p build

APK_OBJ=""
if [ "$BUNDLE_APK" = 1 ]; then
	FETCH_ARGS=(--out build/singularity-Magisk.apk)
	if [ -n "${MAGISK_APK_URL:-}" ]; then
		FETCH_ARGS+=(--url "$MAGISK_APK_URL")
	fi
	if [ -n "${MAGISK_APK_SHA256:-}" ]; then
		FETCH_ARGS+=(--sha256 "$MAGISK_APK_SHA256")
	fi
	python3 tools/fetch_magisk_apk.py "${FETCH_ARGS[@]}"
	(
		cd build
		"$OBJCOPY" -I binary -O elf64-littleaarch64 -B aarch64 \
			singularity-Magisk.apk singularity-Magisk.o
	)
	APK_OBJ="build/singularity-Magisk.o"
else
	rm -f build/singularity-Magisk.apk build/singularity-Magisk.o
	echo "[*] building without the Singularity Magisk APK; -M will be refused at runtime"
fi

# 1. Turn the remaining post-ex assets into linkable AArch64 objects (_binary_* symbols).
cp -f postex/assets/singularity_magisk.sh build/singularity_magisk.sh
cp -f postex/postex.sh build/postex.sh
(
	cd build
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
LINK_INPUTS=(build/singularity_magisk.o build/postex.o)
if [ -n "$APK_OBJ" ]; then
	LINK_INPUTS=("$APK_OBJ" "${LINK_INPUTS[@]}")
fi

"$CC" --target=aarch64-linux-android30 --sysroot="$SYSROOT" \
	-static -O2 -pthread -Wall -Wextra \
	-o "$OUT" macaron.c \
	"${LINK_INPUTS[@]}"

chmod 755 "$OUT"
file "$OUT"
ls -l "$OUT"
