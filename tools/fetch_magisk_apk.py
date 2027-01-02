#!/usr/bin/env python3
"""Fetch and verify the pinned Singularity Magisk APK used by Macaron -M.

The APK is intentionally not stored in this repository. The default source is
the original Lumince/singularity-Magisk release asset used by the validated
post-ex flow (versionName d5cca8b2). Builds without -M support use
build.sh --no-magisk-apk instead.
"""

import argparse
import hashlib
import os
import sys
import urllib.request
from pathlib import Path

DEFAULT_VERSION = "v30.7.2"
DEFAULT_URL = (
    "https://github.com/Lumince/singularity-Magisk/releases/download/"
    f"{DEFAULT_VERSION}/singularity-Magisk.apk"
)
DEFAULT_SHA256 = "69e86c52243e1f33fab24e36ad705c342afa359e4ded69f0c159b7cb39463cfd"
MAX_BYTES = 64 * 1024 * 1024


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="build/singularity-Magisk.apk")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--sha256", default=DEFAULT_SHA256)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    expected = args.sha256.lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        print("[-] --sha256 must be 64 hex characters", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.is_file() and not args.force:
        actual = file_sha256(out)
        if actual == expected:
            print(f"[*] using cached {out} (sha256 {actual})")
            return 0
        print(f"[!] cached {out} has unexpected sha256 {actual}; re-downloading",
              file=sys.stderr)

    part = out.with_name(out.name + ".part")
    try:
        request = urllib.request.Request(
            args.url, headers={"User-Agent": "macaron-build"}
        )
        print(f"[*] fetching {args.url}")
        with urllib.request.urlopen(request, timeout=120) as response, \
                part.open("wb") as dest:
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_BYTES:
                    raise RuntimeError(f"download exceeds {MAX_BYTES} bytes")
                dest.write(chunk)
        actual = file_sha256(part)
        if actual != expected:
            raise RuntimeError(
                f"sha256 mismatch: expected {expected}, got {actual}"
            )
        os.replace(part, out)
        print(f"[+] saved {out} ({total} bytes)")
        print(f"[+] sha256 verified: {actual}")
        return 0
    except Exception as exc:
        try:
            part.unlink()
        except OSError:
            pass
        print(f"[-] failed to fetch or verify Magisk APK: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
