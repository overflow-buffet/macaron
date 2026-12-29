"""
toolconf.py — locate external tools for the Macaron target pipeline.

Committed with auto-detection so a fresh clone usually works as-is:

  * LLVM tools (llvm-nm, llvm-objdump, llvm-readelf) from your Android NDK
    (ANDROID_NDK_HOME / ANDROID_NDK_ROOT / NDK_HOME, then standard Android
    Studio / unversioned layouts), then PATH.
  * payload-dumper-go, debugfs, vmlinux-to-elf from repo root / tools/, pip
    script dirs, then PATH.
  * pahole from PATH or MSYS2 on Windows; on Windows with no native pahole,
    routes through WSL (PAHOLE = "pahole-wsl" — gather_target_win.py rewrites
    that sentinel to `wsl.exe -e pahole ...`).
  * adb from platform-tools / Android SDK, then PATH.

Per-machine overrides go in an untracked sibling file:

    tools/toolconf_local.py

which is imported at the end of this module.  Only names in _OVERRIDE_NAMES
are imported.  See tools/toolconf_local.example.py.

Verify what resolved with:

    python tools/toolconf.py
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


# ------------------------------------------------------------------ helpers

def _pick(*cands):
    """Return the first candidate that resolves (absolute path or on PATH).
    Falls through to the last candidate so the use-site error message is
    informative when nothing is found."""
    for c in cands:
        if not c:
            continue
        if os.path.isabs(c) and os.path.exists(c):
            return c
        w = shutil.which(c)
        if w:
            return w
    return cands[-1] if cands else None


def _host_prebuilt():
    if sys.platform == "win32":
        return "windows-x86_64"
    if sys.platform == "darwin":
        return "darwin-x86_64"
    return "linux-x86_64"


def _ndk_roots():
    """Yield candidate NDK install roots (env vars first, then standard paths)."""
    for env in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME"):
        v = os.environ.get(env)
        if v:
            yield v
    yield os.path.expanduser("~/Android/Sdk/ndk")
    yield os.path.expanduser("~/Library/Android/sdk/ndk")
    yield r"C:\Android\Sdk\ndk"
    yield r"C:\Users\Public\Android\Sdk\ndk"
    yield r"C:\android-ndk"


def _ndk_llvm_bins():
    """Yield candidate NDK llvm bin dirs (unversioned and versioned layouts)."""
    host = _host_prebuilt()
    for root in _ndk_roots():
        if not os.path.isdir(root):
            continue
        p = os.path.join(root, "toolchains", "llvm", "prebuilt", host, "bin")
        if os.path.isdir(p):
            yield p
        try:
            versions = sorted(os.listdir(root), reverse=True)
        except OSError:
            continue
        for ver in versions:
            p = os.path.join(root, ver, "toolchains", "llvm", "prebuilt",
                             host, "bin")
            if os.path.isdir(p):
                yield p


def _find_llvm_tool(name):
    """Search NDK llvm bin dirs for `name`, then PATH.  Returns a path or None."""
    exe = name + (".exe" if sys.platform == "win32" else "")
    for bindir in _ndk_llvm_bins():
        p = os.path.join(bindir, exe)
        if os.path.exists(p):
            return p
    return shutil.which(name)


def _pip_scripts_dirs():
    """Dirs where pip console scripts live (current interpreter + common user installs)."""
    out = []
    try:
        import sysconfig
        p = sysconfig.get_path("scripts")
        if p and os.path.isdir(p):
            out.append(p)
    except Exception:
        pass
    for base in (os.environ.get("APPDATA", ""), os.path.expanduser("~")):
        if not base:
            continue
        for sub in (("Python", "Scripts"), (".local", "bin")):
            p = os.path.join(base, *sub)
            if os.path.isdir(p):
                out.append(p)
    seen = set()
    dedup = []
    for d in out:
        if d not in seen:
            seen.add(d)
            dedup.append(d)
    return dedup


# --------------------------------------------------------------- tools

# LLVM toolchain (NDK first, PATH fallback, then GNU equivalents)
NM      = _find_llvm_tool("llvm-nm")      or shutil.which("nm")
OBJDUMP = _find_llvm_tool("llvm-objdump") or shutil.which("objdump")
READELF = _find_llvm_tool("llvm-readelf") or shutil.which("readelf")

# payload-dumper-go: repo root or tools/ drop, then PATH
PDG = _pick(
    os.path.join(REPO, "payload-dumper-go.exe"),
    os.path.join(REPO, "payload-dumper-go"),
    os.path.join(HERE, "payload-dumper-go.exe"),
    os.path.join(HERE, "payload-dumper-go"),
    "payload-dumper-go",
)

# debugfs (e2fsprogs); only needed for system-image partitions
DEBUGFS = _pick(
    os.path.join(HERE, "debugfs.exe"),
    os.path.join(HERE, "debugfs"),
    os.path.join(REPO, "debugfs.exe"),
    os.path.join(REPO, "debugfs"),
    r"C:\tools\e2fsprogs\bin\debugfs.exe",
    "debugfs",
)

# vmlinux-to-elf: pip console script (repo drop, pip scripts dir, PATH)
_v2e_cands = [
    os.path.join(HERE, "vmlinux-to-elf.exe"),
    os.path.join(HERE, "vmlinux-to-elf"),
    os.path.join(REPO, "vmlinux-to-elf.exe"),
    os.path.join(REPO, "vmlinux-to-elf"),
]
for _d in _pip_scripts_dirs():
    _v2e_cands.append(os.path.join(_d, "vmlinux-to-elf.exe"))
    _v2e_cands.append(os.path.join(_d, "vmlinux-to-elf"))
_v2e_cands.append("vmlinux-to-elf")
VMLINUX_TO_ELF = _pick(*_v2e_cands)

# pahole (dwarves):
#   - Native: repo/tools drop, MSYS2 mingw64, or PATH
#   - Windows with no native pahole: routed through WSL (PAHOLE = "pahole-wsl")
#   - Linux/macOS with no pahole: PAHOLE stays as bare name -> use-site error
_native_pahole = _pick(
    os.path.join(HERE, "pahole.exe"),
    os.path.join(HERE, "pahole"),
    os.path.join(REPO, "pahole.exe"),
    os.path.join(REPO, "pahole"),
    r"C:\msys64\mingw64\bin\pahole.exe",
    "pahole",
)
_pahole_found = ((os.path.isabs(_native_pahole) and os.path.exists(_native_pahole))
                 or bool(shutil.which(_native_pahole)))
_force_native = os.environ.get("PAHOLE_WSL", "").strip().lower() in ("0", "false", "no")

if _pahole_found:
    PAHOLE = _native_pahole
    PAHOLE_WSL = False
elif sys.platform == "win32" and not _force_native:
    PAHOLE = "pahole-wsl"
    PAHOLE_WSL = True
else:
    PAHOLE = _native_pahole
    PAHOLE_WSL = False

# adb: platform-tools drop, Android SDK, or PATH
ADB = _pick(
    os.path.join(HERE, "adb.exe"),
    os.path.join(HERE, "adb"),
    os.path.join(REPO, "adb.exe"),
    os.path.join(REPO, "adb"),
    r"C:\platform-tools\adb.exe",
    r"C:\Android\platform-tools\adb.exe",
    os.path.expanduser("~/Android/Sdk/platform-tools/adb"),
    os.path.expanduser("~/Library/Android/sdk/platform-tools/adb"),
    r"C:\Android\Sdk\platform-tools\adb.exe",
    "adb",
)

# WSL distro for the pahole-via-WSL path (Windows).  Empty = WSL default.
# Override in toolconf_local.py:  WSL_DISTRO = "Ubuntu-22.04"
WSL_DISTRO = os.environ.get("WSL_DISTRO", "")


# ------------------------------------------------- per-user overrides

# Names that toolconf_local.py may override.  Only these are imported so
# stray imports in the local file (os, sys, ...) can't shadow ours.
_OVERRIDE_NAMES = ("NM", "OBJDUMP", "READELF", "PDG", "DEBUGFS",
                   "VMLINUX_TO_ELF", "PAHOLE", "PAHOLE_WSL", "ADB",
                   "WSL_DISTRO")


def _apply_local_overrides():
    try:
        import toolconf_local
    except ImportError:
        return
    for name in _OVERRIDE_NAMES:
        if hasattr(toolconf_local, name):
            globals()[name] = getattr(toolconf_local, name)


_apply_local_overrides()


# ------------------------------------------------------- verification

if __name__ == "__main__":
    def _status(v):
        if v is None:
            return "MISSING"
        if v == "pahole-wsl":
            return "ok (WSL sentinel; gather_target_win.py rewrites to wsl.exe)"
        if os.path.isabs(v) and os.path.exists(v):
            return "ok"
        if shutil.which(v):
            return "ok (via PATH)"
        return "NOT FOUND — install it or set it in tools/toolconf_local.py"

    print(f"toolconf.py:  {os.path.join(HERE, 'toolconf.py')}")
    print(f"repo root:    {REPO}")
    try:
        import toolconf_local
        print(f"local config: {toolconf_local.__file__}")
    except ImportError:
        print("local config: (none — auto-detection only)")
    print()
    for k in ("NM", "OBJDUMP", "READELF", "PDG", "DEBUGFS",
              "VMLINUX_TO_ELF", "PAHOLE", "ADB"):
        v = globals().get(k)
        print(f"  {k:16s} = {v!r:60s}  [{_status(v)}]")
    print(f"  {'PAHOLE_WSL':16s} = {PAHOLE_WSL}")
    print(f"  {'WSL_DISTRO':16s} = {WSL_DISTRO!r}")
