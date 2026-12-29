# toolconf_local.example.py
#
# Copy this file to toolconf_local.py (same directory) and edit as needed.
# Only the names listed here are honoured by toolconf.py — imports or helper
# code you add are ignored.
#
# toolconf.py auto-detects sensible defaults for everything below; only add
# entries for the tools that need a per-machine override.
#
# Verify with:  python tools/toolconf.py

# --- LLVM toolchain ---------------------------------------------------------
# Auto-detected from your Android NDK (ANDROID_NDK_HOME / ANDROID_NDK_ROOT /
# NDK_HOME or the standard Android Studio / unversioned layouts), then PATH.
# Override only if auto-detection picks the wrong one.
#
# NM      = r"C:\android-ndk\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-nm.exe"
# OBJDUMP = r"C:\android-ndk\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-objdump.exe"
# READELF = r"C:\android-ndk\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe"

# --- payload-dumper-go ------------------------------------------------------
# Auto-detected from repo root, tools/, then PATH.
# PDG = r"C:\tools\payload-dumper-go.exe"

# --- debugfs (e2fsprogs) ----------------------------------------------------
# Only needed for reading system image ext4 partitions.
# DEBUGFS = r"C:\tools\e2fsprogs\bin\debugfs.exe"

# --- vmlinux-to-elf ---------------------------------------------------------
# Installed via: pip install vmlinux-to-elf
# Auto-detected from PATH / pip scripts dirs.  Override if it lives elsewhere.
# VMLINUX_TO_ELF = r"C:\Users\you\AppData\Local\Programs\Python\Python311\Scripts\vmlinux-to-elf.exe"

# --- pahole (dwarves) -------------------------------------------------------
# Auto-detected from tools/, MSYS2, then PATH.  On Windows with no native
# pahole, toolconf.py automatically routes through WSL (PAHOLE = "pahole-wsl").
# To use a native pahole instead:
# PAHOLE = r"C:\msys64\mingw64\bin\pahole.exe"
# To force WSL even when a native copy is present:
# PAHOLE = "pahole-wsl"

# --- WSL distro (Windows, pahole-via-WSL) -----------------------------------
# Which WSL distro to use.  Empty = the WSL default distro.
# WSL_DISTRO = "Ubuntu-22.04"

# --- adb --------------------------------------------------------------------
# Auto-detected from platform-tools and Android SDK locations, then PATH.
# ADB = r"C:\platform-tools\adb.exe"
