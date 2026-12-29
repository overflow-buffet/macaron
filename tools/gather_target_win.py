# gather_target_win.py — run gather_target.py with tool paths from toolconf.py
#
# Usage: identical to gather_target.py.
#   python .\gather_target_win.py --boot boot.img --build 53145330044500520 \
#       --name q3_53145330044500520 --model "Quest 3" --codename eureka
#
# pahole is routed through WSL by default on Windows (toolconf.PAHOLE ==
# "pahole-wsl").  Set PAHOLE_WSL=0 to prefer a native pahole, or set
# WSL_DISTRO in the environment / toolconf_local.py for a non-default distro.
import os, re, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import toolconf

os.environ.setdefault("VMLINUX_TO_ELF", toolconf.VMLINUX_TO_ELF)
os.environ.setdefault("LLVM_NM",        toolconf.NM)
os.environ.setdefault("LLVM_OBJDUMP",   toolconf.OBJDUMP)
os.environ.setdefault("ADB",            toolconf.ADB)
os.environ.setdefault("PAHOLE",         toolconf.PAHOLE)

import gather_target

_WIN_ABS = re.compile(r"^[A-Za-z]:[\\/]")
_WSL_DISTRO = (getattr(toolconf, "WSL_DISTRO", "") or
               os.environ.get("WSL_DISTRO", "")).strip()

def _win_to_wsl(p):
    """C:\\Users\\x\\vmlinux.btf -> /mnt/c/Users/x/vmlinux.btf"""
    p = os.path.abspath(p).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        return "/mnt/" + p[0].lower() + p[2:]
    return p

_orig_run = gather_target.run

def _run(argv):
    if not argv:
        return _orig_run(argv)
    cmd = argv[0]
    base = os.path.basename(cmd).lower()
    is_pahole = (cmd == "pahole-wsl" or base in ("pahole", "pahole.exe"))
    if is_pahole:
        native_ok = ((os.path.isabs(cmd) and os.path.exists(cmd))
                     or (shutil.which(cmd) is not None))
        if cmd == "pahole-wsl" or not native_ok:
            args = [_win_to_wsl(a) if _WIN_ABS.match(a) else a for a in argv[1:]]
            prefix = ["wsl.exe"]
            if _WSL_DISTRO:
                prefix += ["-d", _WSL_DISTRO]
            argv = prefix + ["-e", "pahole", *args]
    return _orig_run(argv)

gather_target.run = _run
gather_target.main()
