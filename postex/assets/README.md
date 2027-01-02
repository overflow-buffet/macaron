# Vendored post-ex assets

Taken from [Henry1887/fuguquest](https://github.com/Henry1887/fuguquest) (MIT License,
see `FUGUQUEST_LICENSE`):

These assets are embedded in the `macaron` binary and used by `-M`/`--magisk`.
Magisk runs from tmpfs (`/debug_ramdisk`) without patching the boot image, so
`magiskd` and `su` do not survive a reboot; the manager app remains installed.

| File | Purpose | SHA-256 |
|---|---|---|
| `singularity-Magisk.apk` | Singularity Magisk fork (Magisk v30.7, versionName `d5cca8b2`, versionCode 30700) used by fuguquest's `postex` flow | `69e86c52243e1f33fab24e36ad705c342afa359e4ded69f0c159b7cb39463cfd` |
| `singularity_magisk.sh` | Installs/extracts and activates Singularity Magisk via tmpfs (`/debug_ramdisk`) with **no boot-image patch**; drives `magiskpolicy --live --magisk`, `--post-fs-data`, `--service`, `--boot-complete` (with `SL_RESTART_ZYGOTE=0` by default) | — |
| `FUGUQUEST_LICENSE` | MIT license of fuguquest | — |

`postex/postex.sh` (in the parent directory) is adapted from fuguquest's `postex/postex.sh`
for Macaron: there are no kernel carrier modules to unload; it adds a package-service wait +
manager-install retry, grants MagiskSU to uid 2000 and 0, and leaves the final SELinux
policy reload / `setenforce 1` to Macaron (Magisk's `magiskpolicy --live` performs the policy
load).

Magisk itself is GPLv3 (topjohnwu/Magisk); the Singularity fork's source is available from
the fuguquest project / its upstream. These assets are redistributed here for the same
authorized security-research purpose.
