# Macaron — CVE-2026-98276 Meta Quest privilege escalation

Macaron is a local privilege-escalation exploit for Meta Quest headsets. Starting
from an unprivileged ADB `shell` (uid 2000, `u:r:shell:s0`, SELinux Enforcing), it
escalates to uid 0/gid 0 and restores SELinux to Enforcing before exiting. No
pre-existing root, bootloader unlock, ADB root, kprobe, or writable system
partition is required. With `-M`, the root shell starts a transient
Singularity Magisk instance on tmpfs before restoring SELinux.

> Use this only on headsets you own or are explicitly authorized to test. The
> exploit temporarily makes SELinux permissive while it runs.

## Status

| Item | Status |
|---|---|
| Exploit | Working; root proof, SELinux restore, and optional Magisk post-ex are implemented |
| Hardware-tested families | **Quest 3, Quest 3S, Quest 2, Quest Pro** |
| Hardware-tested builds | Quest 3 `52433670048800520`, Quest 3 `53145330044500520`, Quest 2 `52322490019800150`, Quest Pro `51503870024400340` |
| Quest Pro | **Hardware-validated** on `51503870024400340` (confirmed `-M` run with Phase 3) |
| Quest 1 | Not supported; its 4.4.205 kernel lacks the vulnerable primitive |
| Bundled target JSONs | 792: 279 Quest 2, 198 Quest Pro, 169 Quest 3, 121 Quest 3S, 25 Quest 3S Xbox |
| Reclaim | AF_UNIX SOCK_STREAM order-3 page-fragment reclaim is the default on every target; io_uring is opt-in on 5.10 targets |
| Tested output | uid 0 in the shell domain, root proof, SELinux back to Enforcing; `-M` additionally verifies Magisk daemon and `su` under Enforcing |
| Release binaries | Built by GitHub Actions and published on the Releases page; binaries are not tracked in this repository |

See [docs/VALIDATION.md](docs/VALIDATION.md) for hardware evidence and
[docs/STATIC_VERIFICATION.md](docs/STATIC_VERIFICATION.md) for model, layout, and
target coverage.

## Target families

| Model | Codename | Kernel family | Bundled targets | Reclaim | Hardware status |
|---|---|---|---:|---|---|
| Quest 2 | `hollywood` | 4.19 | 279 | AF_UNIX | Hardware-validated on `52322490019800150` |
| Quest Pro | `seacliff` | 4.19 | 198 | AF_UNIX | Hardware-validated on `51503870024400340` (`-M` with Phase 3) |
| Quest 3 | `eureka` | 5.10 | 169 | AF_UNIX default, io_uring opt-in | Hardware-validated on `52433670048800520` and `53145330044500520` |
| Quest 3S | `panther` | 5.10 | 121 | AF_UNIX default, io_uring opt-in | Hardware-tested (family-level) |
| Quest 3S Xbox | `panther_xse` | 5.10 | 25 | AF_UNIX default, io_uring opt-in | Bundled; same 5.10 path as Quest 3S, not separately reported |
| Quest 1 | `monterey` | 4.4 | 0 | — | **Unsupported** |

All 792 bundled targets advertise `af_unix_stream` and `cap_bset_raise`; all 315
5.10 targets also advertise `io_uring`. `cap_bset_raise` is gated at runtime, so
full-capability units skip Phase 3 while restricted shells use it.

## Quick start

Download `macaron` from the [Releases page](https://github.com/overflow-buffet/macaron/releases),
or build it with `bash ./build.sh` (see [Build](#build)). The compiled binary and
the Singularity Magisk APK are not stored in the repository.

```bash
adb push macaron /data/local/tmp/macaron
adb shell chmod 755 /data/local/tmp/macaron

# Root, restore SELinux, and exit without rebooting.
adb shell /data/local/tmp/macaron

# Root, start Singularity Magisk on tmpfs, then restore SELinux.
adb shell /data/local/tmp/macaron -M

# Fresh timing sweep for a new or unusually slow unit.
adb shell /data/local/tmp/macaron --tune -a 20000 -v --auto-log

# Override the embedded target bundle (one JSON file or a directory).
adb shell mkdir /data/local/tmp/targets/
adb push targets/q3_53145330044500520.json /data/local/tmp/targets/
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_53145330044500520.json
```

Release assets:

- `macaron` — full build with the SHA-256-verified Singularity Magisk APK
  embedded; supports `-M`.
- `macaron-no-magisk-apk` — built without the APK; normal root and SELinux
  cleanup work, while `-M` is refused with a clear error.
- `macaron-SHA256SUMS.txt` — checksums for the two release binaries.
- `LICENSE`, `FUGUQUEST_LICENSE` — license texts; see [License](#license).

With no `-t`, the release binary auto-selects the embedded target matching
`ro.build.version.incremental`. A target with a different build increment is
refused. A typical successful run prints:

```text
[+] KASLR: x28=... _text=...
[+] phase1 ok at attempt N (stage ..., timer_ns=..., spin_ns=..., T s)
[+] ROOT at attempt N (phase2 M, T s)
[+] uid=0 euid=0 gid=0 egid=0
[+] root shell:
uid=0(root) ... context=u:r:shell:s0
-rw-r--r-- 1 root root ... /data/local/tmp/macaron_root_proof
[+] SELinux policy reloaded (... bytes, normal SID-preserving path)
[+] SELinux restored: enforcing=1 (...)
```

When a restricted shell needs it, the output also contains `phase3: current
CapBnd=...` selection details and `cap_bset raised at attempt ...`. With `-M`,
the log continues through `magiskpolicy --live --magisk`, `magiskd up`, the
MagiskSU grants, and a `su -c 'id; getenforce'` check showing uid 0 in
`u:r:magisk:s0` under Enforcing.

## Options

| Option | Meaning |
|---|---|
| `-t FILE` / `--target FILE` | Target JSON file or directory; overrides the embedded bundle and auto-selects by device build |
| `-a N` | Maximum total attempts; defaults come from the selected target JSON |
| `-n N`, `-s N`, `-d US`, `-S NS`, `-W NS`, `-P N`, `-r N` | Pool, scans, close delay, spin base/step/period, and spray tuning; defaults come from the target JSON. Explicit timing values disable the automatic ladder unless `--tune` is used |
| `--split-pool N` | Quest 2 only: allocate the first N sockets and victim on CPU3 and the remaining fillers on CPU7; defaults to 64 when CPU7 is available and 0 disables it |
| `-v` / `--verbose` | Effective tuning and cache choices, stage transitions, Phase 2 fallback, and periodic per-attempt diagnostics |
| `--tune` | Ignore the cache, run a fresh staged timing sweep from the target/CLI baseline, and save the winning profile after root |
| `--no-cache` | Do not load or save `/data/local/tmp/macaron_tune.json` |
| `--phase2-rotate` | Experimental, off by default: alternate a winning broad Phase 1 band with the 4.19 long-timer profile during Phase 2 |
| `-l FILE` / `--log FILE` | Tee all normal and root-shell output to FILE |
| `--auto-log` | Tee to `/data/local/tmp/macaron_<build>_<timestamp>_<pid>.log`; the exact path is printed |
| `--reclaim auto\|af_unix\|io_uring` | `auto` (default) selects AF_UNIX when advertised, otherwise io_uring; the explicit modes force one path when supported |
| `-M` / `--magisk` | After root, start Singularity Magisk on tmpfs, install/update the manager, grant MagiskSU to uid 2000 and 0, then restore SELinux. Refused if the binary was built without the embedded APK |
| `-R` / `--reboot` | Reboot via SysRq right after root; skips Magisk and cleanup. The reboot resets SELinux state |
| `-c CMD` | Run CMD as root before Magisk/cleanup; useful for diagnostics |
| `-k HEX`, `-u UID` | Development-only fixed KASLR base and root-to-UID drop helpers |
| `-h` / `--help` | Show the CLI synopsis |

Default mode (no `-M`, no `-R`) roots, restores SELinux enforcing in memory, and
exits without a reboot.

## How it works

1. **KASLR leak.** A malformed perf tracepoint filter triggers a WARN in
   `process_preds`; the target JSON names the register (`x22`, `x26`, `x27`, or
   `x28`) holding `_ctype`. The kernel log yields `_text`.
2. **Race.** A fresh unbound UDP socket is timestamped (`SIOCGSTAMPNS`) while a
   timerfd-woken `bind()` thread preempts it between the `sk_flags` load and
   store, clearing `SOCK_RCU_FREE`.
3. **UAF and reclaim.** A cBPF `SKF_AD_NLATTR` filter parks the RX path while
   the socket is closed and its order-3 UDP slab page is reclaimed. The default
   is a 32 KB `AF_UNIX SOCK_STREAM` page-fragment allocation; `--reclaim
   io_uring` selects the older 5.10 SQE path instead.
4. **Arbitrary writes with CFI compatibility.** A fake socket causes
   `udp_lib_unhash` to perform two hlist-deletion writes. On CFI kernels the
   target points `sk_data_ready` at `udp_lib_unhash.cfi_jt`; non-CFI 4.19
   targets use the direct function.
5. **Phase 1.** Writes clear `selinux_state.enforcing` and then set
   `selinux_state.initialized`, leaving SELinux permissive but initialized. The
   perf cred leak then finds a freshly allocated `struct cred`.
6. **Phase 2.** Writes forged effective/permitted capability masks and calls
   `setgid(0)`/`setuid(0)`.
7. **Phase 3, when needed.** A restricted shell (for example `CapBnd=0xc0`, and
   on 4.19 optionally locked `SECURE_NOROOT`) would otherwise lose critical
   capabilities across the root `exec`. Macaron re-leaks the root cred and
   performs another UAF hit to raise `cap_bset` and clear/set the overlapping
   `securebits`/`cap_inheritable` fields. The runtime gate checks live
   `CapBnd`/securebits and skips Phase 3 on full-capability units.
8. **Root shell.** A shell exec'd as uid 0 writes the pre-created proof file,
   optionally runs the Magisk post-ex, and then restores SELinux.

All target-specific offsets, layouts, capability-raise fields, tuning defaults,
and pointer addends come from the selected JSON. The loader validates required
symbols, structure sizes, non-overlapping cred offsets, scratch padding, and
reclaim geometry before running.

## Cleanup and safety

- The SELinux change is in memory. Default mode and `-M` both return SELinux to
  `enforcing=1` with the expected policy capability state.
- With `-M`, `magiskpolicy --live --magisk` loads the Magisk-aware policy. The
  root shell confirms the policy load before Macaron restores Enforcing; the
  stock policy is not reloaded over a confirmed Magisk policy.
- If Phase 1 succeeds but root is never obtained, the exploit cannot restore
  SELinux and prints a warning. Reboot the headset to restore Enforcing.
- `-M` runs Magisk from `/debug_ramdisk` tmpfs and does **not** patch the boot
  image. `magiskd` and `su` disappear after a reboot; the manager APK remains
  installed. Run `-M` again to reactivate Magisk.
- `-R` is a deliberate escape hatch: it reboots immediately after root, skipping
  Magisk and cleanup. It is not useful together with `-M`.
- Proof and post-ex files are staged before SELinux is made permissive so they
  retain normal data labels.

## Timing planner and cache

The race is timing-sensitive across kernel families, boots, CPU frequency states,
and system load. The planner changes only the timer/spin profile; target
geometry, pool, scans, spray, and reclaim mode stay as configured.

**5.10 targets (Quest 3/3S/Xbox):**

| Stage | Profile | Budget |
|---|---|---|
| 1 | `fast-spin`: first seven baseline spins, expanded if the cache winner sits at an edge | first 10% of `-a` |
| 2 | `baseline`: full target/cache band | next 5% |
| 3 | `wide-spin`: widened spin window at the target timer | next 25% |
| 4 | `long-timer`: `timer_ns=8000`, spin `4000..8200` | next 40% |
| 5 | `long-timer-wide`: `timer_ns=8000`, spin `2000..8200` | final 20% |

**4.19 targets (Quest 2/Quest Pro):**

| Stage | Profile | Budget |
|---|---|---|
| 1 | `long-timer-probe`: `timer_ns=8000`, spin `6000..6300` | 1% of `-a`, capped at 1024 |
| 2 | `fast-spin`: first seven target-band spins | 2% of `-a`, capped at 4096 |
| 3 | `wide-spin`: widened spin window at the target timer | 10% of `-a`, capped at 20000 |
| 4 | `long-timer`: `timer_ns=8000`, spin `4000..8200` | next 30% |
| 5 | `long-timer-wide`: `timer_ns=8000`, spin `2000..8200` | next 20% |
| 6 | `baseline`: full target band | remainder |

A target or cached profile that is already broad (`spin_period >= 32`,
`timer_ns >= 4000`, or `spin_base_ns >= 3000`) starts in a four-stage
baseline/wide/long-timer/long-timer-wide sequence instead of re-walking a narrow
baseline. The first Phase 1 hit freezes the winning profile for Phase 2, which
first focuses five spin values around the winner and then falls back to the
winning stage's full band (256 attempts for broad profiles, 512 for narrow
profiles). `--phase2-rotate` is an optional experimental alternative for 4.19.

The cache at `/data/local/tmp/macaron_tune.json` is validated against target,
build increment, kernel release, reclaim mode, launch uid, and CPU affinity mask.
It is written atomically only after confirmed root. `--tune` forces a sweep;
`--no-cache` disables both reads and writes. The race threads require CPUs 2–5
in the launch affinity mask, and the loader refuses to run without them.

`-v` prints the effective profile/source, cache decisions, stage changes, and
per-attempt diagnostics. `--auto-log` or `-l FILE` captures normal and
root-shell output for field reports.

## Post-exploitation (`-M`)

In a full build the post-ex assets are embedded and staged before root. A
`--no-magisk-apk` build embeds only the helper scripts and refuses `-M` before
starting:

1. `singularity-Magisk.apk` (Singularity Magisk v30.7.2,
   `d5cca8b2:MAGISK:D`, versionCode 30700) and
   `singularity_magisk.sh` are extracted to `/data/local/tmp`. The APK is not
   stored in this repository; `tools/fetch_magisk_apk.py` downloads it from the
   original [Lumince/singularity-Magisk](https://github.com/Lumince/singularity-Magisk)
   release during the build and verifies its SHA-256.
2. `singularity_magisk.sh` extracts Magisk binaries into `/data/adb/magisk`,
   installs or updates the manager app, mounts tmpfs at `/debug_ramdisk`, loads
   the Magisk-aware live policy, and runs the post-fs-data, service, and
   boot-complete steps without restarting zygote by default.
3. `postex.sh` waits for the package service, retries the manager install if
   needed, and grants MagiskSU to uid 2000 (ADB shell) and uid 0.
4. Macaron verifies policy/daemon markers, restores SELinux Enforcing, and
   checks `su -c 'id; getenforce'`.

`singularity_magisk.sh` and the post-ex flow are adapted from
[Henry1887/fuguquest](https://github.com/Henry1887/fuguquest) under the MIT
license. Singularity Magisk and Magisk are GPLv3. See `postex/assets/README.md`
for provenance.

## Targets and adding firmware

Target JSONs live in `targets/` and are packed into the binary by
`tools/embed_targets_macaron.py`. A target records:

- device model, codename, build increment, kernel release/banner, and provenance;
- KASLR leak register and kernel feature flags;
- symbol offsets relative to `_text`;
- `cred`, `sock`, `inet_sock`, `udp_sock`, and `selinux_state` layouts;
- heap geometry, exploit timing defaults, and pointer addends.

The current shared capability-raise cred layout is:

```json
"features": { "cfi": true, "io_uring": true, "af_unix_stream": true, "cap_bset_raise": true },
"cred": {
  "size": "0xa8", "alloc_size": "0xc0",
  "fields": {
    "securebits": "0x24", "cap_inheritable": "0x28",
    "cap_permitted": "0x30", "cap_effective": "0x38", "cap_bset": "0x40"
  }
}
```

Every bundled 5.10 target must enable `cap_bset_raise` and carry those three
extra cred fields. The embedder refuses a 5.10 JSON that omits them or violates
the runtime layout invariants.

### Generate a target from a boot image

```bash
python3 tools/gather_target.py \
  --boot /path/to/boot.img \
  --build 53145330044500520 --name q3_53145330044500520 \
  --model "Quest 3" --codename eureka --security-patch 2026-10-09 \
  --out targets
```

Or let it read device properties from a connected headset:

```bash
python3 tools/gather_target.py --boot boot.img --device <adb-serial>
```

The gatherer:

1. Extracts the kernel from Android boot image formats v0–v4 (or accepts a raw
   kernel with `--kernel`).
2. Recovers kallsyms with `vmlinux-to-elf`, including older images where data
   symbols or `CONFIG_KALLSYMS_ALL` are missing.
3. Uses embedded BTF when present, or the built-in 4.19/5.10 layouts when not;
   reads image-specific `inet_sock.cmsg_flags` and `udp_sock.size` from the
   kernel when BTF is absent.
4. Resolves symbols, the `prepare_creds` allocation callsite, KASLR leak
   register, CFI target, reclaim features, and pointer addends.
5. Enables `cap_bset_raise` and emits the required cred fields for 4.19 and 5.10
   targets.
6. Records build/kernel hashes and writes `targets/<name>.json`.

A new target can be used without rebuilding by passing it with `-t`. To include
it in the embedded bundle, add the JSON under `targets/` and rebuild. The
embedder rejects stale or malformed 5.10 entries. Tool overrides:
`VMLINUX_TO_ELF`, `LLVM_NM`, `LLVM_OBJDUMP`, `PAHOLE`, and `ADB`.

The 5.10 Quest 3/3S/Xbox and 4.19 Quest 2/Pro paths are both implemented. Quest 2
has hardware validation on build `52322490019800150`; Quest Pro has confirmed
hardware validation on build `51503870024400340`. Quest 1 is not supported: its
4.4.205 kernel never sets `SOCK_RCU_FREE` in the relevant bind path and lacks
primitives this chain uses.

## Validation

Hardware validation has been reported on Quest 3, Quest 3S, and Quest 2. The
committed reference logs cover:

- Quest 3 `52433670048800520` (`5.10.246-gd018cc32fc4f`), full capability shell:
  default root and `-M`.
- Quest 3 `53145330044500520` (`5.10.252-ge3ce31dc3774`), factory-reset
  restricted shell (`CapBnd=0xc0`): `-M` with Phase 3 capability raise.
- Quest 2 `52322490019800150` (`4.19.325-cip132-st16-g01e3f6ad6993`), restricted
  shell: `-M` with 4.19 Phase 3 capability raise.
- Quest Pro `51503870024400340` (`4.19.325-cip128-st12-g49638c7a8637`):
  confirmed `-M` run with Phase 3 capability raise.

The Quest 3S validation is reported at family level; no build-specific Quest 3S
run log is stored in this repository. Quest Pro validation is reported from a
partial log excerpt rather than a retained raw capture. See
[docs/VALIDATION.md](docs/VALIDATION.md) for the exact commands, outcomes, and
log references.

## Requirements

- A Quest 2, Quest 3, Quest 3S, or Quest Pro build represented by a bundled
  target JSON, or a target generated for that exact build/kernel.
- Normal ADB shell access as uid 2000. No `adb root`, root setup, kprobes, or
  writable system partition is required.
- The launch CPU affinity mask must include CPUs 2–5.
- The kernel must expose the perf tracepoint used for the KASLR leak and the
  structures/features recorded in the target JSON.
- With `-M`, enough free space in `/data/adb` and `/data/local/tmp` for the
  embedded Magisk assets and manager APK.

Firmware updates replace the kernel and usually invalidate both root and the
target selection. Use a matching target JSON; do not force a mismatched target.

## Caveats

- SELinux is permissive during the window between Phase 1 and cleanup. A failed
  run after Phase 1 can leave the device permissive; reboot to recover.
- A timing profile is a hint, not a guarantee. Re-run `--tune` after a firmware,
  thermal, load, or affinity change. Use enough `-a` budget: most targets default
  to 200000 attempts; the hardware-tuned Quest 2 target defaults to 60000.
- `-M` Magisk is intentionally non-persistent across reboot. The manager app
  remains installed but `magiskd`/`su` do not until `-M` runs again.
- System services may restart while Magisk is coming up; `postex.sh` waits for
  the package service and retries the manager install.
- Only target builds with hardware validation or a generated target should be
  assumed to work. Static verification is not a substitute for a hardware run.
- Do not run an explicit target whose `build_incremental` differs from the
  headset; the loader refuses that mismatch.

## Repository layout

| Path | Description |
|---|---|
| `macaron.c` | Exploit source; the compiled `macaron` binary is ignored and published via Releases |
| `build.sh`, `build.ps1` | Reproducible builds (WSL/Linux and PowerShell; NDK r27.3) with optional APK embedding |
| `targets/` | 792 embedded target JSONs |
| `tools/fetch_magisk_apk.py` | Fetches and SHA-256-verifies the pinned Singularity Magisk APK from its original release |
| `tools/embed_targets_macaron.py` | Packs and validates `targets/*.json` into `targets_gen.h` |
| `tools/gather_target.py` | Boot-image/device-to-target gatherer |
| `postex/` | Singularity Magisk post-ex driver and source scripts; the APK is fetched at build time |
| `.github/workflows/` | CI build and tag-driven release workflows |
| `docs/VALIDATION.md` | Hardware validation matrix, commands, and retained logs |
| `docs/STATIC_VERIFICATION.md` | Model coverage, layouts, target invariants, and static limits |
| `docs/validation/` | Curated hardware run logs and their index |
| `SHA256SUMS` | Checksums for tracked repository files; release binaries have their own checksum asset |
| `LICENSE` | PolyForm Noncommercial License 1.0.0 for original Macaron work |

## Build

```bash
bash ./build.sh
```

Set `NDK=/path/to/ndk` (or `ANDROID_NDK_ROOT` / `ANDROID_NDK_HOME`) to an
Android NDK r27.3 installation; the shell script falls back to its local WSL
path. It compiles `macaron.c` as a static aarch64 Android 30 binary, fetches the
pinned `Lumince/singularity-Magisk` v30.7.2 APK, verifies its SHA-256
(`69e86c52243e1f33fab24e36ad705c342afa359e4ded69f0c159b7cb39463cfd`),
converts the post-ex assets to objects, regenerates and validates
`targets_gen.h`, and links `macaron`. `build.ps1 -Ndk <ndk-root>` is the
PowerShell equivalent.

The default APK source and hash can be overridden together for a custom build:

```bash
MAGISK_APK_URL=https://example.invalid/singularity-Magisk.apk \
MAGISK_APK_SHA256=<64-hex-sha256> \
bash ./build.sh
```

To build a source-only binary without the Magisk APK:

```bash
bash ./build.sh --no-magisk-apk macaron-no-magisk-apk
# or
NO_MAGISK_APK=1 bash ./build.sh macaron-no-magisk-apk
```

The no-APK binary omits the APK object at link time. Normal root, cleanup, and
`-t`/target behavior are unchanged; invoking `-M`/`--magisk` exits with a clear
error before the target is loaded or the exploit starts. The PowerShell
equivalent is `build.ps1 -NoMagiskApk`.

Verify the tracked repository files:

```bash
sha256sum -c SHA256SUMS
```

Generated `build/`, `targets_gen.h`, `macaron`, and `macaron-*` are ignored. Do
not commit compiled binaries or the fetched APK. `SHA256SUMS` covers tracked
repository files; the release workflows generate `macaron-SHA256SUMS.txt` for
the built binaries.

## Releases

`.github/workflows/build.yml` builds both variants on pushes to `main`, pull
requests, and manual runs, and uploads them as workflow artifacts.

`.github/workflows/release.yml` runs on `v*` tags or a manual workflow dispatch
with a tag. It builds both binaries, verifies the fetched Magisk APK as part of
the build, generates `macaron-SHA256SUMS.txt`, and creates or updates the GitHub
Release with:

- `macaron`
- `macaron-no-magisk-apk`
- `macaron-SHA256SUMS.txt`
- `LICENSE`
- `FUGUQUEST_LICENSE`

## License

Copyright (c) 2027 Macaron contributors.

Original Macaron source code, documentation, target data, build scripts, and
workflows are licensed under the
[PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0).
You may use, modify, and redistribute them for any noncommercial purpose under
the terms in [LICENSE](LICENSE). **Commercial use is not permitted.**

This is a source-available, noncommercial license, not an OSI-approved
open-source license. Third-party components remain under their own licenses;
see the credits below and `postex/assets/README.md`.

## Credits

- **Singularity Magisk** — the Quest fork of **Magisk** by topjohnwu — from
  [Lumince/singularity-Magisk](https://github.com/Lumince/singularity-Magisk)
  (GPLv3). The build downloads the v30.7.2 `singularity-Magisk.apk` release
  asset; it is not redistributed in this repository.
- [Henry1887/fuguquest](https://github.com/Henry1887/fuguquest) for the post-ex
  workflow and scripts, under the MIT license in
  `postex/assets/FUGUQUEST_LICENSE`.
- Mochi for the Quest 2 reference exploit research.

Use only on hardware you own or are authorized to test.
