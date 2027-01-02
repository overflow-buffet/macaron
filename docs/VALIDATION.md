# Hardware validation

This document records the current hardware-validated status of Macaron. It is a
summary, not a chronological development log.

## Status matrix

| Model | Hardware status | Validated configurations |
|---|---|---|
| Quest 3 (`eureka`) | **Validated** | `52433670048800520` (full-capability shell, default and `-M`); `53145330044500520` (restricted shell, `-M` with Phase 3) |
| Quest 3S (`panther`) | **Validated** | Reported successful on Quest 3S hardware; no build-specific Q3S log is retained in this repository |
| Quest 2 (`hollywood`) | **Validated** | `52322490019800150` (`-M` with the 4.19 Phase 3 capability raise) |
| Quest Pro (`seacliff`) | **Validated** | `51503870024400340` (`-M` with the 4.19 Phase 3 capability raise) |
| Quest 3S Xbox (`panther_xse`) | Bundled targets | Same 5.10 kernel family and target feature set as Quest 3S; not separately reported |
| Quest 1 (`monterey`) | **Not supported** | Different 4.4 kernel and primitive; no target |

The current build embeds 792 targets. All 315 Quest 3,
Quest 3S, and Quest 3S Xbox targets now enable `cap_bset_raise` with the required
`struct cred` fields; the runtime gate skips Phase 3 when the live shell already
has sufficient capabilities.

## Test conditions

The logged Quest 3 and Quest 2 runs started from the stock, unprivileged ADB
shell:

- uid 2000 / gid 2000, `u:r:shell:s0`;
- SELinux **Enforcing**;
- no `adb root`, no pre-existing root, no `-k`, no `-u`, and no kprobes;
- binaries and target JSONs under `/data/local/tmp`;
- the non-Magisk test left SELinux enforcing afterward; the Magisk runs verified
  `su -c 'id; getenforce'` under Enforcing.

The `-M` validation runs used Singularity Magisk `v30.7.2` (versionCode 30700,
versionName `d5cca8b2`, SHA-256
`69e86c52243e1f33fab24e36ad705c342afa359e4ded69f0c159b7cb39463cfd`). The build
now fetches that exact asset from the original
`Lumince/singularity-Magisk` release and verifies it before embedding; builds
without the APK refuse `-M` but retain the normal exploit path.

## Validated configurations

### Quest 3 — build `52433670048800520`

- Kernel: `5.10.246-gd018cc32fc4f`
- Security patch: `2026-06-04`
- Shell capabilities: full (`CapBnd=000001ffffffffff`) on an unlocked-bootloader
  test unit; the exploit still ran as uid 2000.
- Target: `targets/q3_52433670048800520.json`, AF_UNIX reclaim.

Default mode, `q3_52433670048800520_default.log`:

- KASLR leak: `x28`; `_text=0xffffffe6e1e00000`;
- Phase 1 at attempt 222 (`0.80 s`);
- ROOT at attempt 681 (Phase 2: 459 attempts, `2.43 s`);
- root proof written, stock policy reloaded, SELinux returned to Enforcing with
  the expected policy capability state.

Magisk post-ex, `q3_52433670048800520_magisk.log`:

- Phase 1 at attempt 498 (`1.76 s`);
- ROOT at attempt 1071 (Phase 2: 573 attempts, `3.80 s`);
- Singularity Magisk policy loaded, `magiskd` up, MagiskSU granted to uid 2000
  and uid 0;
- SELinux restored to Enforcing; `su` returned uid 0 in `u:r:magisk:s0` under
  Enforcing.

These logs were captured before all 5.10 targets enabled `cap_bset_raise`. The
target now enables the feature, but the runtime gate still skips Phase 3 on a
full-capability shell, so the validated behavior is unchanged.

### Quest 3 — build `53145330044500520` (restricted shell)

- Kernel: `5.10.252-ge3ce31dc3774`
- Security patch: `2026-10-09`
- Shell: factory-reset, bootloader-relocked retail unit with `CapBnd=0xc0` and
  `securebits=0`.
- Target: `targets/q3_53145330044500520.json`, embedded target selected by build,
  AF_UNIX reclaim, `cap_bset_raise=1`.

Run: `adb shell /data/local/tmp/macaron -M -a 20000`, recorded in
`q3_53145330044500520_locked_capraise_magisk.log`:

- Phase 1 at attempt 312 (`1.25 s`);
- ROOT at attempt 986 (Phase 2: 674 attempts, `3.94 s`);
- Phase 3 selected masks on the first cred candidate and raised `cap_bset` at
  attempt 1254 (Phase 3: 268 attempts; `5.01 s` total); union `0x7ffffffff`
  (35 capabilities);
- root proof written; Magisk live policy reapplied and confirmed; `magiskd` up;
  MagiskSU granted to uid 2000 and uid 0;
- SELinux restored to Enforcing; `su` returned uid 0 in `u:r:magisk:s0` under
  Enforcing. No reboot was needed.

This exercises the restricted-capability 5.10 path that the Quest 3/3S/Xbox
targets use.

### Quest 2 — build `52322490019800150`

- Kernel: `4.19.325-cip132-st16-g01e3f6ad6993`
- Security patch: `2026-09-06`
- Target: `targets/q2_52322490019800150.json`, AF_UNIX reclaim,
  `cap_bset_raise=1`, and hardware-tuned timing:
  `max_attempts=60000`, `pool=256`, `timer_ns=8000`, spin `6000..6300`
  (`spin_step_ns=25`, `spin_period=13`).

Run: `adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q2_52322490019800150.json -M`,
recorded in `q2_52322490019800150_magisk_capraise.log`:

- Phase 1 at attempt 120 (`1.29 s`);
- ROOT at attempt 1519 (Phase 2: 1399 attempts, `15.30 s`), then Phase 3 due to
  `CapBnd=0xc0` and locked `SECURE_NOROOT`;
- Phase 3 mask selected on trial 1; `cap_bset` raised at attempt 1993
  (Phase 3: 474 attempts, `20.05 s` total), union `0x2affffffff`
  (35 capabilities);
- root child reported
  `CapInh=00000000ffffffaa`, `CapPrm=CapEff=ffffffaaffffffff`,
  `CapBnd=ffffffaad1fda955`;
- root proof written; Magisk policy load confirmed; `magiskd` up; manager
  installed; MagiskSU granted to uid 2000/0;
- SELinux restored to Enforcing; `/debug_ramdisk/su` returned uid 0 in
  `u:r:magisk:s0` under Enforcing.

The target's metadata was later normalized to model `Quest 2`, codename
`hollywood`, and security patch `2026-09-06`; the exploit fields used by this
run are unchanged.

### Quest 3S

Quest 3S hardware has been tested successfully. The committed evidence is
family-level; a build-specific target/log pair is not retained here. The 121
bundled Quest 3S targets use the same 5.10 target format, CFI, AF_UNIX default,
capability-raise fields, and runtime Phase 3 gate as the validated Quest 3
targets. The 25 Quest 3S Xbox targets share that 5.10 path but have not been
separately reported.

### Quest Pro — build `51503870024400340`

- Kernel: `4.19.325-cip128-st12-g49638c7a8637`
- Security patch: `2026-06-03`
- Target: `targets/QPro_51503870024400340.json`, AF_UNIX reclaim,
  `cap_bset_raise=1`, `cfi=0`, `io_uring=0`.
- The run used the cached long-timer-wide timing profile rather than the target's
  default timing values.

The build incremental was supplied separately by the tester; the pasted run
excerpt did not include the startup target/build banner, and no raw capture is
retained.

Observed in the run:

- Phase 3 ran from a cached long-timer-wide profile (`timer_ns=8000`,
  `spin_ns=7575`);
- `cap_bset raised` at attempt 3980 (Phase 3: 800 attempts, `82.22 s` total);
- uid 0 root shell reached and `/data/local/tmp/macaron_root_proof` written with
  SELinux `shell_data_file` label;
- `-M` post-ex completed with `singularity rc=0`: Magisk APK staged and manager
  updated to version `d5cca8b2`, tmpfs mounted at `/debug_ramdisk`,
  `magiskpolicy --live --magisk` applied, `magiskd` up, MagiskSU granted to uid
  2000 and uid 0;
- SELinux restored to `enforcing=1`; the final `su` check returned uid 0 in the
  Magisk domain under Enforcing.

## Retained logs

| Log | Device/build | Mode | Result |
|---|---|---|---|
| `q3_52433670048800520_default.log` | Quest 3 `52433670048800520` | default root + cleanup | Root at 681; SELinux Enforcing restored |
| `q3_52433670048800520_magisk.log` | Quest 3 `52433670048800520` | `-M` | MagiskSU and `magiskd` verified under Enforcing |
| `q3_53145330044500520_locked_capraise_magisk.log` | Quest 3 `53145330044500520` | `-M`, restricted shell | Phase 3 raised `cap_bset`; MagiskSU and `su` verified |
| `q2_52322490019800150_magisk_capraise.log` | Quest 2 `52322490019800150` | `-M`, tuned target | 4.19 Phase 3 raised capabilities; full Magisk flow verified |

## What is not claimed

- The 25 Quest 3S Xbox targets have not been separately validated.
- Most of the 792 target builds are statically implemented/gathered rather than
  individually run. A matching target is required; a different build or kernel
  must be gathered with `tools/gather_target.py`.
- The Quest Pro result confirms the 4.19 Phase 3 and `-M` paths on build
  `51503870024400340`; it is recorded from a partial log excerpt rather than a
  retained raw capture.
- A run that fails after SELinux becomes permissive but before root cannot
  restore Enforcing. Reboot to restore the SELinux state.
- Magisk runs use tmpfs. `magiskd` and `su` are gone after reboot even though
  the manager APK remains installed.

## Reproduce

```bash
adb push macaron /data/local/tmp/macaron
adb shell chmod 755 /data/local/tmp/macaron

# Embedded target selection, root + cleanup.
adb shell /data/local/tmp/macaron

# Root + transient Singularity Magisk.
adb shell /data/local/tmp/macaron -M

# Explicit target (must match the device build).
adb push targets/q3_53145330044500520.json /data/local/tmp/targets/
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_53145330044500520.json -M
```

Verify the tracked repository files with `sha256sum -c SHA256SUMS`; release
binaries and their checksums are published from the GitHub Actions release
workflow.
