# Validation evidence

Primary test device: Meta Quest 3 (`eureka`), build `53145330044500520`, Android 14,
kernel `5.10.252-ge3ce31dc3774 #1 SMP PREEMPT`, security patch `2026-10-09`. The separate
Quest 2 hardware validation is in section 4 below.

Every Quest 3 "final" run below began with `adb shell` as uid 2000 in `u:r:shell:s0`, SELinux
**Enforcing**, with no `adb root`, no `-k`, no `-u`, and no kprobes. The final Macaron runs
started from a clean Enforcing boot; each non-Magisk run cleaned up and the Magisk run was
followed by a reboot. The binary was run from `/data/local/tmp` with target JSONs pushed to
`/data/local/tmp/targets/`.

Historical logs recorded before the Macaron rename retain the old `q3lpe` / `q3lpe_finalN`
binary names and the old `q3lpe_root_proof` path; the final exploit is `macaron` and writes
`/data/local/tmp/macaron_root_proof`.

## 1. Default mode (cleanup, no Magisk) — `final2_default_run.log`

Command:

```
adb shell /data/local/tmp/q3lpe_final2 -t /data/local/tmp/targets/q3_53145330044500520.json -a 20000
```

Observed:

- target JSON loaded from disk (`53145330044500520` / `5.10.252-ge3ce31dc3774`, `_text` static `0xffffffc008000000`);
- KASLR leak via the malformed perf filter;
- Phase 1 (permissive, initialized=1) at attempt 6129 (31.45 s);
- perf cred leak `req=168 alloc=192`, call_site `_text+0x20b370`;
- root at attempt 7815 (38.23 s), `uid=0 euid=0 gid=0 egid=0`, root shell context `u:r:shell:s0`;
- proof written root-owned with label `u:object_r:shell_data_file:s0`;
- `[+] SELinux policy reloaded (1327777 bytes, normal SID-preserving path)`;
- `[+] SELinux restored: enforcing=1 (netpeer=1 openperm=1 extsock=1 alwaysnet=0 cgroup=0 nnp=1 genfs=0 ioctl=0)`;
- host check after the exploit: `getenforce` = Enforcing, `adb shell` uid 2000, crash buffer
  empty, proof content `uid=0 euid=0 -- CVE-2026-98276 Quest 3 LPE`.

## 2. Directory auto-select + Magisk post-ex — `final2_magisk_run.log`

Command:

```
adb shell /data/local/tmp/q3lpe_final2 -t /data/local/tmp/targets -M -a 20000
```

Observed:

- `auto-selected target /data/local/tmp/targets/q3_53145330044500520.json for build 53145330044500520`;
- Phase 1 at attempt 1203 (4.76 s); root at attempt 1326 (5.24 s);
- post-ex assets staged (Magisk APK 6,050,198 B, singularity 14,390 B, postex 2,287 B);
- `singularity_magisk.sh`: `magiskpolicy --live --magisk applied`, `magiskd up; ver=d5cca8b2:MAGISK:D (30700)`,
  `done. daemon=up modules=0 manager=installed`, `rc=0`;
- `postex.sh`: manager installed/up to date, MagiskSU granted to uid 2000 and 0;
- `[+] Magisk policy load confirmed (magiskpolicy --live)`;
- `[+] SELinux restored: enforcing=1` with the exact policycaps;
- `su -c 'id; getenforce'` under Enforcing: `uid=0(root) ... context=u:r:magisk:s0`, `Enforcing`;
- host check: `adb shell su -c ...` works, manager APK installed
  (`com.singularity.magisk`), magiskd running, `getenforce` = Enforcing, crash buffer empty.

## 2b. Previous-binary replay — `final3_default_clean_tree.log`

After the workspace cleanup, the tree was rebuilt from scratch and pushed again. The
resulting binary SHA-256 is
`f126ff0912ffc1e2a87a96c115703b09147ef1ef7d33dff15ff9b9b9a7e14bff` (the previous
binary, before the multi-target update), identical to the binary used for the runs above.

Command:

```
adb shell /data/local/tmp/q3lpe_final3 -t /data/local/tmp/targets/q3_53145330044500520.json -a 20000
```

Observed: clean boot (uid 2000 shell, Enforcing, ~10 s uptime), target JSON loaded from
disk, Phase 1 at attempt 3636 (24.57 s), root at attempt 3786 (25.23 s), proof written
root-owned with label `shell_data_file`, policy reloaded 1,327,777 bytes, Enforcing
restored with the exact policy capabilities, empty crash buffer, proof content
`uid=0 euid=0 -- CVE-2026-98276 Quest 3 LPE`. A fresh boot afterwards shows `su` is not
available (Magisk is tmpfs-only; the manager APK stays installed).

## 2c. Multi-target update — final4 logs

The target loader was made aware of per-kernel KASLR registers, a generic
`sk_data_ready` target, the 4.19 `selinux_state` layout and CFI/io_uring feature flags.
The pre-rename `q3lpe` SHA-256 is
`5f3952d2caf957a1de8f33fee9419e93f8a61f23f358323519efa18f7546e407`. Four target JSONs
(Quest 3, Quest 3S, Quest 2, Quest Pro) were pushed to `/data/local/tmp/targets/`.

### Default (`final4_default_multitarget.log`)

```
adb shell /data/local/tmp/q3lpe_final4 -t /data/local/tmp/targets/q3_53145330044500520.json -a 20000
```

Observed: target JSON loaded; `kernel=5.10.252-ge3ce31dc3774 ... cfi=1 io_uring=1
kaslr_reg=x28`; KASLR `x28 -> _text`; Phase 1 at attempt 24 (0.10 s); root at attempt 118
(0.50 s); proof written root-owned; policy reloaded (1,345,275 B); Enforcing restored with
exact caps; crash buffer empty.

### Directory auto-select with four targets (`final4_dir_autoselect_4targets.log`)

```
adb shell /data/local/tmp/q3lpe_final4 -t /data/local/tmp/targets -a 20000
```

With all four JSONs present, it printed `auto-selected target
/data/local/tmp/targets/q3_53145330044500520.json for build 53145330044500520`, then
rooted at attempt 1044 (4.30 s); cleanup/proof checks passed. The Quest 2 and Quest Pro
JSONs were also passed explicitly on Quest 3 and both were refused by the io_uring gate
before any kernel changes:

```
[-] target ... has no io_uring (CONFIG_IO_URING / io_uring_setup absent).
[-] The current chain's order-3 SQE reclaim requires io_uring; this kernel is not supported
    without a different reclaim primitive.
```

### Magisk post-ex (`final4_magisk.log`)

```
adb shell /data/local/tmp/q3lpe_final4 -t /data/local/tmp/targets/q3_53145330044500520.json -M -a 20000
```

Observed: root at attempt 2175 (8.92 s); assets staged; `singularity_magisk.sh` reported
Magisk already active from the preceding work (magiskd running / tmpfs present), so it
returned without a fresh policy load. `q3lpe` did not see `sl_magisk_sepolicy=ok`, printed
the conservative warning, re-read the live (Magisk-patched) policy, and re-applied
Enforcing. `su -c 'id; getenforce'` still returned uid 0 / `u:r:magisk:s0` / Enforcing.
The device was rebooted afterwards; final check: uid 2000, Enforcing, no `su`, proof
`uid=0 euid=0 -- CVE-2026-98276 Quest 3 LPE`, crash buffer empty. The already-active case
emits misleading warning text, but the Magisk result is working; the normal fresh-Magisk
startup path was validated in `final2_magisk_run.log`.

The Quest 2/Pro io_uring rejection shown above applied to this pre-rename revision. Those
targets now use the AF_UNIX stream order-3 reclaim described in section 2d.

## 2d. Macaron rename + 4.19 AF_UNIX reclaim — pre-default-switch logs

The exploit was renamed to **Macaron** (`macaron`, source `macaron.c`,
proof `/data/local/tmp/macaron_root_proof`). The source was extended with a second order-3
reclaim for the 4.19 Quest 2/Pro kernels: a 32 KB `AF_UNIX SOCK_STREAM` send allocates an
skb with zero linear data and one order-3 page fragment. The target JSONs gained
`kernel.features.af_unix_stream`; `--reclaim auto|io_uring|af_unix` selects the mode
(at this point auto still chose io_uring when available). An explicit target file with a
mismatched `device.build_incremental` is refused.

The pre-switch Macaron SHA-256 was
`952de89fa953d74bb68027ce11352048d855107a6510d30fcb67a3b25c50a6da`.

### Pre-switch default (auto → io_uring) — `macaron_default_q3.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_53145330044500520.json -a 20000
```

Observed: `af_unix_stream=1 reclaim=io_uring_sqe`; Phase 1 at attempt 409 (1.68 s); root at
attempt 620 (2.54 s); policy reloaded (1,327,777 bytes); Enforcing restored with exact caps;
proof `uid=0 euid=0 -- CVE-2026-98276 Macaron`; crash buffer empty.

### Pre-switch forced AF_UNIX path — `macaron_afunix_q3.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_53145330044500520.json --reclaim af_unix -a 20000
```

Observed: `reclaim=af_unix_stream`; Phase 1 at attempt 357 (1.44 s); root at attempt 846
(3.43 s); cleanup exact; proof OK. This validates the AF_UNIX stream order-3 reclaim, user
data placement and cleanup on a live 5.10 kernel, independently of the 4.19 SLUB behavior.

### Pre-switch four-target directory auto-select — `macaron_dir_4targets_q3.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets -a 20000
```

With Quest 3, Quest 3S, Quest 2 and Quest Pro JSONs present, it auto-selected the Quest 3
target for build `53145330044500520`; root at attempt 212 (0.87 s); cleanup/proof passed.
Passing the Quest 2 target explicitly on Quest 3 was refused:

```
[-] target build 52371960030000150 != device build 53145330044500520; refusing to run a
    firmware-specific target on the wrong device
```

### Pre-switch Magisk post-ex — `macaron_magisk_q3.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets -M -a 20000
```

Observed: root at attempt 551 (2.28 s); fresh Singularity Magisk startup, `magiskpolicy
--live --magisk applied`, `magiskd up`, manager installed, MagiskSU granted to uid 2000/0;
`[+] Magisk policy load confirmed (magiskpolicy --live)`; SELinux restored to Enforcing
with exact caps; `su -c 'id; getenforce'` returned uid 0 / `u:r:magisk:s0` / Enforcing.
After rebooting: uid 2000, Enforcing, `su` and `magiskd` absent, `macaron_root_proof`
intact.

The 4.19 Quest 2/Pro target JSONs implement the same AF_UNIX reclaim (`io_uring=false`,
`af_unix_stream=true`); no Quest 2/Pro hardware was available for end-to-end runs. The
exact Quest 2/Pro source trees, ODM SELinux policies and compiled `unix_stream_sendmsg`
path were verified statically; see [`STATIC_VERIFICATION.md`](STATIC_VERIFICATION.md).

The reclaim benchmark (19 runs per mode on Quest 3) is in
[`RECLAIM_BENCHMARK.md`](RECLAIM_BENCHMARK.md), with per-run logs under
`docs/validation/macaron_bench/`. AF_UNIX was faster in the sample (median root time
3.87 s vs 4.72 s) and completed 19/19 cleanly; io_uring had two device reboots in 19 runs.
After this benchmark the automatic default was switched to AF_UNIX.

## 2e. Final Macaron — AF_UNIX default

`select_reclaim_mode()` now prefers the AF_UNIX stream path whenever the target advertises
`kernel.features.af_unix_stream`; `--reclaim io_uring` remains an explicit opt-in for the
5.10 targets. This section was recorded with the pre-Phase-3 binary, SHA-256
`50a43a4e37ca9ece04a13658f0cf4ce3eea7968659ce76f6526722ef07a3748a`; the current release
binary is `d548f2574db321cdeab9f50ee2ff2c62bc37769f428e6a289e9add15428d4417` (final Q3
regression: `q3_final_capraise_regression.log`).

### Default (auto → AF_UNIX) — `macaron_default_afunix_q3.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_53145330044500520.json -a 20000
```

Observed: `reclaim=af_unix_stream`; Phase 1 at attempt 390 (1.60 s); root at attempt 743
(3.05 s); policy reloaded; Enforcing restored with exact caps; proof
`uid=0 euid=0 -- CVE-2026-98276 Macaron`; crash buffer empty.

### io_uring override — `macaron_io_uring_override_q3.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_53145330044500520.json --reclaim io_uring -a 20000
```

Observed: `reclaim=io_uring_sqe`; Phase 1 at attempt 29 (0.12 s); root at attempt 90
(0.38 s); cleanup exact. The older path remains available and functional.

### Magisk post-ex with AF_UNIX default — `macaron_magisk_afunix_q3.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets -M -a 20000
```

Observed: auto-selected Quest 3 and `reclaim=af_unix_stream`; Phase 1 at attempt 1029
(4.13 s); root at attempt 1165 (4.68 s); fresh Singularity Magisk startup, policy load
confirmed, magiskd up, MagiskSU granted to uid 2000/0; `su` uid 0 under Enforcing. After
rebooting: uid 2000, Enforcing, `su`/`magiskd` absent, `macaron_root_proof` intact.

## 3. Supporting development runs

| Log | What it shows |
|---|---|
| `cleanup4_selinux_reload.log` | First successful cleanup path using the permissive-but-initialized Phase 1: normal policy reload (`dd` 1,327,777 bytes) + `setenforce 1`, exact caps, no crash buffer. |
| `magisk_postex_test.log` | Magisk startup with embedded/temp assets; `pm install` failed while system_server was restarting, then manager install succeeded via `su` -> motivated the package-service retry in `postex.sh`. |
| `kprobe_fake_path_trace.log` | Kernel kprobe trace proving the race win (`inet_release flags=0x180`) reaches the fake sock path and `udp_lib_unhash` with `pprev=cred+56 next=cap_val ref=0x100`. |

## 4. Quest 2 hardware validation - build `52322490019800150`

Device: Quest 2 (`hollywood`), build `52322490019800150`, kernel
`4.19.325-cip132-st16-g01e3f6ad6993`, uid 2000 shell, SELinux Enforcing. The device was
made available over an adb bridge; no root, kprobes or writable system partition were used.
Target: `targets/q2_52322490019800150.json` (AF_UNIX stream reclaim default).
Final target SHA-256: `a6ed732a935dd580c60a885a4566b0cff86075cffe467632c7e6b051a6762919`;
release binary SHA-256: `d548f2574db321cdeab9f50ee2ff2c62bc37769f428e6a289e9add15428d4417`.

### Timing discovery

The target initially inherited the Quest 3 timing (`timer_ns=2000`, spin 1700-2200 ns,
pool 512). On this 4.19 kernel that did not reach Phase 1:

- `q2_52322490019800150_t2000_sweep.log`: `-n 256 -a 12000 -S 0 -W 25 -P 160`
  (spin 0-3975 ns) ran to completion with no Phase 1 and SELinux still Enforcing.
- `q2_52322490019800150_t8000_sweep.log`: the first hit came with `timer_ns=8000` and a
  full spin sweep 0-7975 ns (`-n 256 -a 20000 -S 0 -W 25 -P 320`). Phase 1 landed at
  attempt 12081 (spin 6000 ns, 143.48 s), the cred leak succeeded, but Phase 2 exhausted
  the 20,000-attempt budget; SELinux was left permissive and the device was rebooted.
- A separate diagnostic build (not the release `macaron`) replaced the Phase-1 hlist
  targets with unused zero padding in `modprobe_path` while scanning the drained AF_UNIX
  pages for zeroed `hlist_node.pprev` fields. `q2_52322490019800150_uaf_probe.log`
  contains 2 real UAF callback hits in 20,000 attempts over spins 5500-6500 ns, both at
  spin 6200 ns. This established that the AF_UNIX order-3 reclaim path also works on 4.19.
- A narrow real run with `timer_ns=8000`, `pool=256`, `-S 6175 -W 25 -P 3` reached Phase 1
  at attempt 1946 (spin 6200 ns) and ROOT at attempt 6732 (spin 6225 ns; Phase 2 4786
  attempts), 70.82 s (`q2_52322490019800150_root_6200.log`).
- A five-bucket run (6150-6250 ns) rooted at attempt 5372 during the higher-frequency
  period (`q2_52322490019800150_root_5bucket.log`).

### CPU-frequency shift

The Q2 big cores (CPU 4-6) were capped by the system at 1.3824 GHz (scaling max/current)
for much of the later testing, versus 1.4784 GHz earlier. Narrow runs at the lower
frequency had long dry spells, so the final target sweeps every real-binary winning spin
observed (6000, 6125, 6175, 6200, 6225 ns): `spin_base_ns=6000`, `spin_step_ns=25`,
`spin_period=13` (spins 6000-6300 ns), with `pool=256`, `timer_ns=8000`, and
`max_attempts=60000`.

### Final default-mode validation

Command, with no tuning overrides:

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q2_52322490019800150.json
```

Observed (`q2_52322490019800150_root.log`):

- target loaded (`pool=256`, `timer_ns=8000`, spins 6000-6300 ns, AF_UNIX reclaim);
- KASLR leak `x22=0xffffff936ab5def8`, `_text=0xffffff9369a80000`;
- Phase 1 at attempt 2763 (29.69 s), winning spin 6125 ns;
- perf cred leak `req=168 alloc=192`, `prepare_creds` call site `_text+0x6b1f0`;
- ROOT at attempt 10420 (Phase 2 7657 attempts, 111.04 s), `uid=0 euid=0 gid=0 egid=0`;
- SELinux policy reloaded (1235018 bytes, normal SID-preserving path) and
  `enforcing=1`; host check after the run: uid 2000, Enforcing.

### Q2 capability-bound shell, 4.19 Phase 3, and `-M` validation

On this Q2 build the shell capability bounding set is `0xc0` (`CAP_SETGID|CAP_SETUID`),
whereas the Quest 3 unit used for the earlier validation runs had the full bounding set.
Two independent Q2 properties break the normal exec model:

- `CapBnd=0xc0` leaves a root child shell without `CAP_DAC_OVERRIDE` and `CAP_SYS_ADMIN`;
- the Q2 shell's `securebits=0x2f` has bit 0 (`SECURE_NOROOT`, locked) set. A small
  `prctl(PR_GET_SECUREBITS)` probe returned `0x2f` on Q2 and `0` on Quest 3. With
  `SECURE_NOROOT` set, `handle_privileged_root()` skips the
  `cap_permitted = cap_bset | cap_inheritable` rule, so merely raising those two fields
  still produces a root child with `CapPrm=0`/`CapEff=0`.

The first direct bounding-set/inheritable attempt exposed this: after the second UAF hit
the parent showed the intended `CapBnd` and `CapInh`, but the exec'd child still had
`CapPrm=0`, `CapEff=0` and could not write the proof file.

#### Phase 3 (`cap_bset_raise`) implementation

All 4.19 Q2/QPro target JSONs set `kernel.features.cap_bset_raise: true` and carry
`cred.securebits=0x24`, `cap_inheritable=0x28`, `cap_permitted=0x30`, `cap_effective=0x38`,
and `cap_bset=0x40`. The same feature and cred offsets are now emitted for 5.10 Quest 3/3S
targets, including the tracked `q3_53145330044500520` target, because a factory-reset,
retail-mode Quest 3 shell can also have `CapBnd=0xc0`. The exploit checks the live
`CapBnd` and `securebits` after root and skips Phase 3 when the shell already has sufficient
capabilities.

After Phase 2's `setgid(0)`/`setuid(0)` root transition, the current cred is a new
allocation. Macaron re-leaks it with the same perf `kmem_cache_alloc` method and may repeat
`setuid(0)` (up to 64 times) to find a cred address whose pointer bits complement the image
pointer. The selected mask pair is:

- `cap_bset` = a cred/target pointer whose low address bits plus high bit 32/33 coverage
  supply the required set;
- `securebits` = a 64-byte-aligned writable image pointer (`modprobe_path` scratch). The
  `hlist_del` store writes 8 bytes at `cred+0x24`: the low 32 bits become `securebits` with
  bits 0-5 clear (clearing `SECURE_NOROOT` and the lock bits), and the high 32 bits become
  the low half of `cap_inheritable`. The upper half of `cap_inheritable` remains zero.

One hlist deletion writes `cap_bset`; the other writes the securebits/cap_inheritable
overlap. Detection verifies `PR_CAPBSET_READ`, exact `/proc/self/status` `CapBnd`/`CapInh`
values, and `PR_GET_SECUREBITS` (compared as an unsigned 32-bit value).

`MAC_OVERRIDE` is weighted in the search but is not required: the validated run's union was
`0x2affffffff` (35 capabilities: all capabilities 0-31 plus `MAC_ADMIN`, `WAKE_ALARM`, and
`AUDIT_READ`). That union includes `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_SETUID`,
`CAP_SETGID`, `CAP_MKNOD`, `CAP_SETFCAP`, and `CAP_MAC_ADMIN`, and is sufficient for the
full Magisk flow.

#### Final `-M` validation

Command (`macaron` release binary, no tuning overrides):

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q2_52322490019800150.json \
  -M -c 'echo ===ROOTCHILD===; id; grep Cap /proc/self/status'
```

Observed (`q2_52322490019800150_magisk_capraise.log`):

- Phase 1 at attempt 120 (1.29 s); perf cred leak `req=168 alloc=192`;
- ROOT at attempt 1519 (Phase 2 1399 attempts, 15.30 s);
- Phase 3 found its mask on try 1: `cap_bset_val=0xffffffaad1fda955`,
  `securebits_val=0xffffffaad1fda940`, `cap_inheritable=0xffffffaa`, union
  `0x2affffffff` (35 caps);
- `cap_bset raised` at attempt 1993 (Phase 3 474 attempts, 20.05 s total);
- root child capability status:
  `CapInh=00000000ffffffaa`,
  `CapPrm=CapEff=ffffffaaffffffff`,
  `CapBnd=ffffffaad1fda955`;
- proof file written root-owned (`uid=0 euid=0 -- CVE-2026-98276 Macaron`);
- `magiskpolicy --live --magisk applied`, `magiskd up; ver=d5cca8b2:MAGISK:D (30700)`,
  manager installed, MagiskSU granted to uid 2000 and uid 0;
- SELinux restored `enforcing=1`; `/debug_ramdisk/su -c 'id; getenforce'` returned
  `uid=0(root)` in `u:r:magisk:s0` with `Enforcing`;
- host verification after the run: `getenforce` = Enforcing, `magiskd` running,
  `/debug_ramdisk` is a tmpfs mount, `/debug_ramdisk/magisk64 -v` =
  `d5cca8b2:MAGISK:D`, manager package present.

The earlier `-M` run against the same Q2 build is retained as
`q2_52322490019800150_magisk_fail.log`; it shows the pre-Phase-3 failure
(`postex.sh` log write denied and no `/debug_ramdisk` tmpfs mount) and is useful as a
before/after comparison.

### Quest 3 locked-retail shell (`CapBnd=0xc0`) and `-M` validation

After a Quest 3 build `53145330044500520` (kernel `5.10.252-ge3ce31dc3774`) was switched
back to retail mode, the bootloader relocked and the device factory-reset. A subsequent
`./macaron -M` run still reached Phase 1 (attempt 173) and ROOT (attempt 350), but the
root child got `Permission denied` on `/data/local/tmp/macaron_root_proof` and
`/data/local/tmp/postex.log` and Magisk did not start. `adb shell` reported
`CapBnd=00000000000000c0`, `CapInh=0`, and Enforcing; `/data/local/tmp` remained
`0771 shell:shell`, so the root child needed `CAP_DAC_OVERRIDE` across the `exec`.

The existing Phase 3 mechanism was enabled for the Q3 target and works unchanged on its
5.10 kernel. The first test used an explicit `-t` target and succeeded:

- Phase 1 at attempt 12 (0.05 s); ROOT at attempt 2090 (Phase 2 2078, 8.35 s);
- `phase3: current CapBnd=0xc0 CapInh=0`, mask selected on try 1 with union
  `0x7ffffffff` (35 capabilities);
- `cap_bset raised` at attempt 3124 (Phase 3 1034, 12.46 s);
- root proof written, Singularity Magisk v30.7 started (`d5cca8b2:MAGISK:D (30700)`),
  MagiskSU granted to uid 2000/0, Magisk policy load confirmed, SELinux restored to
  Enforcing, and `su` verified as uid 0 in `u:r:magisk:s0`.

The target was then made permanent and the release binary rebuilt with the capped Q3 target
embedded. The final validation used the default binary and embedded target:

```
adb shell /data/local/tmp/macaron -M -a 20000
```

Observed (`q3_53145330044500520_locked_capraise_magisk.log`):

- embedded target matched; `cap_bset_raise=1`, AF_UNIX default;
- Phase 1 at attempt 312 (1.25 s); ROOT at attempt 986 (Phase 2 674, 3.94 s);
- `phase3: current CapBnd=0xc0 CapInh=0`; `cap_bset` and `cap_inheritable` selected on
  try 1 with union `0x7ffffffff` (35 capabilities), `cap_bset` raised at attempt 1254
  (Phase 3 268, 5.01 s);
- root proof written; `magiskpolicy --live --magisk reapplied`, Magisk policy load
  confirmed, `magiskd` up, MagiskSU granted to uid 2000/0;
- SELinux restored to `enforcing=1` with the exact policy capabilities, and `su -c 'id;
  getenforce'` returned uid 0 in `u:r:magisk:s0` under Enforcing.

The already-active Magisk path in `singularity_magisk.sh` now reapplies the live policy and
sets the same confirmation markers as a fresh start. This fixed a second-run issue where
the daemon was already running but `macaron -M` saw no policy confirmation, reloaded the
stock policy, and exited 1. No reboot was performed.

## 5. Quest 3 build `52433670048800520` hardware validation

Device: Quest 3 (`eureka`), serial `2G0YC5ZG4F069M`, build `52433670048800520`, kernel
`5.10.246-gd018cc32fc4f`, security patch `2026-06-04`. This was an unlocked-bootloader
test unit (`ro.boot.verifiedbootstate=orange`, `ro.boot.flash.locked=0`); the exploit still
started from `adb shell` uid 2000, `u:r:shell:s0`, SELinux Enforcing, with the normal
`CapBnd=000001ffffffffff`. No root-only setup was used.

Target: `targets/q3_52433670048800520.json` from the remote Quest 3 / 3S / XSE target pack
(target SHA-256 `0c3a3f0945350c766496d0e3e0dee475ceacf5fcd26f72d35fadd10161bb6ea6`).
It advertises `cfi=true`, `io_uring=true`, `af_unix_stream=true`, and no `cap_bset_raise`
(the 4.19 Q2/QPro-only feature). The release binary was the same `macaron`
(SHA-256 `d548f2574db321cdeab9f50ee2ff2c62bc37769f428e6a289e9add15428d4417`).

### Default mode — `q3_52433670048800520_default.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_52433670048800520.json
```

- KASLR leak `x28=0xffffffe6e3cdfc78`, `_text=0xffffffe6e1e00000`;
- Phase 1 at attempt 222 (0.80 s); perf cred leak `req=168 alloc=192`;
- ROOT at attempt 681 (Phase 2 459 attempts, 2.43 s), `uid=0 euid=0 gid=0 egid=0`;
- proof file written root-owned (`uid=0 euid=0 -- CVE-2026-98276 Macaron`);
- SELinux policy reloaded (1227487 bytes, normal SID-preserving path) and
  `enforcing=1` with exact policy caps (`netpeer=1 openperm=1 extsock=1 alwaysnet=0
  cgroup=0 nnp=1 genfs=0 ioctl=0`).

### Magisk post-ex — `q3_52433670048800520_magisk.log`

```
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_52433670048800520.json -M
```

- Phase 1 at attempt 498 (1.76 s); ROOT at attempt 1071 (Phase 2 573 attempts, 3.80 s);
- `magiskpolicy --live --magisk applied`, `magiskd up; ver=d5cca8b2:MAGISK:D (30700)`,
  manager installed, MagiskSU granted to uid 2000 and uid 0;
- SELinux restored `enforcing=1`; `/debug_ramdisk/su -c 'id; getenforce; uname -r'`
  returned uid 0 in `u:r:magisk:s0` with `Enforcing`;
- `sl_result`: `sl_magisk_sepolicy=ok`, `sl_magisk_daemon=up ver=d5cca8b2:MAGISK:D (30700)`,
  `sl_magisk=ok ver=d5cca8b2:MAGISK:D (30700) modules=0 manager=installed`;
- host check after the run: `magiskd` running, manager package present,
  `/debug_ramdisk/magisk64 -v` = `d5cca8b2:MAGISK:D`, proof file root-owned.

This build uses the no-Phase-3 Q3 path; both the default and `-M` runs completed with exit
code 0.

## 6. Timing cache, staged fallback, verbose diagnostics, and file logging

> The runs in this section were made with the pre-performance baseline binary
> (`a633ef6c...`). The adaptive planner, cache-stage handling, and Phase 2 fallback on the
> current branch, together with their Quest 3 validation, are in section 7.

All runs below started from `adb shell` uid 2000 / `u:r:shell:s0` / SELinux Enforcing on the
primary Quest 3 (`53145330044500520`, `5.10.252-ge3ce31dc3774`) and used embedded target
auto-selection (273 entries; matched build `53145330044500520`). Each used `-v --auto-log`;
the tool printed a `/data/local/tmp/macaron_<build>_<timestamp>_<pid>.log` path and tee'd
stdout, stderr, and root-shell output into it. The logs committed under `docs/validation/`
are the pulled device-side files.

The final release binary (`macaron`, SHA-256
`a633ef6c54876788b26e9e2abbf81d44271c48f24c52730a3734fe75f76a677b`) passed:

- `q3_tuner_release.log` — `macaron --tune -a 20000 -v --auto-log`: baseline stage 1,
  Phase 1 at attempt 1419 (timer 2000 ns, spin 1750 ns, 5.62 s), five-point Phase 2 focus
  (1700..1800 ns), root at attempt 1426 (7 Phase 2 attempts, 5.65 s), cache written as
  `stage=baseline`, SELinux restored with exact policy caps. Device afterwards: uid 2000,
  Enforcing.

The feature-validation runs used a test build from the same source:

- `q3_tuner_forced_fallback.log` — `--tune -a 2000 -S 50000 -P 1 -v --auto-log` (the manual
  spin values are deliberately bad, to force stage changes): stage 1 baseline (attempts
  1-300) and stage 2 wide-spin (301-800) missed; stage 3 long-timer (`timer_ns=8000`, spin
  4000..8200) hit Phase 1 at attempt 967 (spin 5525 ns, 5.88 s); Phase 2 focus was
  5475..5575 ns and root followed at attempt 974 (7 attempts). The cache was written with
  `stage=long-timer`, timer 8000 ns, spin 4000..8200, period 169; SELinux restored.
- `q3_tuner_cached_longtimer.log` — normal run `-a 20000 -v --auto-log` with that cache:
  `tuning cache loaded` (timer 8000, spin 4000..8200, period 169), Phase 1 at attempt 220
  (spin 6950 ns), focus 6900..7000 ns, root at attempt 229; cache hash unchanged.
- `q3_tuner_magisk.log` — `--tune -M -a 20000 -v --auto-log`: baseline stage missed the first
  3000 attempts; stage 2 wide-spin (`timer_ns=2000`, spin 200..2500, period 93) hit Phase 1
  at attempt 3365 (spin 850 ns, 13.46 s); focus 800..900 ns, root at attempt 3423 (58
  attempts). The cache was written as `stage=wide-spin`. Magisk policy load was confirmed,
  `magiskd` started, the manager was installed, and `su -c 'id; getenforce'` returned uid 0
  in `u:r:magisk:s0` under Enforcing. The device was rebooted afterwards and returned to uid
  2000 / Enforcing with no `magiskd`.

An explicit `--log /data/local/tmp/macaron_stage_test.log` run also produced the requested
path (verified on device); the auto-log files above verify the file tee including root-shell
and Magisk post-ex output. A too-short 1200-attempt forced-fallback test reached Phase 1 in
stage 3 but exhausted its total budget before root; that run was followed by a reboot. It
motivated the five-point Phase 2 timing focus now used after every Phase 1 hit.

Quest 3S, Quest 2, and Quest Pro hardware were not available for this feature-validation
pass. The long-timer stages use the `timer_ns=8000` and ~6.0-6.3 us spin window previously
validated on Quest 2 build `52322490019800150`.

## 7. Performance and auto-planner validation (branch `perf/speed-coherence`)

Scope: primary Quest 3 (`53145330044500520`, `5.10.252-ge3ce31dc3774`), from `adb shell`
uid 2000 / Enforcing. Release binary SHA-256
`db8d68fa5c06f3e7ceb99f63d24f4bec3ac7d3348dab5f37c87d4b173ee6c8ed`.
The race/reclaim geometry was not changed: `pool=512`, `scans=64`, `spray=8`, reclaim mode,
and target offsets are identical to the baseline. The changes are timing order, cache
selection, worker/KASLR startup coordination, and filler-socket close batching.

The planner uses two kernel-family schedules, plus a direct-start path for broad cached or
target profiles:

- **5.10 (CFI/io_uring):** the fast band is the first seven values of the target window
  (`1700..1850` on the stock targets), with 10% of `-a`; the full baseline band keeps the
  remaining 5% of the original 15% baseline allocation. The original wide-spin,
  long-timer, and long-timer-wide stages follow.
- **4.19 (no CFI/io_uring), generic timing:** `long-timer-probe` (8000 ns,
  `6000..6300`, 1% capped at 1024), fast band (2% capped at 4096), wide-spin (10% capped at
  20000), then long-timer (30%), long-timer-wide (20%), and the full target band for the
  remainder. This prevents a failing narrow baseline from burning the whole 30k-attempt
  share before the wide/long-timer profiles.
- **Broad cached/target profile:** when the starting band has `spin_period >= 32`,
  `timer_ns >= 4000`, or `spin_base_ns >= 3000`, the planner starts directly with that
  profile and keeps the original four-stage fallback. A cache from a `wide-spin` or
  `long-timer` win is labelled `cached-<stage>` and is not preceded by a narrow baseline
  re-walk.
- **Phase 2:** five-point focus around the winning spin; if that fails for 256 focus
  attempts on a broad profile (or 512 on a narrow one), it returns to the full band of the
  stage that produced the Phase 1 hit. This bounds the multi-thousand-attempt focus tails
  observed with broad-stage winners.

### Evidence

1. **Controlled spin-window comparison on Quest 3.** Ten runs each with
   `--no-cache -a 12000 -S 1700 -W 25 -P 7` versus `-P 21` (same test binary with the
   startup/close_range work, before the final planner):
   [q3_perf_spin_window_sample.csv](validation/q3_perf_spin_window_sample.csv).
   Narrow 1700..1850 ns: 10/10 root, mean wall **1.34 s**, mean Phase 1 **189** attempts,
   mean Phase 2 **117**. Full 1700..2200 ns: 10/10 root, mean wall **6.22 s**, mean Phase 1
   **834**, mean Phase 2 **736**. This is why the 5.10 fast band is concentrated on the low
   values rather than sweeping all 21 equally.
2. **Final release binary, cache-loaded.** Six runs of `-a 20000 -v`: 6/6 Phase 1 in
   `fast-spin`, mean wall 2.17 s, mean Phase 1 232, mean Phase 2 294, mean startup ~50 ms.
   [q3_perf_cached_fast.log](validation/q3_perf_cached_fast.log) records Phase 1 at attempt
   159 (spin 1775 ns), root at attempt 302 (Phase 2 143), startup 49.7 ms, SELinux restored.
3. **Final release binary, out-of-the-box (no cache, full default budget).** Four runs of
   `--no-cache -v` with the default 200000-attempt budget: 4/4 Phase 1 in `fast-spin`,
   mean wall 2.58 s, mean Phase 1 355, mean Phase 2 278.
   [q3_perf_ootb_fast.log](validation/q3_perf_ootb_fast.log) records fast-spin attempts
   1-20000, Phase 1 at attempt 608 (spin 1750 ns), root at attempt 761 (Phase 2 153),
   startup 52.4 ms, SELinux restored.
4. **Phase 2 fallback.** [q3_perf_phase2_fallback.log](validation/q3_perf_phase2_fallback.log):
   cached run with Phase 1 at attempt 291 (spin 1850 ns); after 512 focus attempts the
   log shows `phase2 timing fallback: stage 1/5 'fast-spin' ... spin=1700..1850 ... period=7`,
   followed by root at attempt 1202 (Phase 2 911, wall 4.73 s), with SELinux restored.
5. **Startup and per-attempt overhead.** Startup (to loop) fell from ~244-248 ms with the
   former fixed sleeps to **48.5-54.6 ms** across the final suite (KASLR logcat first check
   10 ms, worker readiness instead of 100 ms sleep; workers=1111). The `perf` lines in the
   committed logs show ~3.82-3.97 ms/attempt versus ~4.0 ms before, with the guarded
   `close_range()` batching of the 511 filler sockets responsible for roughly 0.17 ms of the
   grooming time. `close_range()` falls back to the original per-fd loop if unavailable.
6. **Manual timing override.** A final-binary run with
   `--no-cache -a 12000 -S 1700 -W 25 -P 7 -v` printed `stages=1`, hit Phase 1 at attempt
   75 (spin 1725 ns), and rooted at attempt 86, confirming explicit timing flags still bypass
   the automatic planner.
7. **Planner-path test for 4.19 on Quest 3 (machinery only).** A temporary test build forced
   the legacy planner while keeping the Quest 3 target; the override hook was removed from
   the release binary. At `-a 50000` (three runs) the log showed 6 stages and Phase 1 in
   `fast-spin` at attempts 534/623/574 after the 500-attempt `long-timer-probe`. At
   `-a 6000` one run transitioned from the 60-attempt probe and 120-attempt fast band to
   `wide-spin` and hit at attempt 272 (spin 1525 ns), and another hit in `fast-spin` at
   attempt 71. Every run restored SELinux. This validates the stage construction and
   transitions, not actual 4.19 timing.
8. **Cache-stage handling.** A synthetic cache with `stage=wide-spin`,
   `spin=200..2500` (period 93) on Quest 3 loaded and started at
   `timing stage 1/4 'cached-wide-spin'` without a baseline re-walk. A later run that fell
   through to `stage 2/4 'wide-spin'` saved the wide band; subsequent runs started directly
   from the cached wide profile. The original baseline cache was restored afterwards.

### Collaborator four-unit logs that drove the 4.19 schedule

The archive `macaron_newbin_hwvalidation_20261229.zip` (binary
`a633ef6c...`, target overrides included on-device) contained a 2026-12-29 pass on four
units. With the previous binary, all four reached uid 0 with persistent MagiskSU:

- **Quest 3 eureka** (`52433670036000520`, 5.10.246): Phase 1 winners at 1725, 1800, 1700 ns
  (attempts 3913, 18774, 1673).
- **Quest 3S panther** (`3814840036500610`, 5.10.246): winners at 1775, 1750, 1725 ns
  (attempts 8796, 13497, 8280).
- **Quest 3S XSE** (`905200020401570`, 5.10.252): winners at 1725, 1725, 1775 ns
  (attempts 10008, 10196, 9951).
- **Quest 2 hollywood** (`52242990035800150`, 4.19.325): winners at 1700, 1700, 1325,
  750 ns across tune/cached runs; one run spent 30k attempts in a baseline cache before
  `wide-spin` hit at attempt 30478, while the next cached run used the saved wide band and
  hit at attempt 5862. That boot-to-boot spread and cache behavior directly motivated the
  early 4.19 probes and the direct start for broad cached profiles.

The Quest 2 target for build `52242990035800150` is not in the embedded bundle (the
collaborator used `-t`). No Quest 2, Q3S, or XSE hardware was available locally for this
branch's final release binary; the 4.19 planner is based on the logs and the previously
validated 4.19 long-timer profile, and needs a hardware re-run of the final binary on every
unit.

## 8. Experimental Phase 2 multi-profile rotation (branch `perf/q2-phase2-rotation`)

The collaborator's warm-cache Q2 benchmark of `093a029` (binary `db8d68fa...`) started all
three runs at `timing stage 1/4 'cached-wide-spin'`. Phase 1 was 16.0-48.7 s; Phase 2 was
86-3460 attempts. Iteration 3 rooted at 98.58 s with Phase 2 = 3460 attempts, which is
~64 s at the observed ~18.5 ms/attempt. Those 3460 values are **Phase 2 race attempts after
the one-time cred leak**, not cred-leak execution time. The archive contained harness
summaries and one-touch logs, not the per-iteration device auto-logs, so the presence of
`phase2 timing fallback` in those three Q2 runs could not be directly checked. The code
would enter the broad fallback after 256 focus attempts for that winning stage.

This branch adds an opt-in `--phase2-rotate` mode (default off) to test a multi-profile
Phase 2 schedule on that tail. When the Phase 1 winning stage is a broad short-timer band
(`spin_period >= 32`, `timer_ns < 4000`), after the 256-attempt focus tail it alternates:

- **winning wide band**: 512 attempts, timer/spin/step/period from the winning stage;
- **long-timer alternate**: 128 attempts, `timer_ns=8000`, spin `6000..6300` (25 ns step,
  period 13).

The bands are switched by changing only timer/spin globals and restarting the spin
permutation; pool, scans, spray, reclaim mode, target offsets, and the race mechanics are
unchanged. Rotation updates stop if the exploit transitions to Phase 3 (cap raise). The flag
is intended for an A/B test on Quest 2 hardware where long-timer timing may be the faster
Phase 2 profile. Without the flag, the binary behaves as `093a029`.

**Quest 3 mechanics/worst-case test** (test build from this branch; the same code path is
used for a broad short-timer winner on Q2): synthetic cache with
`stage=wide-spin`, `timer_ns=2000`, `spin=200..2500` (period 93), `-a 20000 -v`, cache
restored before every run. Full per-run results are in
[q3_phase2_rotation_sample.csv](validation/q3_phase2_rotation_sample.csv):

- Flag off, 3 runs: Phase 2 attempts `472, 120, 2177`; 2 entered the existing broad fallback.
- Flag on, 6 runs: Phase 2 attempts `31, 435, 1519, 856, 55, 1107`; 4 entered the rotation.
  Two runs rooted with the last verbose attempts on the long-timer alternate
  (`timer_ns=8000`, spin `6000..6300`); the other rotation runs rooted in the winning wide
  band. All runs rooted and restored SELinux.

This small Quest 3 sample validates the rotation state machine and shows the long-timer
alternate can produce a Phase 2 hit. It does not establish how often that happens on Q2, nor
whether it beats the default wide-only fallback there; that requires matched Q2 warm-cache
runs with and without `--phase2-rotate`.

## Q2 split-pool prototype (branch `perf/q2-speed`)

On Quest 2 the main thread's original pin (CPU 3) is on the 1.8 GHz little cluster.
A microbenchmark creating 256 UDP sockets and closing 255 took ~9.4 ms on CPUs 2-3
versus ~1.7-1.9 ms on CPUs 4-7. Moving the whole main thread to CPU 7 reduced the
exploit's per-attempt cost from ~10 ms to ~2.2 ms, but also sharply reduced the rate at
which race wins became Phase 1 hits: in controlled narrow-band tests the original
CPU-3 main hit Phase 1 at attempt 224 (2.36 s), while CPU-7-main variants missed
10,000-attempt runs. Increasing `scans` to 112/160, increasing the pool to 512, or moving
only `sendto` back to CPU 3 did not restore the hit rate. The working hypothesis is that
the victim's UDP slab must remain owned by CPU 3; offloading the whole pool to CPU 7
changes the per-CPU SLUB state that the reclaim depends on.

The included prototype keeps the victim slab on CPU 3. It allocates the first
`--split-pool N` sockets (default 64 for embedded Q2 targets when CPU 7 is available) on
CPU 3, allocates and closes the remaining filler sockets on CPU 7, then closes the CPU-3
fillers and runs the race, park, close and reclaim on the original CPU 3/2 pins. `N=0`
disables the split; Q3/Q3S and Quest Pro targets keep their previous behavior.

Measured on Q2 build `52322490019800150` with `-S 6000 -W 25 -P 13 --split-pool 64`:

- per-attempt cost was ~5.4-6.8 ms (vs ~10 ms on the original CPU-3 path);
- one run hit Phase 1 at attempt 407 (2.24 s), Phase 2 at attempt 4806 (25.90 s, Phase 2
  attempts 4399), and restored SELinux after rooting; the 5,000-attempt test budget
  stopped before the Phase 3 `cap_bset` raise completed.

The concurrent helper-thread version and the CPU-7 main pin were not included: their
hit rate was inconsistent in testing. One truncated 10,000-attempt helper run left SELinux
permissive and was followed by `adb reboot`; the Q2 bridge went offline during that boot,
so post-reboot Enforcing state could not be re-read. Full-budget Q2 validation (through
Phase 3 and cleanup), plus validation on other Q2 builds and Quest Pro, is still required.

## Historical failed attempt (do not repeat)

An earlier cleanup approach zeroed `selinux_state.initialized` (to 0), made SELinux
permissive, then reloaded the policy while still uninitialized. `security_load_policy()`
treats that as a "first load" with an old policy still installed: the new SID table does not
contain runtime SIDs, and `setenforce 1` then destabilised the framework (`system_server`
`NetworkStats` fatal exception / device reboot). The final design keeps `initialized=1`
throughout (the Phase 1 portaddr write sets it) and reloads through the normal
SID-converting path. This is why the Phase 1 fake-page layout differs from the original
validation logs.

## Reproduce

```
adb push macaron /data/local/tmp/macaron
adb shell chmod 755 /data/local/tmp/macaron

# Embedded target auto-selection (no -t needed):
adb shell /data/local/tmp/macaron
adb shell /data/local/tmp/macaron -M

# Tuning sweep + verbose output to a device file:
adb shell /data/local/tmp/macaron --tune -a 20000 -v --auto-log
# full-budget: adb shell /data/local/tmp/macaron --tune -v --auto-log

# Optional explicit target override:
adb shell mkdir -p /data/local/tmp/targets
adb push targets/*.json /data/local/tmp/targets/
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets
# optional Magisk post-ex:
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets -M

# Quest 2 build 52322490019800150 (tuned target; add -M for Magisk):
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q2_52322490019800150.json
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q2_52322490019800150.json -M
```
