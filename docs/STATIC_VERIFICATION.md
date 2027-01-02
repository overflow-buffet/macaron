# Macaron cross-model static verification — Quest 3S, Quest 2, Quest Pro (bonus: Quest 1)

Scope: statically verify the CVE-2026-98276 chain on the latest OTA boot images in
`../other_firmwares/`, adapt the target JSON/gather tooling, and add a reclaim primitive for
the 4.19 Quest 2 / Quest Pro kernels. The connected Quest 3 (5.10) was used for regression
tests, including a forced run of the new AF_UNIX reclaim. At the time of this static pass
no Quest 3S, Quest 2 or Quest Pro hardware was available. Follow-up hardware validation of
**Quest 2 build `52322490019800150`** is summarized below and recorded in
[VALIDATION.md](VALIDATION.md); Quest 3S, Quest 2 build `52371960030000150` and Quest Pro
remain statically verified.

## Verdict

| Model | Build | Kernel | Chain status |
|---|---|---|---|
| **Quest 3** (`eureka`) | `52433670048800520` | `5.10.246-gd018cc32fc4f` | **Hardware-validated (default root and `-M`).** Target from the remote Q3/3S/XSE pack, `cap_bset_raise` off; bootloader-unlocked test unit started at uid 2000 / Enforcing. Default: Phase 1 attempt 222, ROOT attempt 681 (2.43 s); `-M`: Phase 1 498, ROOT 1071 (3.80 s), MagiskSU uid 0 under Enforcing. See [VALIDATION.md](VALIDATION.md). |
| **Quest 3S** (`panther`) | `4183210031400610` | `5.10.252-ge3ce31dc3774` | **Static PASS.** Same kernel line/config as Quest 3; AF_UNIX stream reclaim is the default (io_uring remains an override), CFI-valid target, x28 KASLR leak, identical struct layouts. Target JSON: `targets/q3s_4183210031400610.json`. |
| **Quest 2** (`hollywood`) | `52322490019800150` | `4.19.325-cip132-st16-g01e3f6ad6993` | **Hardware-validated (default root and `-M`).** Same 4.19 chain and AF_UNIX reclaim; tuned target uses `timer_ns=8000`, `pool=256`, spin 6000-6300 ns. The Q2 shell's `CapBnd=0xc0` + locked `SECURE_NOROOT` are handled by the 4.19-only Phase 3 (`cap_bset_raise`). Final release run: ROOT at attempt 1519, `cap_bset` raised at attempt 1993 (20.05 s), full Magisk flow and `su` under Enforcing verified. See [VALIDATION.md](VALIDATION.md). |
| **Quest 2** (`hollywood`) | `52371960030000150` | `4.19.325-cip132-st16-g54e66a0d196d` | **Static PASS / implemented.** Vulnerable race, no-CFI direct `udp_lib_unhash`, x22 KASLR leak, cred leak, 4.19 SELinux layout, and the same `securebits=0x24`/`cap_inheritable=0x28`/`cap_bset=0x40` cred layout; `cap_bset_raise` is enabled in its target JSON. The io_uring reclaim is replaced by an AF_UNIX SOCK_STREAM order-3 page-frag reclaim. Target JSON: `targets/q2_52371960030000150.json`. Hardware validation pending. |
| **Quest Pro** (`seacliff`) | `51583910030000340` | `4.19.325-cip132-st16-g54e66a0d196d` | **Static PASS / implemented.** Same 4.19 chain as Quest 2, including the same `securebits`/`cap_inheritable`/`cap_bset` cred layout; `cap_bset_raise` is enabled in its target JSON. Target JSON: `targets/QPro_51583910030000340.json`. Hardware validation pending. |
| **Quest 1** (bonus, `monterey`) | `49845030443200410` | `4.4.205-perf+` | **Not applicable.** UDP bind never sets `SOCK_RCU_FREE`; the image also lacks BTF, `process_preds`, and `selinux_state`. See [QUEST1_STATIC_CHECK.md](QUEST1_STATIC_CHECK.md). |

The chain now has two reclaim paths:

- **Default on every target (Quest 3, 3S, 2, Pro):** a 32 KB `AF_UNIX SOCK_STREAM` send that
  allocates one order-3 page fragment, holds the fake sock page on the receiver queue, and
  is freed by a receive during cleanup.
- **Opt-in 5.10 path (`--reclaim io_uring`):** `io_uring` SQEs, the original validated
  primitive, retained for comparison/fallback.

`macaron` prefers the AF_UNIX stream reclaim when the target advertises it, otherwise uses
io_uring. `--reclaim io_uring` or `--reclaim af_unix` forces a mode. An explicit target JSON
whose `device.build_incremental` differs from the connected device is refused before the
exploit runs.

## Quest 2 hardware validation update

Quest 2 build `52322490019800150` (kernel `4.19.325-cip132-st16-g01e3f6ad6993`) was
tested on a real `hollywood` unit over an adb bridge. The target was gathered from its boot
image and has the same 4.19 `sock`/`udp_sock`/`selinux_state` sizes and direct
`udp_lib_unhash` target as the earlier Quest 2 target. The inherited Quest 3 timing
(`timer_ns=2000`) did not hit; with `timer_ns=8000` the target landed Phase 1 at attempt
12081 (spin 6000 ns), and a diagnostic benign-hlist build confirmed real UAF callbacks at
spin 6200 ns. A narrow tuned run then rooted at attempt 6732. Because the big-core
frequency cap varied between 1.4784 and 1.3824 GHz, the final target sweeps 6000-6300 ns
and uses `pool=256`, `timer_ns=8000`, `max_attempts=60000`. The final default-mode run
reached Phase 1 at attempt 2763 and ROOT at attempt 10420 in 111.04 s, then reloaded the
policy and restored SELinux Enforcing. This validates the vulnerable race, AF_UNIX
order-3 reclaim, cred leak, 4.19 SELinux layout and cleanup on hardware for this build.
On this Q2 the shell capability bounding set is `0xc0` and the shell starts with
`securebits=0x2f` (locked `SECURE_NOROOT`), whereas the unlocked Quest 3 units observed
earlier had `CapBnd` full and securebits zero. The 4.19 Q2/Quest Pro targets therefore
enable a Phase 3 `cap_bset_raise` feature; its BTF layout (`cred.securebits=0x24`,
`cap_inheritable=0x28`, `cap_permitted=0x30`, `cap_effective=0x38`, `cap_bset=0x40`) is
identical on all four 4.19 boot images in the repo. A second UAF hit writes a pointer mask
into `cap_bset` and an aligned pointer at `securebits`, clearing `SECURE_NOROOT` while
placing its high 32 bits in the low half of `cap_inheritable`. The pre-Phase-3 `-M` failure
(`q2_52322490019800150_magisk_fail.log`) and the final successful run
(`q2_52322490019800150_magisk_capraise.log`: Phase 1 attempt 120, ROOT 1519, cap raise
1993, MagiskSU uid 0 under Enforcing) are in [VALIDATION.md](VALIDATION.md). The other 4.19
targets have the same feature enabled but remain hardware-pending.

## Quest 3 locked-retail shell with `CapBnd=0xc0`

A Quest 3 build `53145330044500520` (`5.10.252-ge3ce31dc3774`) that was switched back to
retail mode relocked its bootloader and factory-reset. Its shell then reported
`CapBnd=00000000000000c0` and `CapInh=0` under Enforcing, not the full bounding set seen on
the earlier unlocked test units. The kernel chain was still vulnerable: `./macaron -M`
reached Phase 1 at attempt 173 and ROOT at attempt 350, but the root child could not write
`/data/local/tmp/macaron_root_proof` or `postex.log` (the directory is `0771 shell:shell`)
and Magisk did not start.

The Q3 cred layout on this boot image is the same as the 4.19 layout for Phase 3
(`securebits=0x24`, `cap_inheritable=0x28`, `cap_permitted=0x30`, `cap_effective=0x38`,
`cap_bset=0x40`). Enabling `cap_bset_raise` made the existing second-UAF mechanism work
unchanged on the 5.10/CFI kernel. The target is now embedded with the feature enabled, and
the exploit checks `CapBnd` and `securebits` after root, skipping Phase 3 when the bounding
set is already sufficient (the first mask attempt on this unit had union `0x7ffffffff`,
35 capabilities). `tools/gather_target.py` emits the feature and extra cred offsets for
both 4.19 and 5.10 targets. All bundled 5.10 Quest 3/3S/Xbox targets carry the same feature
and cred offsets; the target embedder rejects a 5.10 JSON that omits them.

Final default embedded-target validation (`macaron -M -a 20000`,
`q3_53145330044500520_locked_capraise_magisk.log`): Phase 1 at attempt 312, ROOT at 986,
Phase 3 `cap_bset` raised at 1254, Magisk policy reapplied and daemon confirmed, MagiskSU
granted to uid 2000/0, SELinux restored to Enforcing, `su` returned uid 0 in
`u:r:magisk:s0`, and the process exited 0. No reboot was performed.

## Quest 3 build `52433670048800520` hardware validation update

Quest 3 build `52433670048800520` (kernel `5.10.246-gd018cc32fc4f`) was tested on a
bootloader-unlocked `eureka` unit (`ro.boot.verifiedbootstate=orange`,
`ro.boot.flash.locked=0`), starting from uid 2000, `u:r:shell:s0`, SELinux Enforcing and
`CapBnd=000001ffffffffff`. The target came from the remote Quest 3 / 3S / XSE target pack
(`targets/q3_52433670048800520.json`), with `cfi=true`, `io_uring=true`,
`af_unix_stream=true`, and no Phase 3 (`cap_bset_raise` absent/false). The release binary
completed both modes with exit code 0:

- default: Phase 1 attempt 222 (0.80 s), ROOT attempt 681 (Phase 2 459, 2.43 s), proof OK,
  SELinux restored Enforcing (`q3_52433670048800520_default.log`);
- `-M`: Phase 1 attempt 498 (1.76 s), ROOT attempt 1071 (Phase 2 573, 3.80 s), Magisk
  policy load confirmed, `magiskd` up, manager installed, MagiskSU uid 2000/0, SELinux
  restored Enforcing, and `su` returned uid 0 in `u:r:magisk:s0`
  (`q3_52433670048800520_magisk.log`).

Details are in [VALIDATION.md](VALIDATION.md); logs are under `docs/validation/`.

## Older OTA gather coverage (2026-12-30)

The older OTA boot images were run through `tools/gather_target.py` directly, without
supplying BTF or any kernel source/build tree. This is gather/static verification only: the
exploit has not been run on these early firmware builds.

| Model | Build | Kernel | Image facts | Image-derived values / target |
|---|---|---|---|---|
| Quest Pro | `49817240250200320` | `4.19.81+` | No BTF, `CONFIG_KALLSYMS_ALL=n`, no CFI, x22 leak | Earliest public Quest Pro OTA. `udp_sock=0x440`, `inet_sock.cmsg_flags=0x2de`; `udp_prot` recovered from its NUL-padded name and `obj_size` despite relocation-zeroed pointers, plus `_ctype`/`init_net`/`selinux_state`/`modprobe_path`. AF_UNIX reclaim, `cap_bset_raise` enabled. `targets/QPro_49817240250200320.json`. |
| Quest 2 | `9248600200800000` | `4.19.81+` | No BTF, `CONFIG_KALLSYMS_ALL=y`, no CFI, x28 leak | Earliest Quest 2 OTA. `udp_sock=0x440`, `inet_sock.cmsg_flags=0x2de`; AF_UNIX reclaim, `cap_bset_raise` enabled. `targets/q2_9248600200800000.json`. |
| Quest 2 | `51272100125100150` | `4.19.157-01608-gfa3da926465c` | No BTF, `CONFIG_KALLSYMS_ALL=n`, no CFI, x27 leak | Data symbols recovered from the image; `udp_sock=0x480`, `cmsg_flags=0x32e`. `modprobe_path` alignment cannot hold the init-pointer write, so the write scratch is `uevent_helper` at offset `0x1732300`. `targets/q2_51272100125100150.json`. |
| Quest 3 | `49698210068300510` | `5.10.160+` | No BTF, `CONFIG_KALLSYMS_ALL=n`, **non-CFI**, x26 leak, io_uring present | Data symbols and base recovered; `udp_sock=0x4c0`, `cmsg_flags=0x356`. `targets/q3_49698210068300510.json`. |
| Quest 3S | `285790073600610` | `5.10.198-01553-ge399b8f74d20` | BTF present, `CONFIG_KALLSYMS_ALL=n`, CFI, x28 leak | Data symbols recovered; same 5.10 required layouts. `targets/q3s_285790073600610.json`. |

BTF-less targets record `btf_sha256: null` and `btf_source: builtin-4.19-layouts` or
`builtin-5.10-layouts`; no fake BTF hash is emitted. `q2_51272100125100150.json` also records
`provenance.write_scratch`, `write_scratch_offset`, and `actual_modprobe_path` so the
`uevent_helper` substitution is explicit. The two older Quest 3 targets
(`q3_50151600073800510.json`, `q3_50473320162100510.json`) were generated the same way; the
Quest 3S `975580088200610` target was already present. Quest 1 (`4.4.205`) remains
inapplicable for the current chain, as documented in
[QUEST1_STATIC_CHECK.md](QUEST1_STATIC_CHECK.md).

The local Quest Pro kernel history contains QPro project builds around `4906816` and
`5000039`, but not the exact `4981724` build commit. The oldest QPro target was therefore
validated directly from the boot image's instructions and data: the `sock`, `cred`,
`cmsg_flags`, `udp_sock`, and `inet_init`/`udp_prot` checks all match the recovered values.

## Exact kernel sources and inputs

The user-provided source trees match the boot images:

| Model | Source tree | Build commit | Kernel release |
|---|---|---|---|
| Quest 2 | `~/quest2_kernel/oculus-linux-kernel` | `c35c802de4` ("Oculus Quest 2 kernel project build: 5237196.3000.150") | `4.19.325-cip132-st16-g54e66a0d196d` |
| Quest Pro | `~/questpro_kernel/oculus-linux-kernel` | `b4c660461e` ("Oculus Quest Pro kernel project build: 5158391.3000.340") | `4.19.325-cip132-st16-g54e66a0d196d` |
| Quest 3 | `~/oculus-linux-kernel` | 5.10.252 tree | `5.10.252-ge3ce31dc3774` |

Boot images were read from `other_firmwares/`; the original ZIPs were not modified. The
Quests 2/Pro OTA payloads were also unpacked to inspect the loaded `odm` SELinux policy.
Quest 2 build `52322490019800150` was gathered directly from its OTA boot image; its
embedded BTF and `vmlinux-to-elf` symbols supplied the layout/offsets (the user-provided
source tree corresponds to the older Quest 2 build).

| Model | Boot image | Input SHA-256 | Kernel SHA-256 |
|---|---|---|---|
| Quest 3 (baseline) | `q3_target_firmware/payload_bin_dumped/boot.img` | `2b4e3a41e24271b3109f1a2129ef6caf86ca632bc1783c6e2b239937f8f2a9a0` | `2170ae172b4758ea5a3fb54c3a95eb322a38f409ea5b905d06d1c49c8a9d6ac8` |
| Quest 3S | `q3s_4183210031400610_boot.img` | `ac0c3bf29de260962f74f9f1b3e1286a631e271b89afa01825f56b7153a493f3` | `a110c61753aec31aae1b970839d0149a71c8d916c90f0fe087039a81c78dc993` |
| Quest 2 (`52371960030000150`) | `q2_52371960030000150_boot.img` | `60c086999f57936defaa6ce2448e3fc4587600fa578e3374f11c3569d1a22ed3` | `37cc00bb2ade2cb5b7db4f67ebcace4adfaae0d94853eefb6251d96722bb4209` |
| Quest 2 (`52322490019800150`) | `other_firmwares/q2_52322490019800150_boot.img` | `141185265ba8d6773f6aa7d4b435759bafbf3a459dd8ec3bcb8c63cee88b3d49` | `df83c46c376b29f17c04a389c13c9a472fc1133cb87ba900b08a6e6559b571e3` |
| Quest Pro | `QPro_51583910030000340_boot.img` | `90d9b66cd5e0e148a0f6e8df61d9b412f575c8316a0f701aafcff7f86395c05b` | `84a167f60abec7fa28151e8f065f34a9024159914ad124aa8afca4beb167fa59` |

Kernel banners (clang 14.0.7 / LLD 14.0.7):

- Quest 3S: `#1 SMP PREEMPT Thu Dec 24 18:48:54 PST 2026`
- Quest 2: `#1 SMP PREEMPT Thu Dec 24 18:46:14 PST 2026`
- Quest 2 build `52322490019800150`: `#5 SMP PREEMPT Wed Oct 28 13:01:14 PDT 2026`
- Quest Pro: `#1 SMP PREEMPT Thu Dec 24 19:28:00 PST 2026`
- Quest 3 baseline: `#1 SMP PREEMPT Thu Dec 24 18:50:39 PST 2026`

## Kernel configuration matrix

| Option | Quest 3S (5.10.252) | Quest 2 / Quest Pro (4.19.325) |
|---|---|---|
| `CONFIG_PREEMPT` | `y` | `y` |
| `CONFIG_LTO_NONE` / `CONFIG_LTO_CLANG_FULL` | not set / `y` | `y` / absent |
| `CONFIG_CFI_CLANG` / `CONFIG_CFI_CLANG_SHADOW` | `y` / `y` | absent |
| `CONFIG_IO_URING` | `y` | **absent** |
| `CONFIG_UNIX` | `y` | `y` |
| `CONFIG_SLUB` | `y` | `y` |
| `CONFIG_SLUB_CPU_PARTIAL` | `y` | **not set** |
| `CONFIG_SLAB_MERGE_DEFAULT` | not set | `y` |
| `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` | `y` | not set |
| `CONFIG_SLAB_FREELIST_RANDOM` / `HARDENED` | `y` / `y` | `y` / `y` |
| `CONFIG_ARM64_4K_PAGES` | `y` | `y` |
| `CONFIG_ARM64_PTR_AUTH` / `CONFIG_ARM64_BTI` | `y` / `y` | absent |
| `CONFIG_USERFAULTFD` | `y` | not set |
| `CONFIG_SYSVIPC` / `CONFIG_POSIX_MQUEUE` / `CONFIG_USER_NS` | off | off |
| `CONFIG_PACKET` / `CONFIG_KEYS` | `y` / `y` | `y` / `y` |
| `CONFIG_TMPFS` / `CONFIG_MEMFD_CREATE` | `y` / `y` | `y` / `y` |
| `CONFIG_KALLSYMS_ALL` / `CONFIG_RANDOMIZE_BASE` | `y` / `y` | `y` / `y` |
| `CONFIG_SECURITY_SELINUX_DEVELOP` | `y` | `y` |
| `CONFIG_STATIC_USERMODEHELPER_PATH` | `""` | `""` |

The 4.19 kernels lack io_uring, CFI, `SLUB_CPU_PARTIAL`, init-on-alloc and userfaultfd.
The number of online CPUs is 8 on both Quest 2 and Quest Pro (8 `cpu@` nodes in the boot
DTB); this matters for the 4.19 SLUB order calculation below.

### SELinux policy (loaded ODM precompiled policy)

The ODM images contain `etc/selinux/precompiled_sepolicy`. Checking with `sesearch`:

```
Quest 2:
allow shell shell:unix_stream_socket { accept append bind connect connectto create
    getattr getopt ioctl listen lock map read setattr setopt shutdown write };
allow shell shell:perf_event { open read write };

Quest Pro:
allow shell shell:unix_stream_socket { accept append bind connect connectto create
    getattr getopt ioctl listen lock map read setattr setopt shutdown write };
allow shell shell:perf_event { open read write };
```

Both policies omit `shell self:packet_socket` and key creation/write permissions. That rules
out AF_PACKET and `add_key` as unprivileged reclaim options and confirms that the AF_UNIX
stream reclaim and `perf_event_open` used by the chain are allowed by the shell domain. The
same checks on the Quest 3 live policy show the same `unix_stream_socket` and `perf_event`
permissions.

## Stage-by-stage findings

| Chain stage | Quest 3S (5.10) | Quest 2 / Quest Pro (4.19) |
|---|---|---|
| Boot/kernel extraction, kallsyms, embedded BTF | PASS | PASS |
| KASLR leak via malformed `process_preds` filter | PASS (`x28`) | PASS (`x22`) |
| Lockless timestamp race clearing `SOCK_RCU_FREE` | PASS | PASS |
| Fake-sock `sk_data_ready` call path | PASS (CFI-valid stub, index 62) | PASS (direct call, no CFI) |
| `udp_lib_unhash` two hlist writes | PASS | PASS |
| perf cred allocation leak | PASS | PASS (`kmem_alloc` raw layout identical) |
| SELinux permissive → root → policy reload | PASS (static; same layout as Quest 3) | PASS (static; 4.19 layout supported) |
| Order-3 page reclaim | PASS (AF_UNIX default; io_uring override) | PASS (AF_UNIX stream page-frag, implemented) |
| SLUB grooming | PASS (5.10 CPU partial) | PASS (4.19 node partial, no CPU partial needed) |
| Magisk post-ex | unchanged user-space path | unchanged user-space path |
| **Overall** | **Static PASS** | **Static PASS / implemented; hardware pending** |

### Quest 3S (5.10.252)

Struct layouts are identical to Quest 3 for every field the exploit uses:
`cred` 168 bytes (alloc 192), `cap_permitted=0x30`, `cap_effective=0x38`;
`sock_common` 136; `sock` 840 (`sk_receive_queue=0xd0`, `sk_rmem_alloc=0xe8`,
`sk_forward_alloc=0x100`, `sk_rcvbuf=0x10c`, `sk_filter=0x110`,
`sk_data_ready=0x2b8`, `sk_reuseport_cb=0x2e0`); `inet_sock.cmsg_flags=0x356`;
`udp_sock` 1216; `selinux_state` 136 (`enforcing=0`, `initialized=2`).

Symbol offsets relative to `_text=0xffffffc008000000`:

| Symbol | Offset |
|---|---|
| `_ctype` | `0x1edf178` |
| `sk_data_ready_target` (`udp_lib_unhash.cfi_jt`) | `0x143fa88` |
| `udp_lib_unhash` | `0x10a95c4` |
| `udp_prot` | `0x2837378` |
| `init_net` | `0x283e600` |
| `selinux_state` | `0x29431d8` |
| `modprobe_path` | `0x2708790` |
| `prepare_creds` / `kmem_cache_alloc` | `0x20b1ac` / `0x4b87b8` |
| `prepare_creds` allocation callsite | `0x20b1d0` |
| `kptr_restrict` | `0x26ea83c` |
| pointer addends (cap / init) | `0x3f` / `0x71` |

Instruction evidence (pre-KASLR):

- `sock_gettstamp` at `0xffffffc008ee9d58`: `0xffffffc008ee9d94 ldr x8,[x22,#0x60]`,
  `...9da0 orr x10,x8,#0x80`, `...9da8 str x10,[x22,#0x60]`; no socket lock calls.
- `udp_lib_get_port` at `0xffffffc0090a9b9c`: `...9d44 ldr x8,[x19,#0x60]`,
  `...9d48 orr x9,x8,#0x800000`, `...9d50 str x9,[x19,#0x60]` (`SOCK_RCU_FREE` bit 23).
- `process_preds` at `0xffffffc008356d20` loads `_ctype` into **x28**
  (`...6d50 adrp x28, 0xffffffc009edf000`; `...6d84 add x28,x28,#0x178`) and reaches
  `WARN_ON` at `0xffffffc0083573e8` (`brk #0x800`). Target JSON: `kaslr_leak_register=x28`.
- `__udp_enqueue_schedule_skb` at `0xffffffc0090ac3f8`:
  `0xffffffc0090ac684 ldr x21,[x19,#0x2b8]`; CFI table base `0xffffffc00943f898`,
  count `100`; `udp_lib_unhash.cfi_jt=0xffffffc00943fa88` is entry **62** and passes
  the range check before `0xffffffc0090ac6a4 blr x21`.
- `udp_lib_unhash` at `0xffffffc0090a95c4` uses hlist offsets `0x68/0x70`, then
  `0x18/0x20`; the same two-write primitive as Quest 3.
- `CONFIG_IO_URING=y`; `__arm64_sys_io_uring_setup` at `0xffffffc00880d350`. This is now
  the optional `--reclaim io_uring` path; AF_UNIX is the default.
  `udp_sock` is 1216 bytes, `SLUB_CPU_PARTIAL=y`, no slab merging, init-on-alloc on — the
  same heap inputs as the hardware-validated Quest 3 chain.

**Quest 3S static verdict: PASS.** It should run the same chain with
`targets/q3s_4183210031400610.json`; hardware validation remains. Runtime-only unknowns:
`perf_event_paranoid`, SELinux shell policy, actual slab order, io_uring/slab behavior and
race timing. The kernel release/config match Quest 3.

### Quest 2 / Quest Pro (4.19.325)

Structs (both models): `cred` 168/192 (`cap_permitted=0x30`, `cap_effective=0x38`);
`sock_common` 136; `sock` 800 (`sk_receive_queue=0xc8`, `sk_rmem_alloc=0xe0`,
`sk_forward_alloc=0xf8`, `sk_rcvbuf=0x104`, `sk_filter=0x108`,
`sk_data_ready=0x2a0`, `sk_reuseport_cb=0x2c8`); `sk_buff_head` `prev=0x8`, `lock=0x14`;
`inet_sock.cmsg_flags=0x32e`; `udp_sock` 1152; `selinux_state` 32 bytes:

```
disabled=0  enforcing=1  checkreqprot=2  initialized=3  policycap=4
android_netlink_route=0xa  android_netlink_getneigh=0xb  avc=0x10  ss=0x18
```

Symbol offsets from `_text=0xffffff8008080000`:

| Symbol | Quest 2 | Quest Pro |
|---|---|---|
| `udp_lib_unhash` = `sk_data_ready_target` (direct) | `0xdb64ec` | `0xdba6b0` |
| `_ctype` | `0x10de048` | `0x10de1c8` |
| `udp_prot` | `0x1c976d0` | `0x1c94b10` |
| `init_net` | `0x1c8e180` | `0x1c8b5c0` |
| `selinux_state` | `0x1d37ff8` | `0x1d34ff8` |
| `modprobe_path` | `0x1b5aa58` | `0x1b5aa58` |
| `prepare_creds` | `0x6b1c0` | `0x6b1c0` |
| `kmem_cache_alloc` | `0x215e48` | `0x215e48` |
| `prepare_creds` allocation callsite | `0x6b1f0` | `0x6b1f0` |
| `kptr_restrict` | `0x1b4ae30` | `0x1b4ae30` |
| pointer addends (cap / init) | `0x77` / `0xa9` | `0x77` / `0xa9` |

Instruction evidence (pre-KASLR):

- **No CFI.** `__cfi_slowpath` and `udp_lib_unhash.cfi_jt` are absent; LTO is off.
  `__udp_enqueue_schedule_skb` loads `sk_data_ready` at `[x19,#0x2a0]` and does a plain
  `blr`: Quest 2 `0xffffff8008e35354` / `...3535c`, Quest Pro `0xffffff8008e39518` /
  `...39520`. The gather tool records the direct `udp_lib_unhash` as
  `sk_data_ready_target`.
- **Vulnerable timestamp path.** Quest 2 `sock_get_timestampns` at
  `0xffffff8008d429ac`: `0xffffff8008d429d0 ldr x8,[x0,#0x60]`, `...9dc orr x10,x8,#0x80`,
  `...9e4 str x10,[x20,#0x60]`, no socket locking. Quest Pro at `0xffffff8008d46b70`
  with the same sequence at `...b94`, `...ba0`, `...ba8`. `inet_ioctl` calls it directly
  at Quest 2 `0xffffff8008e42e28` and Quest Pro `0xffffff8008e46fec`.
- **Race counterpart.** Quest 2 `udp_lib_get_port` RMW at `0xffffff8008e33170` / `...3178`
  (`orr x8,x8,#0x1000000`) / `...317c`; Quest Pro at `0xffffff8008e37334` / `...733c` /
  `...7340`. `SOCK_RCU_FREE` is bit 24. The stale `sock_get_timestampns` store clears the
  bit `bind()` set, so the same race applies.
- **KASLR leak.** Quest 2 and Quest Pro `process_preds` at `0xffffff80081da6ac` load
  `_ctype` into **x22** (`0xffffff80081da6e0 adrp x22,...`; Quest 2 `...a714 add
  x22,x22,#0x48`, Quest Pro `...a714 add x22,x22,#0x1c8`) and reach the third-pass WARN
  at `0xffffff80081db6e4` (`brk #0x800` after `printk`). The only restore is the normal
  return epilogue at `0xffffff80081db3b4`, which the WARN path does not pass through.
  Target JSON: `kaslr_leak_register=x22`.
- **Fake-sock write path.** `udp_lib_unhash` uses sock offsets `0x68/0x70` then
  `0x18/0x20`, refcount at `0x80`, `sk_reuseport_cb` at `0x2c8`; all present in BTF and
  the fake slot.
- **Cred leak.** `cred` is 168 bytes and allocates 192; `prepare_creds` calls
  `kmem_cache_alloc` with return address `_text+0x6b1f0` (Quest 2
  `0xffffff80080eb1ec`/`...1f0`). The `kmem:kmem_cache_alloc` trace event uses the
  same `kmem_alloc` event class on 4.19 and 5.10 (`call_site`, `ptr`, `bytes_req`,
  `bytes_alloc` at raw offsets 8/16/24/32), so Macaron's raw-sample parser is compatible.
- **SELinux cleanup.** `security_load_policy` and `security_load_policycaps` are present
  (Quest 2/Pro `0xffffff80084a2c88` / `0xffffff80084a3388`), and the loader accepts the
  32-byte `selinux_state` layout for the two-write permissive/initialized transition.

#### 4.19 order-3 reclaim: AF_UNIX SOCK_STREAM page fragment

io_uring is absent, so the 5.10 SQE reclaim cannot be used. The implemented replacement uses
the 4.19 `unix_stream_sendmsg` page-fragment path (the exact source trees confirm it):

1. Create a connected `AF_UNIX` `SOCK_STREAM` socketpair. The shell domain is explicitly
   allowed to `create`, `bind`, `connect`, `read`, and `write` `shell shell:unix_stream_socket`
   in the loaded Quest 2/Pro `odm` policy.
2. `send()` exactly **32768** bytes. In both the Quest 2 (`0xffffff8008e8aaa0`) and Quest
   Pro (`0xffffff8008e8ec64`) compiled `unix_stream_sendmsg`:
   - `0xec0` (3776) = `SKB_MAX_HEAD(0)` (`4096 - SKB_DATA_ALIGN(sizeof(struct skb_shared_info))`,
     with `sizeof(skb_shared_info)=320` in BTF).
   - `0x8ec0` (36544) = `SKB_MAX_HEAD(0) + UNIX_SKB_FRAGS_SZ` (32768).
   - `mov w5, #3` is passed as `max_page_order` to `sock_alloc_send_pskb`.
   The code computes, for `size=32768`:
   `data_len = PAGE_ALIGN(32768 - 3776) = PAGE_ALIGN(28992) = 32768` and
   `header_len = 32768 - 32768 = 0`.
3. `alloc_skb_with_frags(header_len=0, data_len=32768, max_page_order=3)` first allocates an
   `alloc_skb(0)` head (only an order-0/512-byte `skb_shared_info` buffer and skbuff head),
   then for `npages=8` allocates `alloc_pages(..., order=3)`. The 32 KB page block is a
   single order-3 allocation; the skb holds it as a page fragment.
4. `skb_copy_datagram_from_iter` copies the user buffer into the fragment at offset 0 (the
   linear header is zero). The 32 KB fake page is therefore the exact order-3 block content,
   with the 1152-byte fake-sock slot repeated at page base. The skb stays queued on the
   second socket until the closer's receiver is drained.
5. After the victim UDP socket is closed, the closer thread sends 8 such 32 KB stream
   messages to pre-created socketpairs. The order-3 page allocation is the first large
   allocation after the victim slab page is freed to buddy. The mappings are not needed;
   the skb's page fragment is the fake page.
6. Cleanup drains each receiver with `recv()` (freeing the skb and its order-3 page) after
   the RX callback; the receiver buffers are 1 MB and each pair holds one 32 KB message.

Source evidence in the exact Quest 2 tree (`c35c802de4`) and Quest Pro tree
(`b4c660461e`): `net/unix/af_unix.c` `unix_stream_sendmsg` and `UNIX_SKB_FRAGS_SZ`;
`net/core/skbuff.c` `alloc_skb_with_frags`/`__alloc_skb`; `include/linux/skbuff.h`
`SKB_MAX_HEAD`/`MAX_SKB_FRAGS`. Q2/QPro BTF gives `sizeof(struct skb_shared_info)=320`.
The same compiled logic is present in the Quest 3 5.10 kernel; a forced
`--reclaim af_unix` run on Quest 3 rooted successfully (logs below), validating the user
data placement and cleanup path independent of the 4.19 SLUB details.

#### 4.19 SLUB grooming

- `CONFIG_SLUB_CPU_PARTIAL=n`: `__slab_free` has no per-CPU partial path. A full slab
  (`prior=NULL`) that loses its first object is put on the node partial list; when its
  last object is freed, `if (!new.inuse && n->nr_partial >= s->min_partial)` discards it
  with `discard_slab()` → order-3 page back to buddy.
- `udp_sock` `size=1152` and 8 CPUs: `calculate_order` uses
  `min_objects=4*(fls(nr_cpu_ids)+1)=20`; an order-2 slab holds 14 objects, an order-3
  slab holds 28, so the chosen order is 3. `min_partial = ilog2(1152)/2 = 5`.
- The existing 512-socket pool creates ~18 order-3 UDP slabs. Closing all socket except the
  victim leaves the victim's slab partial while the node partial count is ≥5; the closer
  thread then closes the victim and the empty slab is discarded to buddy. This argument does
  not depend on `SLUB_CPU_PARTIAL`; the 5.10-specific per-CPU partial flush is unnecessary
  on 4.19. `CONFIG_INIT_ON_ALLOC` is off, which is harmless because the AF_UNIX send copies
  the full fake page after allocation.
- `CONFIG_SLAB_MERGE_DEFAULT=y` may merge the UDP cache with another same-size cache, but
  the slab order, object size and page-free path are unchanged.

#### Why not alternative 4.19 primitives

- `AF_PACKET` `PACKET_RX_RING` would also provide order-3 user-mappable pages, but creating
  a packet socket needs `CAP_NET_RAW`, which the shell lacks; the loaded Quest 2/Pro ODM
  policy also has no `shell self:packet_socket` rule.
- `add_key` user payloads could allocate order-3 kernel objects, but the loaded Quest 2/Pro
  shell policy has no key creation/write permission (same as Quest 3).
- SysV IPC, POSIX mqueue, user namespaces and userfaultfd are all disabled in these kernels.
- Order-0 page sprays would require retuning and have no deterministic 32 KB user-controlled
  replacement. The AF_UNIX stream fragment is the only unprivileged, persistent, order-3,
  user-filled path identified in these kernels.

## Target tooling and runtime changes

### Target JSON schema

- `kernel.features.af_unix_stream` (true on all four boot images) advertises the 4.19
  AF_UNIX order-3 reclaim. `macaron` selects it as the default.
- `kernel.kaslr_leak_register` (`x28` on 5.10, `x22` on 4.19) and
  `kernel.kaslr_alignment` (`0x200000`).
- `kernel.symbols.sk_data_ready_target` is the CFI stub or direct `udp_lib_unhash`;
  `kernel.symbols.udp_lib_unhash` is also recorded.
- BTF-driven `selinux_state` fields; the 4.19 32-byte layout is accepted.
- `--reclaim auto|io_uring|af_unix` can force a reclaim mode. Auto prefers AF_UNIX and falls
  back to io_uring only if AF_UNIX is unavailable.
- An explicit target with a non-matching `device.build_incremental` is refused; directory
  auto-selection remains by `ro.build.version.incremental`.
- Target JSONs are still external runtime files and **not embedded**.

## Quest 3 runtime regression

The table below was recorded with the pre-Phase-3 binary (`macaron`, SHA-256
`50a43a4e37ca9ece04a13658f0cf4ce3eea7968659ce76f6526722ef07a3748a`). After adding the
4.19-only Phase 3, the current release binary (SHA-256
`d548f2574db321cdeab9f50ee2ff2c62bc37769f428e6a289e9add15428d4417`) was regression-tested
on Quest 3: `docs/validation/q3_final_capraise_regression.log` shows `cap_bset_raise=0`,
Phase 1 at attempt 912 (3.71 s), root at attempt 1767 (7.18 s), AF_UNIX default, proof OK,
and SELinux restored with exact policy caps.

| Log | Command | Result |
|---|---|---|
| `docs/validation/macaron_default_afunix_q3.log` | `macaron -t .../q3_53145330044500520.json -a 20000` | auto selected AF_UNIX; Phase 1 attempt 390 (1.60 s); root attempt 743 (3.05 s); cleanup exact; proof `uid=0 euid=0 -- CVE-2026-98276 Macaron` |
| `docs/validation/macaron_io_uring_override_q3.log` | `macaron -t .../q3_...json --reclaim io_uring -a 20000` | io_uring override; Phase 1 attempt 29 (0.12 s); root attempt 90 (0.38 s); cleanup exact |
| `docs/validation/macaron_magisk_afunix_q3.log` | `macaron -t /data/local/tmp/targets -M -a 20000` | auto selected AF_UNIX; Phase 1 attempt 1029 (4.13 s); root attempt 1165 (4.68 s); fresh Magisk startup; `su` uid 0 under Enforcing; clean after reboot |
| `docs/validation/macaron_default_q3.log` | pre-switch `macaron`; `-t .../q3_...json -a 20000` | auto was io_uring; Phase 1 attempt 409 (1.68 s); root attempt 620 (2.54 s); cleanup exact |
| `docs/validation/macaron_afunix_q3.log` | pre-switch `macaron`; `--reclaim af_unix -a 20000` | Phase 1 attempt 357 (1.44 s); root attempt 846 (3.43 s); cleanup exact |
| `docs/validation/macaron_dir_4targets_q3.log` | pre-switch `macaron`; `-t /data/local/tmp/targets -a 20000` | all four JSONs present; auto-selected Quest 3; root attempt 212 (0.87 s) |
| `docs/validation/macaron_magisk_q3.log` | pre-switch `macaron`; `-t /data/local/tmp/targets -M -a 20000` | fresh Magisk startup; `su` uid 0 under Enforcing; clean after reboot |

The wrong-build guard was tested by passing the Quest 2 target on the Quest 3: it printed
`[-] target build 52371960030000150 != device build 53145330044500520; refusing to run...`
and exited before any exploit action. The Quest 3S target was not run on the Quest 3.

### Reclaim benchmark

A direct comparison of the two reclaim paths on Quest 3 is in
[`RECLAIM_BENCHMARK.md`](RECLAIM_BENCHMARK.md): 19 runs per mode. AF_UNIX was faster in this
sample (median Phase-1 311 vs 668 attempts; median root time 3.87 s vs 4.72 s) and completed
19/19 runs cleanly; io_uring completed 17/19 with two device reboots (one during Phase 1 and
one during Phase 2). The reboot-count difference is not statistically conclusive at this
sample size, but both observed reboots were on the io_uring path. For Quest 2/Pro the AF_UNIX
path is the only reclaim path, so its clean 19/19 Quest 3 run is encouraging but does not
replace a 4.19 hardware test. After this benchmark the automatic default was switched to
AF_UNIX for all targets.

Historical logs from before the rename retain `q3lpe` / `finalN` names; those are the same
Macaron chain at earlier revisions.

## Confidence assessment

- **Quest 3S: high static confidence.** It shares the Quest 3 kernel release and relevant
  config, and all layouts/symbols/reclaim inputs match. The remaining unknowns are runtime
  (`perf_event_paranoid`, shell policy, race timing); they are likely to match Quest 3 but
  still need a hardware run.
- **Quest 3 build `52433670048800520`: hardware-validated.** The target from the remote
  target pack completed default mode and `-M` on a bootloader-unlocked test unit starting
  from the same unprivileged shell/Enforcing state; it uses the existing 5.10 chain and
  skips Phase 3 because that unit had a full bounding set.
- **Quest 3 build `53145330044500520` locked-retail: hardware-validated.** A factory-reset,
  bootloader-relocked unit with shell `CapBnd=0xc0` reached root via the existing 5.10
  chain, used the runtime-gated Phase 3 to raise `cap_bset`, and completed the full Magisk
  flow (`su` uid 0 under Enforcing) without a reboot.
- **Quest 2 build `52322490019800150`: hardware-validated.** The follow-up runs confirmed
  the race, AF_UNIX order-3 reclaim, cred leak, 4.19 SELinux layout, policy reload, the
  Phase 3 capability raise and the complete Magisk flow on hardware. The main tuning lesson
  was that the Quest 3 timer did not transfer; the target needs `timer_ns=8000` and a spin
  window around 6.0-6.3 us, with a higher attempt budget because the shell/big-core state
  varies.
- **Quest 2 build `52371960030000150` / Quest Pro: statically complete, hardware validation
  pending.** No kernel-side primitive is known to be missing: the vulnerable race, direct
  `udp_lib_unhash`, x22 KASLR leak, cred leak, 4.19 SELinux layout, AF_UNIX order-3 reclaim,
  SLUB order/free path and shell policy are all accounted for. The main residual risks are
  runtime: the timerfd/spin tuning now known for the validated Quest 2 build may need
  adjustment on these exact images; `perf_event_paranoid` is not in the boot image; and
  the AF_UNIX reclaim has not been run on these exact builds. Treat them as ready for
  hardware validation rather than known working.
- The 4.19 ODM policies and compiled `unix_stream_sendmsg` path remove the biggest
  permission/allocator uncertainties. The AF_UNIX path is now validated on Quest 2 build
  `52322490019800150` as well as Quest 3, confirming the 4.19 buddy/SLUB reuse timing for
  that build; the other 4.19 builds still need their own hardware test.

## Residual unknowns

- **Quest 2 build `52371960030000150` / Quest Pro end-to-end:** implemented and statically
  verified, but no hardware was available for these exact builds. Quest 2 build
  `52322490019800150` is hardware-validated (see [VALIDATION.md](VALIDATION.md)). Remaining
  runtime values not present in the boot image include `perf_event_paranoid`, actual SLUB
  behavior under exploit timing, race timing/tuning, and the live SELinux state.
- **Quest 3S:** same kernel/config as Quest 3; runtime `perf_event_paranoid`, shell policy,
  slab order and race timing remain to be confirmed on hardware.
- **4.19 KASLR leak:** `x22=_ctype` at the `process_preds` WARN is confirmed on Quest 2
  build `52322490019800150` (the final run leaked `x22` and computed the aligned base);
  the other 4.19 builds still need their own hardware confirmation.
- **AF_UNIX reclaim timing:** validated on Quest 3 and on Quest 2 build `52322490019800150`
  (including a diagnostic readback of modified fake pages); the other 4.19 builds remain
  a hardware test.
- **Q2 capability raise:** the validated Quest 2 shell has `CapBnd=0xc0` and locked
  `SECURE_NOROOT`; Phase 3 (`cap_bset_raise`) is what makes the exec'd root child retain
  `CAP_DAC_OVERRIDE`/`CAP_SYS_ADMIN` and enables `-M` (hardware-validated on build
  `52322490019800150`). The two 4.19 pointer-mask sources depend on runtime KASLR/slab
  address bits; the Q2 hardware run validated the current selector, and a boot that cannot
  supply every critical bit after 64 cred candidates still proceeds with its best union
  (and reports the missing caps). The other 4.19 builds have not yet been run.
- The chain assumes `perf_event_paranoid` permits the initial tracepoint open and, after
  SELinux is permissive, `exclude_kernel=0` for the cred leak. The loaded policies allow
  `shell shell:perf_event { open read write }`, but the sysctl value is runtime state.

## Reproduce

```bash
# regenerate all target JSONs (from repo root)
python3 tools/gather_target.py --boot /mnt/c/QuestLPE/q3_target_firmware/payload_bin_dumped/boot.img \
  --build 53145330044500520 --name q3_53145330044500520 --model "Quest 3" --codename eureka \
  --security-patch 2026-10-09 --out targets
python3 tools/gather_target.py --boot /mnt/c/QuestLPE/other_firmwares/q3s_4183210031400610_boot.img \
  --build 4183210031400610 --name q3s_4183210031400610 --model "Quest 3S" --codename panther --out targets
python3 tools/gather_target.py --boot /mnt/c/QuestLPE/other_firmwares/q2_52371960030000150_boot.img \
  --build 52371960030000150 --name q2_52371960030000150 --model "Quest 2" --codename hollywood --out targets
python3 tools/gather_target.py --boot /mnt/c/QuestLPE/other_firmwares/QPro_51583910030000340_boot.img \
  --build 51583910030000340 --name QPro_51583910030000340 --model "Quest Pro" --codename seacliff --out targets
```

On Quest 3 (validated):

```bash
adb push macaron /data/local/tmp/macaron
adb shell chmod 755 /data/local/tmp/macaron
adb shell mkdir -p /data/local/tmp/targets
adb push targets/*.json /data/local/tmp/targets/
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_53145330044500520.json
```

On Quest 2 or Quest Pro, use the matching target (or the targets directory). Auto-selection
uses `io_uring=false` + `af_unix_stream=true` and therefore runs the AF_UNIX order-3 reclaim:

```bash
adb push macaron /data/local/tmp/macaron
adb shell chmod 755 /data/local/tmp/macaron
adb shell mkdir -p /data/local/tmp/targets
adb push targets/q2_52371960030000150.json targets/QPro_51583910030000340.json /data/local/tmp/targets/
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets   # auto-select by device build
```

To exercise the 4.19 reclaim on a Quest 3 for validation without a 4.19 device:

```bash
adb shell /data/local/tmp/macaron -t /data/local/tmp/targets/q3_53145330044500520.json --reclaim af_unix
```
