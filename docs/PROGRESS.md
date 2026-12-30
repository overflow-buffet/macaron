# Macaron (CVE-2026-98276) — Engineering Checkpoint

> **FINAL STATUS (2026-12-30): WORKING — with SELinux cleanup, Magisk post-ex, embedded
> target JSONs (runtime `-t` override), timing-cache/staged fallback, verbose/file logging
> and a boot-image gather tool.**
>
> The exploit is complete and validated from a clean, unprivileged boot (`adb shell` uid
> 2000, `u:r:shell:s0`, SELinux Enforcing, no `adb root`/`-k`/`-u`/kprobes). Final chain:
> perf-based KASLR leak → same-CPU timerfd race clearing `SOCK_RCU_FREE` → UDP UAF + RX park
> + io_uring SQE order-3 reclaim (or the AF_UNIX stream page-frag reclaim on 4.19) →
> CFI-valid `udp_lib_unhash` hlist writes → Phase 1 makes
> `selinux_state` permissive **while keeping `initialized=1`** → perf `kmem_cache_alloc`
> cred leak → Phase 2 writes controllable cap masks into `cred->cap_effective` and
> `cred->cap_permitted` → `setgid(0)`/`setuid(0)` → root shell child.
>
> Post-ex: the default path reloads the live SELinux policy through the normal
> SID-preserving path (restoring `policycap[]` / `android_netlink_*` exactly) and runs
> `setenforce 1`, leaving the kernel fully restored with no reboot. `-M` / `--magisk` first
> starts fuguquest-style Singularity Magisk on tmpfs (no boot patch), installs/retries the
> manager, grants MagiskSU to uid 2000/0, and restores enforcing; `su` then works under
> Enforcing. `-R` reboots via SysRq.
>
> Target offsets/struct layouts live in `targets/*.json`. Release builds embed every target
> JSON and auto-select by `ro.build.version.incremental`; `-t <target.json|targets-dir>` is an
> optional runtime override, so a new firmware needs a rebuild (or `-t` at runtime).
> `tools/gather_target.py` creates a target JSON from a boot image (extracts kernel, embedded
> BTF, symbols via vmlinux-to-elf, structs via pahole, prepare_creds allocation callsite via
> objdump). The tool also detects the per-kernel KASLR-leak register, CFI vs. direct
> `udp_lib_unhash` `sk_data_ready` target, CFI/io_uring/AF_UNIX-stream feature flags and
> BTF-driven `selinux_state` fields.
>
> Timing: an adaptive planner concentrates 5.10 attempts on the low spin band that measured
> units win in (first seven baseline values), while generic 4.19 targets probe the family
> long-timer window and a wide short-timer window early before falling back through the full
> timer/spin ladder. `--tune` forces a fresh sweep. The cache stores the full winning stage
> band plus the measured winning spin; broad cached profiles (`wide-spin`/`long-timer`) are
> applied directly instead of re-walking a narrow baseline. Phase 2 starts with a focus band
> and falls back to the winning stage band after a bounded focus tail. Startup uses explicit
> worker readiness and fast KASLR polling; contiguous filler sockets are closed with
> `close_range()` when available. `-v` provides detailed startup/stage/attempt diagnostics;
> `--auto-log` or `--log FILE` tees all output, including root-shell/Magisk output, to a file.
> See README and `docs/VALIDATION.md` section 7.
>
> **Other models (2026-12-28):** latest OTA boot images for Quest 3S, Quest 2 and Quest Pro
> were statically verified and their target JSONs are included. Quest 3S matches Quest 3's
> 5.10 kernel/config. Quest 2 and Quest Pro are 4.19 kernels with the
> vulnerable race, no-CFI direct `udp_lib_unhash`, x22 KASLR leak and 4.19 `selinux_state`
> layout; because io_uring is absent, Macaron implements an AF_UNIX SOCK_STREAM 32 KB
> order-3 page-fragment reclaim (with 4.19 node-partial SLUB grooming). The AF_UNIX path
> was validated on Quest 3 (19/19 clean benchmark runs; io_uring had two device reboots in
> 19 runs), so **AF_UNIX is now the automatic default on every target** and io_uring remains
> available via `--reclaim io_uring`. Quest 3S and the other 4.19 builds remain pending;
> Quest 2 build `52322490019800150` was validated later (see the update below). See
> `docs/STATIC_VERIFICATION.md` and `docs/RECLAIM_BENCHMARK.md`.
>
> Final validation logs and details are in `docs/VALIDATION.md` / `docs/validation/` and
> the authoritative design/usage/offsets/caveats are in `README.md`. Delivered binary:
> `macaron` (SHA-256 in `SHA256SUMS`). Historical sections below retain the pre-rename
> `q3lpe` name.
>
> **Quest 2 hardware update (2026-12-29):** Quest 2 build `52322490019800150` was rooted
> on a real `hollywood` unit. The 4.19 kernel needed `timer_ns=8000` and a spin window
> around 6.0-6.3 us; the inherited Quest 3 2 us timer missed. Final default run: Phase 1
> at attempt 2763 (spin 6125 ns), ROOT at attempt 10420 (111.04 s), SELinux restored.
> A diagnostic benign-hlist probe confirmed real UAF callbacks at spin 6200 ns, and an
> earlier tuned run rooted at attempt 6732. The big-core cap varied from 1.4784 to
> 1.3824 GHz, so the target sweeps 6000-6300 ns with `max_attempts=60000`. The Q2 shell
> also has `CapBnd=0xc0` and locked `securebits=0x2f` (`SECURE_NOROOT`). A pre-Phase-3
> `-M` run failed because the root child lost capabilities on exec. The 4.19-only Phase 3
> (`kernel.features.cap_bset_raise`) re-leaks the root cred, performs a second UAF hit to
> raise `cap_bset`, and writes an aligned pointer at `securebits` (clearing `SECURE_NOROOT`
> and filling the low half of `cap_inheritable`). The final release `-M` run succeeded:
> Phase 1 attempt 120, ROOT 1519, `cap_bset` raised 1993 (20.05 s), Magisk policy load and
> `magiskd` confirmed, manager installed, MagiskSU granted, SELinux Enforcing restored, and
> `su` returned uid 0 in `u:r:magisk:s0`. Logs:
> `docs/validation/q2_52322490019800150_magisk_capraise.log` (plus the earlier failure log
> `q2_52322490019800150_magisk_fail.log` and tuning logs); details in
> `docs/VALIDATION.md`. Quest 3S, Quest 2 build `52371960030000150` and Quest Pro remain
> pending (the latter two have `cap_bset_raise` enabled in their targets).
>
> **Quest 3 build `52433670048800520` hardware update (2026-12-29):** A second,
> bootloader-unlocked Quest 3 (`eureka`, serial `2G0YC5ZG4F069M`, kernel
> `5.10.246-gd018cc32fc4f`) was tested from uid 2000 / Enforcing with the normal full
> `CapBnd`, using the target from the remote Quest 3 / 3S / XSE pack. Default mode:
> Phase 1 attempt 222 (0.80 s), ROOT attempt 681 (2.43 s), SELinux restored. `-M`:
> Phase 1 attempt 498 (1.76 s), ROOT attempt 1071 (3.80 s), Magisk policy load confirmed,
> `magiskd` up, manager installed, MagiskSU granted to uid 2000/0, SELinux Enforcing
> restored, and `su` returned uid 0 in `u:r:magisk:s0`. Logs:
> `docs/validation/q3_52433670048800520_default.log` and
> `q3_52433670048800520_magisk.log`; details in `docs/VALIDATION.md`.
>
> **Older OTA gather support (2026-12-30):** `tools/gather_target.py` now generates
> target JSONs for older OTA images with `CONFIG_KALLSYMS_ALL=n` and/or no embedded BTF.
> It infers the arm64 `_text` base by aligning `_stext` to the family link boundary, recovers
> missing data symbols from image signatures and function-reference anchors (including
> relocation-zeroed `struct proto` pointers, identified by the NUL-padded name and
> `obj_size`), and uses built-in required 4.19/5.10 struct layouts when BTF is absent.
> Image-specific `inet_sock.cmsg_flags` and `udp_sock.size` are read from
> `ip_cmsg_recv_offset` and `udp_prot.obj_size`, covering early differences (4.19.81:
> `cmsg_flags=0x2de`, `udp_sock=0x440`; 4.19.157: `0x32e`, `0x480`; 5.10.160: `0x356`,
> `0x4c0`). When `modprobe_path`'s low byte cannot hold the required 8-byte writes, the
> gatherer selects `uevent_helper[256]` as the write scratch and records that in provenance.
> New target JSONs cover Quest 2 `4.19.81` (earliest Quest 2 OTA) and `4.19.157`, Quest 3
> `5.10.160+`, Quest 3S `5.10.198-01553`, Quest Pro `4.19.81` (earliest public Quest Pro
> OTA), plus the two older Quest 3 targets. These early targets are gather/static-supported;
> exploit hardware validation on them remains pending. See `README.md` and
> `docs/STATIC_VERIFICATION.md`.
>
> The sections below are the chronological engineering log from earlier in development.
> The "Best current final-chain design", "Exact immediate next steps" and references to
> `analysis/`, `dev/` and `boot_unpack/` in them describe the development workspace, which
> was pruned after completion (those derived artifacts can be regenerated with the gather
> tool from the target boot image).

## Goal
Build and demonstrate a fully working local privilege-escalation exploit for the connected
Meta Quest 3 using CVE-2026-98276. Final exploit must run as the unprivileged `shell`
uid 2000 over ADB (not via `adb root`). Device is user-owned; kernel panics are allowed
during development.

## Device / target facts
- ADB serial: `2G0YC1ZF9S04S8`
- Product/model: Quest 3 (`eureka`), build incremental `53145330044500520`
- Android 14, SELinux Enforcing, bootloader unlocked.
- Kernel: `5.10.252-ge3ce31dc3774 #1 SMP PREEMPT Thu Dec 24 18:50:39 PST 2026 aarch64 Toybox`
- Kernel source WSL: `/home/henry/oculus-linux-kernel`, HEAD `68d9bc7a4`, build
  `5314533.4450.520`.
- Raw target image: `C:\QuestLPE\cve-2026-98276_exploit\boot_unpack\boot\kernel`
  (unpacked from `q3_target_firmware/payload_bin_dumped/boot.img`; raw arm64 Image).
- Converted ELF with symbols: `analysis/target_vmlinux.elf` (vmlinux-to-elf).
- Target BTF: `analysis/target_vmlinux.btf`; target config: `analysis/target_config.txt`;
  live kallsyms snapshot: `analysis/target_kallsyms.txt`.
- Link-time kernel base (`_text` static): `0xffffffc008000000`.
- Last observed live KASLR `_text`: `0xffffffdb72400000` (fresh boot may change it).

## Confirmed vulnerability behavior
Upstream patch: "net: lock the socket in sock_gettstamp()" (fixed in 5.10.271; target is
5.10.252, vulnerable). `sock_gettstamp()` calls `sock_enable_timestamp()` without the socket
lock. Racing `SIOCGSTAMPNS` (ioctl) with `bind()` on a fresh UDP socket can lose the
`SOCK_RCU_FREE` bit (bit 23, `0x800000`) because both do non-atomic read-modify-write on
`sk->sk_flags`.

Target disassembly:
- `sock_gettstamp` static `0xffffffc008ef097c` (offset `0xef097c`):
  - `+0x3c` `ldr x8, [x22,#0x60]` (load sk_flags)
  - `+0x40` `tbnz w8,#7,...`; `+0x44` `ldrh w9,[x22,#0x10]`; `+0x48` `orr x10,x8,#0x80`;
    `+0x4c` `cmp w9,#2`; `+0x50` `str x10,[x22,#0x60]` (store old flags | SOCK_TIMESTAMP)
- `udp_lib_get_port` static `0xffffffc0090b07c0` (offset `0x10b07c0`):
  - flag RMW around `+0x1a8`: `ldr x8,[x19,#0x60]`, `orr x9,x8,#0x800000`, ..., `str x9,[x19,#0x60]`
- Normal bound+sock timestamped flags at `inet_release`: `0x800180`.
- Race win (SOCK_RCU_FREE lost): `0x180` (bit 23 clear, bit 7 set).

## KASLR leak (works unprivileged as shell)
`kaslr_leak_example.txt` is implemented as a malformed perf tracepoint filter:
1. Read tracepoint event ID from `/sys/kernel/tracing/events/sched/sched_switch/id` (56).
2. `perf_event_open` type `PERF_TYPE_TRACEPOINT`, config=id, pid=0, cpu=-1,
   **exclude_kernel=1, exclude_hv=1**. Without exclude_kernel/hv, shell gets EACCES
   (`perf_event:kernel` SELinux check).
3. Build filter string with 255 compact predicates (no spaces):
   `common_pid==1||common_pid==1||...` repeated 255 times, then trailing `&&`.
   Length = 3825, under the 4096-byte filter limit. This makes `prog_stack` a 4112-byte
   `kcalloc` -> kmalloc-8192.
4. `ioctl(perf_fd, PERF_EVENT_IOC_SET_FILTER, filter)` triggers:
   `WARNING: CPU: ... at kernel/trace/trace_events_filter.c:573 process_preds+0x6c8/0x6d0`
5. Read kernel log as shell via `logcat -b kernel`. In the WARN register dump:
   - **`x28` = `_ctype` address**. Offset `_ctype = 0x1ee1d38`.
     KASLR base = `x28 - 0x1ee1d38`.
   - **`x21` (and `x22`) = `prog_stack` pointer** (kmalloc-8192 object).
   - Example capture: `x28=ffffffdb742e1d38`, `x21=x22=ffffff87b5454000`.
   - `panic_on_warn=0`; warning is safe and repeatable.
6. The malformed filter error path then `kfree()`s the known-address kmalloc-8192 object.
   This is the supplied hint's "clean, size-controlled kfree ... at a now-disclosed address".
   `analysis/` contains helper scripts plus an earlier successful capture in `kernel_after_warn.txt`.

## Confirmed race trigger (major progress)
Reference repo `C:\QuestLPE\references\mochi` (Quest 2, CVE-2026-98276) never landed its
cross-CPU race in ~42k attempts. We replaced it with a same-CPU preemption design and got
many real wins:

- Timestamp thread (main): nice 19, pinned to CPU 5.
- Binder thread: nice 0, pinned to CPU 5, blocks in `read(timerfd)`.
- Main arms a timerfd (`timerfd_create(CLOCK_MONOTONIC,0)`, relative `timerfd_settime`),
  optionally busy-spins, then calls `ioctl(fd, SIOCGSTAMPNS, &ts)` on a fresh unbound UDP fd.
- When the timer interrupt fires on CPU 5, binder wakes at higher CFS priority and preempts
  the timestamp thread between the `sk_flags` load and store. Binder calls `bind(fd, ...)`.
  Timestamp thread resumes and writes the stale word, clearing SOCK_RCU_FREE.
- An optional bouncer thread on CPU 4 repeatedly calls `setsockopt(fd, SOL_SOCKET,
  SO_REUSEADDR)` toggling values, which repeatedly writes the `sk_family` cache line
  (offset 0x10) without touching the flags cache line (offset 0x60).
- Main can warm only the flags cache line via `getsockopt(fd, SOL_SOCKET, SO_TIMESTAMP_OLD)`
  (SO_COOKIE mode also implemented).
- Empirical timing: the timer callback lands during the ioctl for spin delays ~1.7-2.1 us.
  Focused sweep: timeout fixed 2000 ns, `-q 1700 -r 25 -t 21`, CPU 5, bouncer CPU 4,
  warm mode 1: **29 wins / 20,000 attempts (~0.145%, about 1 in 690)**. The batch took 336 ms.
- Other sweeps also won (1/5000, 1/20000). Wins were verified by kprobe, all flags `0x180`.

Race oracle during development uses root-only tracefs kprobe:
`p:rq3 inet_release sock=$arg1 sk=+0x18($arg1):x64 flags=+0x60(+0x18($arg1)):x64`.
Scripts: `analysis/kprobe_race_setup.sh`, `analysis/kprobe_race_stop.sh`,
`analysis/parse_trace.py`. Remember to enlarge trace buffer (8192 KB) so trace events are
not lost.

## Allocator / environment facts
- `optmem_max=20480`; `perf_event_paranoid=-1`; `kptr_restrict=2` originally
  (development root set it to 0; do not rely on that for the final exploit).
- 6 CPUs; `CONFIG_PREEMPT=y`, HZ=300. CPU 0/1 ~691 MHz, CPU 2/4/5 ~1.65 GHz, CPU 3 ~1.92 GHz.
- CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y; SLAB_FREELIST_RANDOM/HARDENED; no slab merging.
- SLUB: UDP object size 1216, align 64, 26 objs/order-3 slab, cpu_partial 6, min_partial 5.
  kmalloc-8k object 8192 (4 per order-3 slab). Large `kmalloc` (>8k, e.g. 20k optmem buffer)
  gets order-3 pages directly.
- `io_uring_setup(512, flags=IORING_SETUP_CQSIZE, cq_entries=512)` is allowed as shell and
  returns an fd. Its SQEs allocation is exactly 32768 bytes via `io_mem_alloc()` ->
  `__get_free_pages(GFP_KERNEL_ACCOUNT|__GFP_ZERO|__GFP_COMP, get_order(32768))`, i.e. order-3.
  The SQES mapping (`mmap(..., IORING_OFF_SQES)`) is user-writable (32 KB). With cq_entries
  =512 the rings allocation is ~10.3 KB (order-2), so SQEs are the order-3 allocation.
  This is intended for the full-page reclaim after close.
- SLUB caveat: closing all but one UDP object on a full slab freezes that slab onto the
  per-CPU partial list. Closing the last object while frozen does **not** return the page to
  buddy. Need to trigger CPU partial overflow/unfreeze so the victim slab sits on the node
  partial list (nr_partial >= min_partial=5); then closing the victim discards the slab to
  buddy. Plan: allocate a large socket pool on one CPU, pick victims spaced 26 allocations
  apart on distinct pages, close all other pool sockets so many slab transitions flush CPU
  partials, then verify with kmem:mm_page_free/mm_page_alloc. This is not fully verified yet.
- `/data/local` is root-owned 0711 (shell cannot create files). `/data/local/tmp` is shell
  owned/writable. `/tmp` does not exist. `/sdcard` is a symlink to `/storage/self/primary`.
- Shell lacks SELinux permissions for BPF map create and keyctl/add_key; `fsetxattr(32K)` returns
  ENOSPC. `io_uring_setup` and perf tracepoint (exclude_kernel) work.
- CONFIG_STATIC_USERMODEHELPER=y with compile-time empty path. `kernel/umh.c` sets
  `sub_info->path = CONFIG_STATIC_USERMODEHELPER_PATH` (empty string) for all helpers, so
  modprobe_path/core_pattern/uevent helper hijacks are not usable.
- CONFIG_USER_NS=n, CONFIG_SYSVIPC=n, CONFIG_POSIX_MQUEUE=n, FUSE inaccessible.

## Strict CFI — critical finding
Target has `CONFIG_CFI_CLANG=y`, `CONFIG_CFI_CLANG_SHADOW=y`, `CONFIG_CFI_PERMISSIVE` off,
LTO full, SCS, BTI compiled in (but hardware `/proc/cpuinfo` lacks `bti` and `pac` features).
`__cfi_slowpath` panics on CFI failure (no runtime bypass).

Indirect calls use LTO CFI jump tables (8-byte stubs in `.cfi_jt`):
- `sk_data_ready` call in `__udp_enqueue_schedule_skb` checks target in
  `[0xffffffc00943f998, +0x64*8)` (100 entries). Invalid targets go to `__cfi_slowpath`
  with x0 = type id `0x644e8cc6b20381ce`, x1=target.
- Valid `sk_data_ready` targets are the 100 functions listed in `analysis/cfi_tables.txt`. They
  include:
  - index 5 `release_sock.cfi_jt = 0xffffffc00943f9c0`
  - index 11 `sock_def_readable.cfi_jt = 0xffffffc00943f9f0`
  - index 19 `sk_free.cfi_jt`
  - index 20 `sk_common_release.cfi_jt = 0xffffffc00943fa38`
  - index 62 `udp_lib_unhash.cfi_jt = 0xffffffc00943fb88`
  - other sock lifecycle functions.
  Neither `__tasklet_schedule` nor `commit_creds` is reachable through this table.
- Tasklet `func` CFI table has only 5 entries (at `0xffffffc0094166b8`): tasklet_kill,
  __tasklet_schedule, __tasklet_hi_schedule, vchan_complete, usb_giveback_urb_bh.
- Tasklet `callback` (use_callback=1) table starts `0xffffffc009438f18`, 64 entries.
- `bpf_prog_run_save_cb` (static `0xffffffc008f51944`) loads `prog->bpf_func` at `[x19,#0x30]`
  and calls `blr x8` **without any CFI check**. At that call:
  - x0 = x20 = the skb pointer
  - x1 = x19 + 0x38 = `prog->insnsi` (controlled buffer pointer)
  - x19 = prog pointer (controlled buffer), x20 = skb pointer, x21 = current task (SP_EL0),
    x22 = skb + 0x30.
  This uninstrumented BPF JIT callback is the chosen CFI bypass.

## Best current final-chain design (not implemented yet)
Use the UAF fake socket P and a known-address controlled kmalloc-8k buffer C (reclaimed from
the leaked `prog_stack` free):

1. Trigger the perf tracepoint WARN. Leak KASLR base and x21 (freed kmalloc-8k slot).
2. Reclaim kmalloc-8k slot with an attacker-controlled allocation, e.g. a blocking AF_UNIX
   `sendmsg` control buffer of ~8192 bytes (sock_kmalloc), or hold/reallocate it. C is at the
   leaked address (verify by SLUB LIFO; might need placeholder -> parse -> free/reallocate).
3. Build fake objects in C: fake `sk_filter` (prog at +24), fake `bpf_prog` (byte at +2 bit3
   `cb_access` must be 0; `bpf_func` at +0x30), optional fake proto/security/cred/ROP data.
4. Trigger UAF after race win:
   - cBPF park filter (4095 `BPF_ALU|BPF_DIV|BPF_K` + RET 0xffff) attached via
     `SO_ATTACH_FILTER`; send packet to victim; RX path is inside `sk_filter_trim_cap` BPF
     while closer closes the victim and reclaims its order-3 UDP slab page with io_uring SQEs.
   - Fake sock fields (page filled with a repeating 1216-byte pattern, all slots covered):
     - sk_flags @0x60 = 0 (avoid SOCK_DEAD)
     - sk_receive_queue @0xd0: next/prev -> scratch (can use C), qlen=0, lock=0
     - sk_backlog @0xe8: rmem_alloc=0x7fffffff, len=0, head=tail=C
     - sk_forward_alloc @0x100 = 0x7fffffff, sk_rcvbuf @0x10c = 0
     - sk_filter @0x110 = pointer to fake sk_filter in C
     - sk_prot @0x28 = a proto whose `release_cb` at proto+0x98 is NULL (or legitimate)
     - sk_backlog_rcv @0x2d0 = `sock_queue_rcv_skb.cfi_jt = 0xffffffc00943a450`
     - sk_data_ready @0x2b8 = `release_sock.cfi_jt = 0xffffffc00943f9c0`
     - sk_security @0x298 = valid fake security blob in C
   - `release_sock(P)` sees fake backlog, calls CFI-valid `sk_backlog_rcv(P, C)`.
   - `sock_queue_rcv_skb(P,C)` -> `sk_filter(P,C)` -> `sk_filter_trim_cap(P,C,1)`.
     Its `sk->sk_filter` is the fake filter in C; `bpf_prog_run_save_cb` calls
     `bpf_func(C, &fake_bpf_prog->insnsi)` with no CFI.
5. Simplest candidate: set `bpf_func = override_creds` (offset `0x20b66c`) and put a fake
   cred at C. `override_creds` takes x0=C, increments usage, sets current->cred to C, and
   returns the old cred pointer.
   - After bpf_func returns, restore `skb->sk` at C+24 to 0, so egid/fsuid return to 0.
   - Fake skb len @C+112 = 0 so `pskb_trim` with pkt_len=old cred pointer is a no-op.
   - Make `__sock_queue_rcv_skb` fail early (fake P rmem_alloc >= rcvbuf) so no queue/callback
     recursion; release_sock returns cleanly.
   - Current thread's effective cred becomes C with uid/euid/fsuid=0, caps set, valid security.
     Then from userspace call `setuid(0); setgid(0)` to install a clean real cred.
6. **OPEN ISSUE / overlap problem**: `struct sk_buff` and `struct cred` overlap at C.
   - `sk_buff`: next 0, prev 8, dev 16, sk 24, tstamp 32, cb 40..87, _skb_refdst 88,
     destructor 96, _nfct 104, len 112, data_len 116, mac_len 120, hdr_len 122,
     queue_mapping 124, cloned/flags 126, ... (BTF also shows bitfields around 126-127).
   - `cred`: usage 0, uid 4, gid 8, suid 12, sgid 16, euid 20, egid 24, fsuid 28, fsgid 32,
     securebits 36, cap_inheritable 40, cap_permitted 48, cap_effective 56, cap_bset 64,
     cap_ambient 72, jit_keyring 80, session_keyring 88, process_keyring 96,
     thread_keyring 104, request_key_auth 112, security 120, user 128, user_ns 136,
     group_info 144, non_rcu 152 (size 168).
   - `__release_sock` zeros skb->next (also cred usage, uid, gid, suid) and reads
     `skb->_skb_refdst` at C+0x58 and byte C+0x7e. `sk_filter_trim_cap` calls
     `skb_pfmemalloc(skb)` and overwrites `skb->sk` at C+24 during bpf_func, restoring it after.
   - A valid kernel pointer in `cred.security` (C+120..127) has high bytes 0xff at C+126..127,
     which overlaps skb cloned/flags/pfmemalloc bits. If byte C+126 bit6 is `skb_pfmemalloc`
     (likely), that would cause `sk_filter_trim_cap` to skip bpf_func -> fatal. Need decode exact
     sk_buff bitfield offsets/logic before relying on cred-at-C.
   - Preferred fix: find a `bpf_func` gadget that sets x0 from x1/x19/x20 (which point into C)
     or adds an offset to x0, then tail-calls `commit_creds`/`override_creds`, so the fake cred
     can live at a clean offset in C (e.g., C+0x100) without skb overlap.
7. If needed, alternate CFI bypass: overwrite global `cfi_shadow` (`offset 0x26fa200`) with a
   fake shadow table in C via `udp_lib_unhash` hlist write, then trigger CFI slowpath from a fake
   `proto->unhash`; fake shadow can return only page-aligned fn addresses. Registers at slowpath
   fn entry: x0=typeid, x1=target pointer, x2=NULL, x19=target, x21=fn, x23=current.
   This was analyzed before the BPF route; strict CFI panics if not using fake shadow.

## Useful static offsets (add runtime slide)
- `_text = 0xffffffc008000000`, `_stext=+0x10000`, `_etext=+0x1630000`
- `_ctype +0x1ee1d38`
- `commit_creds +0x20b86c` (static `0xffffffc00820b86c`)
- `override_creds +0x20b66c` (static `0xffffffc00820b66c`)
- `prepare_kernel_cred +0x20b050`
- `release_sock +0xeec1f8` -> static `0xffffffc008eedf10`; CFI stub `0xffffffc00943f9c0`
- `__release_sock` static `0xffffffc008eee06c`
- `sk_common_release` static `0xffffffc008ef27e4`; stub `0xffffffc00943fa38`
- `udp_lib_unhash` static `0xffffffc0090b01e8`; stub `0xffffffc00943fb88`
- `sock_queue_rcv_skb` static `0xffffffc008eef164`; stub `0xffffffc00943a450`
- `sk_filter_trim_cap` static `0xffffffc008f51774`
- `bpf_prog_run_save_cb` static `0xffffffc008f51944`
- `__cfi_slowpath` static `0xffffffc008076664`
- `cfi_shadow` offset `0x26fa200`
- `kptr_restrict` offset `0x26fa83c`
- `modprobe_path` offset `0x2718790`, `core_pattern` offset `0x27c2260`
- `selinux_state` offset `0x29531d8`
- `udp_prot` offset `0x28475b8`, `init_net` offset `0x284e840`, `udp_table` offset `0x2706e38`
- `root_user` offset `0x27183f8`, `init_user_ns` offset `0x2851318`,
  `init_groups` offset `0x27183f0`, `init_cred` offset `0x27d9d28`, `init_task` offset `0x27fce40`
- `__init_begin` offset `0x24f0000`, `__init_end` offset `0x26f0000`

## Files created
- `analysis/`: target config/kallsyms/BTF/ELF; disassemblies; `symbols.json`;
  `kprobe_race_setup.sh`, `kprobe_race_stop.sh`, `kprobe_timing_setup.sh`,
  `kprobe_timing_stop.sh`, `parse_trace.py`, `list_cfi_tables.py`, `cfi_tables.txt`,
  `find_cred_calls_fast.py`, `cred_calls.txt`, `btf_dump.txt`, `btf_offsets.txt`,
  `btf_more.txt`, `kernel_after_warn.txt` etc.
- `dev/`: `probe_features.c`, `probe_perf.c`, `probe_io_uring.c`, `udp_close.c`,
  `bind_once.c`, `race_tune.c`, `race_tune_tfd.c`, `build_android.sh`.
- Build command:
  `wsl.exe bash /mnt/c/QuestLPE/cve-2026-98276_exploit/dev/build_android.sh <out> <src>`
  using NDK r27.3.13750724 static aarch64.
- Reference: `C:\QuestLPE\references\mochi` (Quest 2 CVE-2026-98276 source; informative but
  its tasklet chain violates Quest 3 CFI).
- Device logs/artifacts copied to `/data/local/tmp/` during tests:
  `probe_features`, `probe_perf`, `probe_io_uring`, `race_tune`, `race_tune_tfd`,
  `kprobe_race_setup.sh`, `kprobe_race_stop.sh`, `kprobe_timing_*.sh`.

## Current ADB/device state
- `adb root` was last enabled (adbd runs in su context). Development root was used to set
  `kptr_restrict=0` and create tracefs kprobes.
- Before final testing: clear/disable leftover kprobes (`kprobe_timing_setup.sh` left
  tfd_set/tfd_cb/io_entry/sgt_load/sgt_store), restore `kptr_restrict` to 2 if desired, and
  `adb unroot` so tests run as uid 2000 shell.
- The last on-device test binaries/kprobes may still exist; clean tracefs via
  `echo > /sys/kernel/tracing/kprobe_events` and disable events when done.

## Exact immediate next steps
1. Decode `__release_sock` and `sk_filter_trim_cap` fake-skb field accesses:
   - Determine exact sk_buff bitfields at offsets 0x58, 0x7e, 0x7f and what
     `skb_pfmemalloc` / cloned / `skb_dst_is_noref` require; confirm whether cred-at-C
     overlaps break the BPF call.
   - Confirm `sock_queue_rcv_skb.cfi_jt` is accepted by the 25-entry table at
     `0xffffffc00943a430` used by `__release_sock`.
2. Search `analysis/cred_calls.txt` (126 branch sites) for a usable **tail branch** to
   `commit_creds`/`override_creds` (word opcode `0x14...`, not just `0x94... gl`) or a
   function/gadget that moves x1/x19/x20 into x0 and then tail-calls; this would let a clean
   fake cred live at C+offset and avoid skb/cred overlap. Also search for an
   `add x0,x0,#imm; b commit_creds` gadget.
3. Implement KASLR leak in exploit code (perf filter + logcat parse x28/x21).
4. Build/test known-address kmalloc-8k reclaim via AF_UNIX control-buffer sendmsg after the
   WARN; verify it lands at x21 (or implement placeholder then free/reallocate).
5. Build/test the UAF chain with fake release_sock -> fake sk_filter -> fake bpf_func.
6. Build cBPF park + victim slab grooming + io_uring SQE order-3 reclaim + 32 KB fake-sock
   page write; measure park/closer timing and verify page reuse with tracepoints.
7. Add root payload (setuid/setgid, disable SELinux/verify uid 0, run root command/flag).
8. Run final exploit as shell with `adb unroot`, no root-only deps, and confirm success.

## Key command used for race tuning
```
adb shell sh /data/local/tmp/kprobe_race_setup.sh
adb shell /data/local/tmp/race_tune_tfd -a 20000 -c 5 -b 2000 -p 1 \
  -q 1700 -r 25 -t 21 -B 4 -w 1 -W 1 -D 0
adb shell sh /data/local/tmp/kprobe_race_stop.sh
adb pull /data/local/tmp/rq3_trace.txt analysis/rq3_trace.txt
python analysis/parse_trace.py analysis/rq3_trace.txt
```
(expected: flags `0x180` wins, `0x800180` misses)
