# Quest 1 static check (bonus) — not applicable to the Macaron chain

## Verdict

**Quest 1 is not supported by Macaron and the current CVE-2026-98276 chain does not apply
to its kernel.** The Quest 1 OTA is Android 10 with a **4.4.205-perf+** kernel. The chain's
central precondition is absent: the 4.4 UDP bind path (`udp_lib_get_port`) never sets
`SOCK_RCU_FREE` — only `net/netlink/af_netlink.c` sets it in this tree. Therefore the
unlocked timestamp path cannot lose that flag on a UDP socket and cannot produce the UDP
UAF used by the exploit.

This is not merely a missing target JSON. Additional chain stages are absent or structurally
different in 4.4:

- No **BTF** in the boot image, so `gather_target.py` cannot produce a target JSON.
- No `process_preds` symbol/function and no equivalent `prog[i].target <= i` WARN in 4.4's
  `trace_events_filter.c`; the current perf-filter KASLR leak cannot be used as-is.
- No `struct selinux_state`; 4.4 SELinux uses separate globals (`selinux_enforcing`,
  `selinux_enabled`, `ss_initialized`). The current Phase 1 write target and SELinux cleanup
  model do not match this layout.
- No io_uring (4.4 has no `CONFIG_IO_URING`); the AF_UNIX stream order-3 reclaim building
  blocks exist, but there is no UAF to reclaim.
- The CVE's upstream fix/function name `sock_gettstamp()` is a newer-kernel path; 4.4 has
  the older `sock_get_timestamp()`/`sock_get_timestampns()`. Those functions are also
  unlocked, but the missing `SOCK_RCU_FREE` setter is the blocker for this chain.

**Recommendation:** do not add Quest 1 to `targets/` and do not run the current exploit on
it. A Quest 1 port would need a different vulnerability (or a different primitive) and a new
KASLR/SELinux strategy, not just an offset target.

## Input / kernel

| Item | Value |
|---|---|
| OTA | `other_firmwares/q1_49845030443200410.zip` |
| OTA SHA-256 | `7c1f75ecd807b59d5215a67ff69e8e8c6da4b966eb08464d48e00d2d5a8b6aaa` |
| Build | `49845030443200410` |
| Device | Quest 1 (`monterey`) |
| Android OS version (boot header) | `10.0.0` |
| Boot image header | v0, Android boot image, kernel offset 0x1000 |
| Boot image SHA-256 | `3c0a7c11a7c6ddb1d9183915ed2f06a8c8afacf27c51def25dc2ec4c2916de2b` |
| Extracted kernel SHA-256 | `8865a88e9747f60be9a7e2568417d73b8d1cd02a1689156a84312471c079caee` |
| Kernel release | `4.4.205-perf+` |
| Kernel banner | `Linux version 4.4.205-perf+ (twsvcscm@...) (gcc version 4.9.x 20150123 (prerelease) (GCC) ) #1 SMP PREEMPT Wed Jul 31 02:31:55 PDT 2024` |
| Source tree | `~/quest1_kernel/oculus-linux-kernel` (4.4.205, commit `6929f734ce0e602018790ff3a52dc7bad646af60`) |
| BTF | **absent** |

`tools/gather_target.py --boot ...` fails at the BTF step:

```
ERROR: no BTF found in the kernel image; pass --btf <file> ...
```

The boot image was extracted from the OTA `boot` partition with `payload-dumper-go` for this
check.

## Relevant config

```
CONFIG_PREEMPT=y
CONFIG_SLUB=y
CONFIG_SLUB_CPU_PARTIAL=y
CONFIG_RANDOMIZE_BASE=y
CONFIG_SECURITY_SELINUX=y
CONFIG_SECURITY_SELINUX_DEVELOP=y
CONFIG_KALLSYMS=y
CONFIG_KALLSYMS_ALL=y
CONFIG_PERF_EVENTS=y
CONFIG_PACKET=y
CONFIG_UNIX=y
CONFIG_KEYS=y
CONFIG_TMPFS=y
```

4.4 has no `CONFIG_IO_URING`, no CFI/LTO, and no `CONFIG_DEBUG_INFO_BTF` in this build.

## Evidence for the missing vulnerability

The entire 4.4 source tree contains only these `SOCK_RCU_FREE` uses:

```
include/net/sock.h:754:      SOCK_RCU_FREE, /* wait rcu grace period in sk_destruct() */
net/netlink/af_netlink.c:620:  sock_set_flag(sk, SOCK_RCU_FREE);
net/core/sock.c:1443:   /* Sockets having SOCK_RCU_FREE will call this function after one RCU ... */
net/core/sock.c:1482:   if (sock_flag(sk, SOCK_RCU_FREE))
```

`sk_destruct()` uses the flag to choose `call_rcu()` vs direct destruction:

```c
void sk_destruct(struct sock *sk)
{
	if (sock_flag(sk, SOCK_RCU_FREE))
		call_rcu(&sk->sk_rcu, __sk_destruct);
	else
		__sk_destruct(&sk->sk_rcu);
}
```

In `net/ipv4/udp.c`, `udp_lib_get_port()` only inserts the socket into the UDP hash tables
(`sk_nulls_add_node_rcu()` / `hlist_nulls_add_head_rcu()`); it does **not** set
`SOCK_RCU_FREE` or touch `sk_flags`. Searching `net/` shows no UDP or INET setter for
`SOCK_RCU_FREE`; only netlink has one.

The 4.4 timestamp functions are indeed unlocked:

```c
int sock_get_timestampns(struct sock *sk, struct timespec __user *userstamp)
{
	struct timespec ts;
	if (!sock_flag(sk, SOCK_TIMESTAMP))
		sock_enable_timestamp(sk, SOCK_TIMESTAMP);
	...
}
```

and `sock_enable_timestamp()` uses `sock_set_flag()` (`__set_bit` on `sk_flags`). However,
without a concurrent setter of `SOCK_RCU_FREE` on UDP, racing this with `bind()` cannot clear
that flag or force the UDP socket onto the `SOCK_RCU_FREE` free path. The chain's race stage
has no target bit to lose.

## Other absent/changed chain primitives

Key symbols in the recovered 4.4 ELF (`_text=0xffffff8008080000`):

| Symbol | Result in 4.4 |
|---|---|
| `sock_get_timestamp` / `sock_get_timestampns` | present, `0xffffff8008ff6634` / `0xffffff8008ff6708` |
| `sock_enable_timestamp` | present, `0xffffff8008ff5b94` |
| `udp_lib_get_port` | present, `0xffffff80090bd9f8` (no `SOCK_RCU_FREE` write) |
| `udp_lib_unhash` | present, `0xffffff80090bb750` |
| `unix_stream_sendmsg` | present, `0xffffff800910b970` |
| `alloc_skb_with_frags` / `sock_alloc_send_pskb` | present, `0xffffff8008ffa484` / `0xffffff8008ff2d90` |
| `prepare_creds` / `kmem_cache_alloc` | present, `0xffffff80080d13b8` / `0xffffff80081f7f54` |
| `_ctype` / `modprobe_path` / `init_net` / `udp_prot` | present |
| `selinux_enforcing` / `selinux_enabled` / `ss_initialized` | **separate globals** at `0xffffff800a88da94` / `0xffffff800a655b50` / `0xffffff800a891128` |
| `selinux_state` | **absent** |
| `process_preds` | **absent** |
| `__cfi_slowpath` | **absent** |
| `__arm64_sys_io_uring_setup` / `io_uring_setup` | **absent** |

`kernel/trace/trace_events_filter.c` in 4.4 uses `replace_preds()` and contains no
`process_preds` function; the WARN sites are different and there is no `WARN_ON(prog[i].target
<= i)` equivalent. The current KASLR leak's `process_preds` WARN path therefore does not
exist; the exploit has no target register/leak strategy for 4.4's different WARN sites
(and `_ctype` availability by itself is not enough).

Because 4.4 has no `selinux_state`, `gather_target.py` could not fill the current required
target fields even if BTF were supplied. The target loader requires
`kernel.symbols.selinux_state`; 4.4's SELinux state is a set of globals, not that struct.

## What is present (for future work only)

- The AF_UNIX `SOCK_STREAM` order-3 page-fragment allocation building blocks exist
  (`unix_stream_sendmsg`, `sock_alloc_send_pskb`, `alloc_skb_with_frags`); a future 4.4
  exploit could potentially use a similar reclaim if it found a suitable UAF.
- `prepare_creds`/`kmem_cache_alloc` and the perf/kmem tracepoint infrastructure exist.
- `_ctype`, `modprobe_path`, `init_net`, `udp_prot` symbols exist and KASLR is enabled.

None of that helps the current CVE-2026-98276 chain because the vulnerable UDP UAF precondition
is missing. A different exploit would be required.

## Bottom line

| Chain stage | Quest 1 (4.4.205) |
|---|---|
| BTF / target generation | **absent** |
| Unlocked timestamp race clearing `SOCK_RCU_FREE` | **not applicable — UDP bind never sets it** |
| Perf-filter KASLR leak (`process_preds` WARN) | **absent** |
| SELinux `selinux_state` permissive write | **absent — 4.4 has globals instead** |
| AF_UNIX order-3 reclaim building blocks | present, but no UAF to use them |
| **Overall** | **Not supported; current chain cannot run on Quest 1** |
