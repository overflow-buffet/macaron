# Target coverage and static verification

Macaron is table-driven: per-build kernel symbols, structure offsets, capability
layouts, feature flags, and pointer addends live in `targets/*.json`. This document
describes what the bundled target data covers and what the build-time checks
enforce. It is not a substitute for a hardware run on a particular firmware.

## Coverage

The release binary embeds 792 targets from two kernel families:

| Model | Kernel family | Bundled targets | CFI | Reclaim features | `cap_bset_raise` |
|---|---|---:|---|---|---|
| Quest 2 (`hollywood`) | 4.19 | 279 | no | AF_UNIX | yes |
| Quest Pro (`seacliff`) | 4.19 | 198 | no | AF_UNIX | yes |
| Quest 3 (`eureka`) | 5.10 | 169 | 160 of 169 | AF_UNIX + io_uring | yes |
| Quest 3S (`panther`) | 5.10 | 121 | all | AF_UNIX + io_uring | yes |
| Quest 3S Xbox (`panther_xse`) | 5.10 | 25 | all | AF_UNIX + io_uring | yes |

Totals:

- 477 targets on Linux 4.19 and 315 on Linux 5.10.
- All 792 advertise `af_unix_stream` and `cap_bset_raise`.
- Every 5.10 target also advertises `io_uring`; AF_UNIX remains the default.
- 306 targets advertise Clang CFI. The nine Quest 3 targets without CFI are early
  kernels and use the direct `udp_lib_unhash` target.
- KASLR leak registers are target-specific: the bundle contains `x28` (402),
  `x22` (302), `x27` (86), and `x26` (2) targets.

Hardware status is tracked separately in [VALIDATION.md](VALIDATION.md):
Quest 3, Quest 3S, and Quest 2 have been tested successfully; Quest Pro is
bundled and statically verified but pending hardware validation; Quest 1 is not
supported.

## Model differences

### Quest 2 and Quest Pro (4.19)

- No Clang CFI: `sk_data_ready` points directly at `udp_lib_unhash`.
- `io_uring` is unavailable; the chain uses the AF_UNIX SOCK_STREAM order-3
  page-fragment reclaim.
- The shells normally start with a restricted capability bounding set
  (`CapBnd=0xc0`) and may have locked `SECURE_NOROOT`. Phase 3 raises capability
  masks and clears `securebits[5:0]`; the runtime gate skips it if unnecessary.
- The 4.19 `selinux_state` layout and the `udp_sock`/`sock` object sizes differ
  by kernel generation; those values come from each target JSON (BTF when
  available, otherwise built-in family layouts plus image-derived fields).
- KASLR leak registers vary by build (`x22`, `x27`, and `x28` are present in the
  bundle).

### Quest 3, Quest 3S, and Quest 3S Xbox (5.10)

- CFI is present on 306 of the 315 5.10 targets. CFI targets use the
  `udp_lib_unhash.cfi_jt` jump-table stub; the remaining early Quest 3 targets
  use the direct function.
- `io_uring` is available as an opt-in reclaim mode, but `auto` selects AF_UNIX
  first on every bundled target.
- Factory-reset or relocked units may report `CapBnd=0xc0` with
  `securebits=0`. Phase 3 works on this 5.10 layout and is gated by the live
  capability state, so full-cap units pay no Phase 3 attempt cost.
- `struct udp_sock` is `0x4c0`; the fake reclaim page is `0x8000`. The target
  loader checks `heap.fake_slot_size == structs.udp_sock.size`.
- KASLR leak registers are mostly `x28`, with older Quest 3 targets using `x22`
  or `x26`.

## Capability-raise data contract

Phase 3 requires the `struct cred` layout below. All bundled 4.19 and 5.10
targets currently carry these values:

```json
"cred": {
  "size": "0xa8",
  "alloc_size": "0xc0",
  "fields": {
    "securebits": "0x24",
    "cap_inheritable": "0x28",
    "cap_permitted": "0x30",
    "cap_effective": "0x38",
    "cap_bset": "0x40"
  }
}
```

The target must have `kernel.features.cap_bset_raise: true`. The runtime checks:

- each field is inside `cred.size`;
- `securebits + 4 == cap_inheritable` (the overlapping store layout);
- `cap_inheritable`, `cap_bset`, `cap_permitted`, and `cap_effective` are
  distinct;
- `cred.alloc_size >= cred.size + 16` for the mask scratch padding.

`tools/embed_targets_macaron.py` enforces the same requirements for every 5.10
target before `targets_gen.h` is written, so a stale BTF-less or older generated
JSON cannot silently ship without the restricted-shell path.

## Target generation and embedding

`tools/gather_target.py` creates a target from an Android boot image (v0–v4) or a
raw kernel. It recovers symbols from kallsyms, uses embedded BTF when present or
the built-in 4.19/5.10 layouts otherwise, resolves image-specific structure
sizes and offsets, finds the KASLR leak register and CFI target, selects reclaim
features, and computes pointer addends. `tools/embed_targets_macaron.py` packs the
checked-in JSON files into the binary.

The target loader validates build match, symbols, structure sizes, cred masks,
heap geometry, timing bounds, SELinux layout, and pointer-addend fit before the
exploit runs. An explicit target whose `device.build_incremental` does not match
the headset is refused.

The target metadata is normalized to the OTA build data where available,
including the hardware-validated Quest 2 target (`Quest 2`, `hollywood`,
security patch `2026-09-06`).

## Quest 1

Quest 1 is not part of the supported target set. Its kernel is 4.4.205; the
relevant UDP bind path never sets `SOCK_RCU_FREE`, and the image lacks required
primitives such as the BTF/`process_preds` KASLR leak and `selinux_state` layout
used here. The current chain does not apply, and no Quest 1 target JSON is
bundled.

## Limits of static verification

Static checks establish that the target data is internally consistent and that
the exploit's assumed layouts and features are present in the analysed images.
They do not prove that every target build boots, has the expected runtime
permissions, or succeeds under a particular thermal/load/timing state. Those
claims require a hardware run. The retained hardware evidence is listed in
[VALIDATION.md](VALIDATION.md).
