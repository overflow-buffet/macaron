# Retained validation logs

These are raw terminal captures from the hardware runs summarized in
[../VALIDATION.md](../VALIDATION.md). The set is intentionally small: only logs that
demonstrate the currently supported paths are kept.

| Log | Device / build | What it demonstrates |
|---|---|---|
| [q3_52433670048800520_default.log](q3_52433670048800520_default.log) | Quest 3 `52433670048800520` | Default root, root proof, SELinux cleanup on a full-capability shell |
| [q3_52433670048800520_magisk.log](q3_52433670048800520_magisk.log) | Quest 3 `52433670048800520` | `-M` Magisk post-ex and `su` verification under Enforcing |
| [q3_53145330044500520_locked_capraise_magisk.log](q3_53145330044500520_locked_capraise_magisk.log) | Quest 3 `53145330044500520` | Restricted shell (`CapBnd=0xc0`) with Phase 3 capability raise and `-M` |
| [q2_52322490019800150_magisk_capraise.log](q2_52322490019800150_magisk_capraise.log) | Quest 2 `52322490019800150` | 4.19 tuned target, Phase 3 capability raise, and full `-M` flow |

Notes on interpreting the logs:

- The Quest 3 `52433670048800520` logs were captured before every bundled 5.10
  target enabled `cap_bset_raise`. That unit has the full capability bounding
  set, so the current runtime gate skips Phase 3 and the logged execution path is
  unchanged.
- The Quest 2 target's metadata was normalized to `Quest 2` / `hollywood` /
  security patch `2026-09-06` after the hardware runs. Its exploit fields were
  not changed.
- Hardware validation on Quest 3S is available as a family-level report; no
  build-specific Q3S capture is stored here.
- Quest Pro hardware validation is reported for build `51503870024400340` from a
  supplied partial log excerpt (Phase 3 capability raise, `-M` Magisk flow, and
  SELinux restore); no raw capture is stored here.
- All tracked repository files, including the target JSONs, are checked by
  `SHA256SUMS`; release binaries have separate checksums in each GitHub Release.
- The `-M` logs used Singularity Magisk v30.7.2 (SHA-256
  `69e86c52243e1f33fab24e36ad705c342afa359e4ded69f0c159b7cb39463cfd`), which the
  build now fetches and verifies from its original release.
