# Macaron reclaim benchmark — io_uring vs AF_UNIX (Quest 3)

This benchmark compares Macaron's two order-3 reclaim paths on the connected Quest 3
(`5.10.252-ge3ce31dc3774`, build `53145330044500520`) with the pre-default-switch `macaron`
binary SHA-256 `952de89fa953d74bb68027ce11352048d855107a6510d30fcb67a3b25c50a6da`.
After the benchmark the automatic default was changed to AF_UNIX; the binary at that point
had SHA-256 `50a43a4e37ca9ece04a13658f0cf4ce3eea7968659ce76f6526722ef07a3748a` (see
`docs/VALIDATION.md` section 2e). That hash is pre-Phase-3; the current release binary hash
is in the repository `SHA256SUMS`.

## Method

- Same target JSON and default tuning: `-t .../q3_53145330044500520.json -a 200000`.
- Two modes: `--reclaim io_uring` and `--reclaim af_unix`.
- 19 attempts per mode. Mode order was alternated between pairs to balance time and device
  warm-up; runs 1–10 were the initial interleaved set and runs 11–19 were extensions.
- Each run was a fresh process. After a successful run the device returned to uid 2000 and
  SELinux Enforcing. A small 100 ms delay was placed between runs.
- After any device disconnect the benchmark waited for the device to come back; the
  completed tool ran 19 times per mode in total.
- Raw per-run logs: `docs/validation/macaron_bench/*.log`; parsed table:
  `docs/validation/macaron_bench/results.csv`.

## Results

### Completion / stability

| Mode | Runs attempted | Clean exits | Device reboots | Clean-completion rate |
|---|---:|---:|---:|---:|
| `io_uring` | 19 | 17 | **2** | 89.5% |
| `af_unix` | 19 | 19 | 0 | 100% |

Both `io_uring` reboots occurred during that mode's run:

- run 14 (`io_uring`): Phase 1 succeeded at attempt 155, cred leak succeeded, then the device
  disappeared during Phase 2 (wall 10.92 s). Log: `io_uring_run14.log`.
- run 16 (`io_uring`): device disappeared during Phase 1 after the `attempt 2000`
  progress line (wall 20.67 s). Log: `io_uring_run16.log`.

After each reboot, the device came back clean: uid 2000, SELinux Enforcing, no `su` or
`magiskd`, and `macaron_root_proof` intact. `/sys/fs/pstore` was empty, so no panic/ramoops
text survived to prove the kernel cause. The kernel command line contains
`kernel.panic_on_rcu_stall=1`, so a stall or panic is plausible but not established.

### Successful-run speed

Statistics below use the 17 successful `io_uring` runs and all 19 successful `af_unix` runs.

| Metric | `io_uring` (n=17) | `af_unix` (n=19) |
|---|---:|---:|
| Phase 1 attempts, median (mean) | 668 (848) | **311 (732)** |
| Phase 1 attempts, min–max | 103–2,199 | 28–2,870 |
| Phase 1 time, median (mean) | 2.67 s (3.93 s) | **1.23 s (2.92 s)** |
| Phase 2 attempts, median (mean) | **371 (876)** | 531 (622) |
| Root attempts, median (mean) | 1,179 (1,724) | **978 (1,354)** |
| Root time, median (mean) | 4.72 s (7.49 s) | **3.87 s (5.39 s)** |
| Root time, min–max | 1.61–36.36 s | 0.39–14.85 s |
| Wall time, median (mean) | 5.05 s (7.82 s) | **4.19 s (5.71 s)** |

Mann–Whitney two-sided tests (no tie correction) were directional and not significant at
the 0.05 level: Phase 1 attempts p=0.12, Phase 1 time p=0.11, root attempts p=0.25, root
time p=0.23. Run-to-run variance is very high because each run is a race.

For the reboot counts (2/19 vs 0/19), the two-sided hypergeometric probability that both
observed reboots would land in the `io_uring` group by chance alone is about 0.24. That is
not statistically conclusive, but two device reboots in one mode is operationally important
and worth repeating on more units/runs.

## Observations

- **AF_UNIX was faster in this sample**, especially at Phase 1: median Phase 1 attempts were
  roughly half of io_uring's, and median root time was about 0.85 s lower. Its Phase 2
  attempt median was higher, but the Phase 1 difference dominated total time.
- **AF_UNIX was cleaner in this sample**: 19/19 clean runs, versus 17/19 for io_uring with
  two device reboots. Both modes rooted successfully whenever they completed.
- The benchmark ran the two modes on the same Quest 3; no Quest 2/Pro hardware was
  available. The AF_UNIX result is nevertheless directly relevant to the 4.19 targets,
  because AF_UNIX is the only reclaim path implemented for them.

## Recommendation

On this Quest 3 sample, AF_UNIX is at least as fast and appears more stable than io_uring;
the two observed device reboots were both on the io_uring path. Based on this result,
**AF_UNIX is now the automatic default on all targets**; `--reclaim io_uring` remains
available as an explicit opt-in for the 5.10 targets. The final binary's default run,
io_uring override run and `-M` run are recorded in `docs/VALIDATION.md` section 2e.

For Quest 2/Pro this result is encouraging: their only reclaim path is the one that
completed 19/19 attempts here. It is not a guarantee on 4.19 hardware, where race timing,
`perf_event_paranoid`, and the 4.19 SLUB/buddy timing still need device validation.
