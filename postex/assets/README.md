# Post-ex assets and provenance

The Singularity Magisk APK is **not stored in this repository**. It is fetched
and hash-verified at build time by `tools/fetch_magisk_apk.py`.

## Fetched at build time

| Asset | Source | Pinned version | SHA-256 |
|---|---|---|---|
| `singularity-Magisk.apk` | [Lumince/singularity-Magisk release v30.7.2](https://github.com/Lumince/singularity-Magisk/releases/tag/v30.7.2) | `versionCode 30700`, `versionName d5cca8b2` | `69e86c52243e1f33fab24e36ad705c342afa359e4ded69f0c159b7cb39463cfd` |

The download URL is
`https://github.com/Lumince/singularity-Magisk/releases/download/v30.7.2/singularity-Magisk.apk`.
`macaron` embeds the verified bytes only in builds that include the APK. Builds
made with `--no-magisk-apk` omit the APK and refuse `-M` at runtime.

Singularity Magisk is a Quest fork of Magisk by topjohnwu and is licensed under
GPLv3; its source is available from the upstream repository. The APK is not
redistributed here.

## Source assets in this repository

| File | Purpose | SHA-256 |
|---|---|---|
| `singularity_magisk.sh` | Extracts and activates Singularity Magisk from the fetched APK on tmpfs (`/debug_ramdisk`), with no boot-image patch; drives the live policy and post-fs-data/service/boot-complete stages | `8cd264404be04f1b002220f963521d6a750301f83ad1b74e6f2ffba3c435867a` |
| `../postex.sh` | Root-side post-ex driver: invokes `singularity_magisk.sh`, waits for the package service, retries the manager install, grants MagiskSU to uid 2000 and 0 | `76c352d905e582622cf075abbbf80aa663746f5c5e8c7bd91789a9af14563b67` |
| `FUGUQUEST_LICENSE` | MIT license for the fuguquest-derived scripts | `7730367a2d13a6b9c63c0d44a5908ef1811c95ed05a3af670efbb5e9a1c41f8f` |

`postex/postex.sh` and `singularity_magisk.sh` are adapted from
[Henry1887/fuguquest](https://github.com/Henry1887/fuguquest) under the MIT
license. They are embedded in the binary as source scripts.

These assets are intended for security research on devices you own or are
authorized to test.
