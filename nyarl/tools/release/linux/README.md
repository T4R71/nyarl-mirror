# Linux packaging (`new-release-linux.sh`)

This directory holds the Linux packaging skeleton. It is POSIX `sh`, not PowerShell, so it lives
in a subdirectory of `tools/release/` instead of next to the `*.ps1` files; the name keeps the
`verb-noun` shape of `New-Release.ps1` and of `deploy/relay/install-linux.sh`.

```sh
cd nyarl
sh tools/release/linux/new-release-linux.sh --format deb
sh tools/release/linux/new-release-linux.sh --format all --appimage-tool /path/to/appimagetool
sh tools/release/linux/new-release-linux.sh --help
```

It runs `cargo build --release --locked --bins`, stages `nyarl`, `nyarl-gui`, `nyarl-relay`, and
writes `dist/nyarl_<version>_<arch>.deb`, optionally
`dist/nyarl-<version>-<appimage-arch>.AppImage`, and `dist/SHA256SUMS`.

## Prerequisites

| Requirement | Notes |
| --- | --- |
| `cargo` 1.96.0 | `rust-toolchain.toml` pins 1.96.0; `--locked` is always passed |
| `dpkg-dev` | `dpkg-deb --root-owner-group --build` |
| `gzip`, `coreutils`, `findutils`, `sed`, `awk`, `tar` | man pages, icon decode, checksums, staging |
| `appimagetool` | only for `--format appimage` / `--format all`; not in the Ubuntu archive |
| GUI build headers | `libx11-dev libxcursor-dev libxrandr-dev libxi-dev libxkbcommon-dev libwayland-dev libfontconfig1-dev` |

Nothing is downloaded at package time. A missing tool stops the script with its name in the
message; it is never fetched.

Runtime dependencies, written as system package names into the control file:

```
libc6 (>= 2.31), libx11-6, libxkbcommon0, libxkbcommon-x11-0, libxcursor1, libxrandr2,
libxi6, libwayland-client0, libfontconfig1, libfreetype6, libgl1, libegl1
```

## Inputs the script generates when they are missing

| Input | Fallback |
| --- | --- |
| `desktop/nyarl.desktop` | minimal desktop entry with `Exec=nyarl-gui`, `Icon=nyarl` |
| `man/<name>.1` | minimal `nyarl(1)`, `nyarl-gui(1)`, `nyarl-relay(1)` |
| `../assets/nyarl-256.png` | `../assets/nyarl-256.png.b64` decoded, or a hard error |

## Environment

| Variable | Meaning |
| --- | --- |
| `NYARL_DEB_MAINTAINER` | Debian `Maintainer` field; a reported placeholder is used when unset |
| `NYARL_APPIMAGETOOL` | `appimagetool` executable |
| `NYARL_CARGO_OFFLINE` | `1` builds with `--offline` |
| `SOURCE_DATE_EPOCH` | clamp staged mtimes so a rerun can produce identical bytes |
| `NYARL_PACKAGING_ALLOW_FOREIGN_HOST` | `1` skips the Linux host check; layout inspection only |

## Status

`bash -n` and `sh -n` pass. The staging, control, md5sums, man page, icon, and checksum logic was
run on a host without `dpkg-deb`/`appimagetool` using stand-in tools in `PATH`; with
`SOURCE_DATE_EPOCH` set, two runs produced byte-identical staged trees and mtimes. The parts that
need a Linux host are unverified and listed in `../README.md` under "Linux: .deb and AppImage":
`dpkg -i`/`dpkg --verify`/`lintian` on real packages, real AppImage creation and launch, glibc
compatibility of the build host, desktop-entry acceptance, and whether the two archive tools turn
the identical staged tree into identical archive bytes.
