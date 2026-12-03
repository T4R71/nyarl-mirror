# macOS packaging (`new-release-macos.sh`, `sign-and-notarize-macos.sh`)

This directory holds the macOS packaging skeleton: bundle assembly is separate from signing so
that the bundle which is notarized is exactly the bundle which was built. Both scripts are POSIX
`sh`, hence a subdirectory of `tools/release/` rather than `*.ps1` files next to the Windows
scripts; the names keep the `verb-noun` shape of `New-Release.ps1`.

```sh
cd nyarl
sh tools/release/macos/new-release-macos.sh                     # host arch, unsigned
sh tools/release/macos/new-release-macos.sh --arch universal     # both slices via lipo
sh tools/release/macos/sign-and-notarize-macos.sh --app dist/nyarl-3.0.0-macos-arm64/Nyarl.app
sh tools/release/macos/new-release-macos.sh --help
sh tools/release/macos/sign-and-notarize-macos.sh --help
```

## Prerequisites

| Requirement | Notes |
| --- | --- |
| macOS 11 or newer | `LSMinimumSystemVersion` is written as `11.0` |
| Xcode command line tools | `codesign`, `ditto`, `sips`, `iconutil`, `lipo`, `xcrun` |
| `cargo` 1.96.0 | `rust-toolchain.toml` pins 1.96.0; `--locked` is always passed |
| `aarch64-apple-darwin`, `x86_64-apple-darwin` | only for `--arch universal`: `rustup target add ...` |
| Developer ID Application certificate | signing; in the login keychain or `--keychain PATH` |
| Apple credentials | notarization; see below |

Network access is needed for the signing timestamp and for `notarytool`. Nothing is downloaded to
package the application.

## Bundle layout

```
Nyarl.app/Contents/Info.plist
Nyarl.app/Contents/PkgInfo
Nyarl.app/Contents/MacOS/nyarl-gui      CFBundleExecutable
Nyarl.app/Contents/MacOS/nyarl
Nyarl.app/Contents/MacOS/nyarl-relay
Nyarl.app/Contents/Resources/nyarl.icns  from ../assets/nyarl-256.png{,.b64}
```

`CFBundleIdentifier` comes from `--bundle-id` or `NYARL_BUNDLE_ID`; the default
`org.nyarl.Nyarl` is reported as a warning because notarization needs an identifier this project
controls. `--arch auto` (the default) builds the host architecture, `--arch arm64| x86_64` picks
one, `--arch universal` builds both and joins them with `lipo`. `--target` takes an explicit
single `*-apple-darwin` triple and overrides `--arch`.

Artifacts: `dist/nyarl-<version>-macos-<arch>/Nyarl.app`, `dist/...zip`, and `SHA256SUMS`.

## Signing and notarization

No credential has a default. The script names the missing variable and exits non-zero before it
touches the bundle.

| Variable | Meaning |
| --- | --- |
| `NYARL_MACOS_SIGNING_IDENTITY` | required; e.g. `Developer ID Application: Name (TEAMID)` |
| `NYARL_NOTARY_KEYCHAIN_PROFILE` | profile from `xcrun notarytool store-credentials` |
| `NYARL_APPLE_ID`, `NYARL_APPLE_TEAM_ID`, `NYARL_APPLE_APP_PASSWORD` | alternative to the profile; all three required together |
| `NYARL_MACOS_ENTITLEMENTS` | default for `--entitlements` |
| `NYARL_MACOS_KEYCHAIN` | default for `--keychain` |

`NYARL_APPLE_APP_PASSWORD` is passed to notarytool as `@env:`, so it stays off the command line
and out of the output. The steps, in order: sign `Contents/MacOS/*` with hardened runtime and a
timestamp, sign the bundle, `codesign --verify --deep --strict`, zip with
`ditto -c -k --keepParent --sequesterRsrc`, `xcrun notarytool submit ... --wait
--output-format json` (the answer is kept as `notarization.json`), stop unless the status is
`Accepted`, `xcrun stapler staple` + `validate`, `spctl --assess --type execute`, then re-zip so
the archive carries the stapled ticket. `--sign-only` stops after the signature check;
`--no-timestamp` signs without a timestamp on an offline host.

With the default `--output-directory`, the stapled archive replaces the
`dist/<release-name>.zip` that `new-release-macos.sh` wrote, so what gets uploaded is the notarized
archive and not the pre-staple one. `--output-directory` and `--zip-name` put it elsewhere.

## Status

`bash -n` and `sh -n` pass. Off macOS, the assembly path was exercised with stand-in binaries:
Info.plist keys (parsed back with `plistlib`), PkgInfo, bundle layout, permissions, zip, checksums,
idempotent reruns, and the argument/credential validation of the signing script. Unverified:
everything that needs macOS or Apple — `codesign`/`spctl` acceptance, notarytool, `sips`/
`iconutil` rendering, launching the bundle, Gatekeeper after stapling, and universal startup.
The full list is in `../README.md` under "macOS: .app bundle, codesign, notarytool".
