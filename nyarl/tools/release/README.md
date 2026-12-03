# Nyarl Windows x64 offline release gate

This directory is the executable release boundary for Windows 11 x64. The build and verification
gates do not sign, and none of their command-line parameters accepts a project release private key
or an Authenticode private key. `New-ReleaseChecksums.ps1` is the only signing path: it signs the
distribution `SHA256SUMS` with an operator-supplied minisign or GPG key and never reads the project
COSE/Ed25519 key or the Authenticode key.

The gate is deliberately split because Authenticode changes executable bytes. Project release
signing must cover the final Authenticode-signed payload, not the reproducible unsigned build.

## Fixed prerequisites

- Native x64 PowerShell 7 on Windows 11 (build 22000 or newer).
- A completely clean Git repository, including untracked files and submodules.
- Installed `1.96.0-x86_64-pc-windows-msvc` toolchain with `rustfmt` and `clippy`.
- `cargo-audit 0.22.2` and an explicit, clean, commit-pinned local RustSec advisory database.
- For a signed distribution, `minisign` or `gpg` on the release host and a dedicated
  release-checksums key whose public half is published with the release; this key is separate from
  the project COSE signing key and the Authenticode key.
- All Cargo operations use `--offline --locked`; audit always uses `--db ... --no-fetch`.
- Pinned Tor and Lyrebird files, the complete protocol cores, licenses, and a CycloneDX 1.5/1.6
  SBOM containing `nyarl`, `tor`, and `lyrebird` components.
- The exact `protocol_profile_id` must be present in the reviewed
  [`approved-production-profiles.json`](approved-production-profiles.json) allowlist. The list is
  intentionally empty until a production hybrid-MLS Profile is formally approved.
- No skip, exemption, warning allowance, online fetch, alternate target, or alternate toolchain
  parameter exists.
- Build-affecting Rust/Cargo/compiler environment overrides and user-level Cargo config files are
  rejected; only the tracked project Cargo config participates in the build.
- First-party `src`, `tests`, and release-tool Rust sources may not contain `#[allow(...)]` or
  `#![allow(...)]`; the gate reports every exemption before running Clippy.

## Phase 1: build candidate

The tooling-only self-check is safe to run before release inputs exist:

```powershell
pwsh -NoProfile -File tools\release\Test-ReleaseToolingStatic.ps1
```

Create a real input file from [`release-inputs.example.json`](release-inputs.example.json), with
non-placeholder versions, sizes, SHA-256 values, certificate fingerprints, and absolute or
input-file-relative source paths. Run from a clean committed checkout:

```powershell
pwsh -NoProfile -File tools\release\Invoke-OfflineReleaseGate.ps1 `
  -InputsFile D:\nyarl-release-inputs\release-inputs.json `
  -OutputDirectory D:\nyarl-release-work\candidate-3.0.0
```

This phase performs all of the following and stops on the first failure:

- `fmt`, `check`, `clippy -D warnings`, and `test` for the main crate and the release verifier;
- audit of both lock files against the explicit local advisory DB with no fetch;
- two release builds in independent target directories and byte-identical SHA-256 comparison;
- structural verification of `ProtocolProfileCore`, the exact 72-entry first-release
  `LimitSetCore`, and sorted 1..16-entry `ReleaseRootSetCore`;
- hash/size pinning and staging of Tor, Lyrebird, licenses, SBOM, and the three complete cores.

The standalone Driver crate and its lock file were removed. Signed manifests keep CBOR key 9 as a
reserved 32-byte slot filled with zeros, so the signed layout and its integer-key set are unchanged.

The result contains an unsigned `nyarl.exe`. Equality of two target directories on one host is
only local repeatability evidence. It is not a cross-machine reproducible-build claim.

## Phase 2: Authenticode, packaging, and project signing request

On the authorized Windows signing/packaging boundary:

1. Create the non-portable Windows installer at the exact path declared in
   `requiredSignedArtifacts`.
2. Authenticode-sign the staged client and installer with the pinned project certificate.
3. Preserve every fixed runtime, core, license, and SBOM byte. Do not add any undeclared file.

Back on a clean build checkout, generate the project signing request:

```powershell
pwsh -NoProfile -File tools\release\New-ProjectReleaseSigningRequest.ps1 `
  -CandidateDirectory D:\nyarl-release-work\candidate-3.0.0 `
  -OutputDirectory D:\nyarl-release-work\project-signing-request-3.0.0
```

This verifies Authenticode status and exact signer certificate SHA-256 values, rejects missing or
extra payload files, rehashes the final signed bytes, embeds the complete protocol cores, and
emits deterministic `release-manifest.payload.cbor` plus its SHA-256. The manifest uses only
registered integer keys and is canonicalized by `release-tool`.

The offline project signing device must produce an untagged canonical `COSE_Sign1` with:

- protected `alg=-8`, the 16-byte canonical COSE_Key-derived `kid`, and
  `application/nyarl-release-manifest+cbor`;
- an empty unprotected map, embedded payload, and empty external AAD;
- Ed25519 under one public root contained in the embedded `ReleaseRootSetCore`.

The signing device is external to this repository. This directory intentionally supplies no
command-line private-key option and no signer implementation.

## Phase 3: final verification

Prepare real independent build evidence using
[`independent-build-evidence.example.json`](independent-build-evidence.example.json) and real
physical-TPM/version-floor evidence using
[`anti-rollback-evidence.example.json`](anti-rollback-evidence.example.json). Every referenced
report is itself size/hash pinned.

```powershell
pwsh -NoProfile -File tools\release\Test-SignedRelease.ps1 `
  -PayloadDirectory D:\nyarl-release-work\candidate-3.0.0\payload `
  -ManifestPayload D:\nyarl-release-work\project-signing-request-3.0.0\release-manifest.payload.cbor `
  -SignedManifest E:\offline-signer-output\release-manifest.cose `
  -IndependentBuildEvidence D:\nyarl-release-evidence\independent-build-evidence.json `
  -AntiRollbackEvidence D:\nyarl-release-evidence\anti-rollback-evidence.json `
  -OutputReport D:\nyarl-release-evidence\final-verification.json
```

Verification fails closed if any project signature, Authenticode signature, certificate pin,
artifact hash/size, exact payload file, release version/sequence, distinct rebuild report, or
candidate-specific TPM/version-floor evidence is absent or inconsistent.

## Phase 4: distribution checksums and signature

Assemble the distribution directory from the verified payload plus the signed manifest and the
verification report, keeping every payload path unchanged:

```powershell
$distribution = D:\nyarl-release-work\distribution-3.0.0
New-Item -ItemType Directory $distribution
Copy-Item -Recurse D:\nyarl-release-work\candidate-3.0.0\payload\* $distribution
Copy-Item D:\nyarl-release-work\project-signing-request-3.0.0\release-manifest.payload.cbor $distribution
Copy-Item E:\offline-signer-output\release-manifest.cose $distribution
Copy-Item D:\nyarl-release-evidence\final-verification.json $distribution
```

Generate `SHA256SUMS` in a new output directory and sign it:

```powershell
pwsh -NoProfile -File tools\release\New-ReleaseChecksums.ps1 `
  -BundleDirectory D:\nyarl-release-work\distribution-3.0.0 `
  -OutputDirectory D:\nyarl-release-work\distribution-3.0.0-checksums `
  -Sign
```

`SHA256SUMS` lists every bundle file once as `<lowercase-sha256>  <relative-path>`, sorted by
ordinal relative path with LF endings. The script re-reads and verifies the file before the output
directory is finalized. `-Sign` uses `minisign` when installed, otherwise `gpg`, then verifies the
new signature; a missing tool, a missing key, or a failed verification fails the command.
Publish `SHA256SUMS` and its `.minisig` or `.asc` file next to the distribution.

Signing inputs are read only from the environment:

| Variable | Meaning |
| --- | --- |
| `NYARL_MINISIGN_SECRET_KEY` | minisign secret key file |
| `NYARL_MINISIGN_PUBLIC_KEY` | minisign public key file used to verify the new signature |
| `NYARL_GPG_KEY_FINGERPRINT` | GPG key fingerprint, 40 or 64 hexadecimal characters |

The key is a dedicated release-checksums key, not the project COSE/Ed25519 key and not the
Authenticode key. Publish its public half or fingerprint with the release. No key material is
stored in this repository: the release operator generates the dedicated key offline, publishes its
public half or fingerprint with the release notes, and keeps the secret half on the signing
boundary. Without `-Sign` the checksum file is written unsigned and the signing commands are
printed.

Manual equivalents:

```powershell
minisign -S -m SHA256SUMS -s $env:NYARL_MINISIGN_SECRET_KEY
minisign -V -m SHA256SUMS -p release-checksums.pub

gpg --armor --detach-sign --local-user $env:NYARL_GPG_KEY_FINGERPRINT --output SHA256SUMS.asc SHA256SUMS
gpg --verify SHA256SUMS.asc SHA256SUMS
```

Verify a downloaded distribution from its root:

```powershell
cd D:\downloads\nyarl-3.0.0
sha256sum -c D:\downloads\nyarl-3.0.0-checksums\SHA256SUMS
minisign -V -m D:\downloads\nyarl-3.0.0-checksums\SHA256SUMS -p release-checksums.pub
```

## Manifest map

The deterministic payload schema is version 1. Top-level non-negative integer keys are:

| Key | Value |
| ---: | --- |
| 0..3 | schema, release version, release sequence, minimum accepted sequence |
| 4..7 | source commit/timestamp, fixed Rust toolchain, fixed Windows target |
| 8..12 | three lock-file hashes, advisory DB commit, cargo-audit version |
| 13..15 | unsigned binary hash and the two same-host target-directory build hashes |
| 16 | sorted complete artifact inventory, including final Authenticode signer pins |
| 17..19 | complete ProtocolProfileCore, LimitSetCore, ReleaseRootSetCore bytes |
| 20..22 | derived protocol profile, limit-set, and release-root-set identifiers |
| 23 | unsigned build size used by independent rebuild evidence |

Artifact maps use keys 0..6 for path, role, component, version, size, SHA-256, and optional
Authenticode signer certificate SHA-256. Unknown keys, tags, indefinite lengths, non-canonical
lengths, duplicates, trailing bytes, and unregistered fields are rejected.

## Local Windows x64 archive (unsigned)

`New-Release.ps1` packages the three Windows executables into one unsigned archive for local
smoke distribution:

```powershell
pwsh -NoProfile -File tools\release\New-Release.ps1
```

It runs `cargo build --release --offline --locked --bins --target x86_64-pc-windows-msvc`, reads
the version from `Cargo.toml` through `cargo metadata --offline --locked --no-deps`, and writes
into `nyarl\dist` (the default output directory, Git-ignored):

| File | Content |
| --- | --- |
| `nyarl-<version>-windows-x64.zip` | `nyarl.exe`, `nyarl-gui.exe`, `nyarl-relay.exe`, `README.md`, and `LICENSE`/`COPYING` only when such a file exists |
| `SHA256SUMS` | one `<lowercase-sha256>  nyarl-<version>-windows-x64.zip` line with LF endings |

`SHA256SUMS` comes from `New-ReleaseChecksums.ps1` in a staging directory outside the Git
repository (`%TEMP%\nyarl-release-<version>`), and the archive bytes are re-hashed after they are
copied into the output directory. Verify a published archive from its directory:

```powershell
cd nyarl\dist
sha256sum -c SHA256SUMS
```

Reruns replace the previous archive and checksum file; `-OutputDirectory` picks another target
directory. The archive is unsigned and sits outside the four phases above: it authenticates
nothing and replaces neither `Invoke-OfflineReleaseGate.ps1`, Authenticode signing, the project
COSE signature, nor `Test-SignedRelease.ps1`.


## Provenance

The COSE-signed release manifest is the provenance record for a Nyarl release. It binds the source
commit and timestamp, the exact Rust toolchain and target, all three lock-file hashes, the advisory
database commit and cargo-audit version, the unsigned build hash/size, both same-host build hashes,
and every final artifact with its size, SHA-256, and Authenticode signer certificate.
`Test-SignedRelease.ps1` rejects a manifest whose project signature, exact file set, hashes, version
floor, or signer pins do not match the payload and evidence.

The `SHA256SUMS` signature binds the exact bytes that are published. No GitHub-hosted build
provenance is emitted: release binaries are built and verified offline on the release host, so an
attestation produced by a GitHub-hosted runner would describe a different build. A future
GitHub-hosted release pipeline must pin `actions/attest-build-provenance` to a 40-hex commit SHA
and grant `id-token: write` plus `attestations: write`; the signed offline manifest stays the
provenance record for the offline build.

## Intentional release blockers

These scripts are gates, not evidence generators. A release cannot pass until all of these exist:

- a formally approved production `ProtocolProfileCore`; the current classic/development MLS
  profile is not eligible under the frozen protocol requirements, and the committed production
  allowlist is intentionally empty until this is resolved;
- verified and pinned production Tor/Lyrebird bundles, licenses, and complete SBOM;
- a real signed non-portable installer and Authenticode certificate;
- an offline project Ed25519 signing device whose public key is in `ReleaseRootSetCore`;
- a published release-checksums public key or fingerprint and a verified `SHA256SUMS` signature
  for the exact distribution bytes;
- a genuinely independent second build/process report with the same unsigned binary digest;
- physical Windows 11 x64 TPM 2.0 candidate-specific NV Extend/PolicyNV, Secure Boot, BitLocker,
  snapshot-rejection, power-loss, and protected version-floor evidence.

Passing the scripts must not be described as cross-machine reproducibility, external signing, or
hardware anti-rollback completion unless those external evidence files are real and reviewed.
