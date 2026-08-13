# Nyarl Windows x64 offline release gate

This directory is the executable release boundary for Windows 11 x64. It does not contain a
signing command and none of its scripts accepts a project release private key or an
Authenticode private key.

The gate is deliberately split because Authenticode changes executable bytes. Project release
signing must cover the final Authenticode-signed payload, not the reproducible unsigned build.

## Fixed prerequisites

- Native x64 PowerShell 7 on Windows 11 (build 22000 or newer).
- A completely clean Git repository, including untracked files and submodules.
- Installed `1.96.0-x86_64-pc-windows-msvc` toolchain with `rustfmt` and `clippy`.
- `cargo-audit 0.22.2` and an explicit, clean, commit-pinned local RustSec advisory database.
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

- `fmt`, `check`, `clippy -D warnings`, and `test` for the main crate, standalone Driver, and
  release verifier;
- the complete non-performance Driver suite;
- audit of all three lock files against the explicit local advisory DB with no fetch;
- two release builds in independent target directories and byte-identical SHA-256 comparison;
- structural verification of `ProtocolProfileCore`, the exact 72-entry first-release
  `LimitSetCore`, and sorted 1..16-entry `ReleaseRootSetCore`;
- hash/size pinning and staging of Tor, Lyrebird, licenses, SBOM, and the three complete cores.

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
private-key input option and no signer implementation.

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

## Intentional release blockers

These scripts are gates, not evidence generators. A release cannot pass until all of these exist:

- a formally approved production `ProtocolProfileCore`; the current classic/development MLS
  profile is not eligible under the frozen protocol requirements, and the committed production
  allowlist is intentionally empty until this is resolved;
- verified and pinned production Tor/Lyrebird bundles, licenses, and complete SBOM;
- a real signed non-portable installer and Authenticode certificate;
- an offline project Ed25519 signing device whose public key is in `ReleaseRootSetCore`;
- a genuinely independent second build/process report with the same unsigned binary digest;
- physical Windows 11 x64 TPM 2.0 candidate-specific NV Extend/PolicyNV, Secure Boot, BitLocker,
  snapshot-rejection, power-loss, and protected version-floor evidence.

Passing the scripts must not be described as cross-machine reproducibility, external signing, or
hardware anti-rollback completion unless those external evidence files are real and reviewed.
