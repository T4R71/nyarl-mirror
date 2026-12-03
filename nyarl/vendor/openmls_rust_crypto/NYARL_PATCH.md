# Nyarl Patch

Source: `openmls_rust_crypto` 0.5.1 from crates.io (OpenMLS project).

Nyarl replaces the HPKE backend. Upstream 0.5.1 depends on `hpke-rs` 0.6.0 with
`hpke-rs-crypto` 0.6.0 and `hpke-rs-rust-crypto` 0.6.0; this copy depends on the
`hpke` crate 0.13.0 (https://github.com/rozbb/rust-hpke) with the `alloc` and
`x25519` features, and `src/provider.rs` calls that API directly
(`single_shot_seal`/`single_shot_open`, `setup_sender`/`setup_receiver`,
`X25519HkdfSha256::derive_keypair`).

HPKE is accepted only for DHKEM(X25519) / HKDF-SHA256 / AES-128-GCM; any other
`HpkeConfig` returns `UnsupportedCiphersuite`.

Behaviour differences against upstream 0.5.1:

- Supported ciphersuites: only `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
  `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` and
  `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` are no longer advertised.
- Signatures: Ed25519 only. The P-256 (`ECDSA_SECP256R1_SHA256`) sign/verify
  paths and the `p256` dependency are removed.
- `OpenMlsRustCrypto` implements `Drop` and zeroizes every entry of the in-memory
  key store.
- Added `zeroize` and `rand` 0.9 (imported as `rand09`) dependencies.

`Cargo.toml.orig` is not read by cargo for a path dependency. It still lists
`hpke-rs` / `hpke-rs-crypto` / `hpke-rs-rust-crypto` at `=0.7.0` and does not match
the effective dependency set in `Cargo.toml`, which is `hpke` 0.13.

The patch is intentionally local and pinned: `nyarl/Cargo.toml` binds
`openmls_rust_crypto` to this directory, so the provider version cannot drift
with the registry. Remove it after an upstream `openmls_rust_crypto` release
uses the same HPKE backend and passes Nyarl's full release gate.

Inventory: `../VENDOR.md`. File hashes: `../checksums.sha256`.
