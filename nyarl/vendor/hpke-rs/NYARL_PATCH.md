# Nyarl hpke-rs patch

This directory is based on `hpke-rs` 0.7.0 from crates.io.

Nyarl uses only the RustCrypto provider. The patch removes the unused optional
libcrux provider and replaces the two one-shot SHAKE256 seed derivations with
RustCrypto `sha3` 0.11. The replacement is covered by a NIST SHAKE256 known
answer test. This keeps HPKE wire behavior unchanged while removing inactive
libcrux and hax packages from Nyarl's release lockfiles.

Upstream: https://github.com/celabshq/libcrux
License: MPL-2.0
