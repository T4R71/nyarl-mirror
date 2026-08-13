# Nyarl Patch

Source: `openmls_rust_crypto` 0.5.1 from the OpenMLS project.

Nyarl changes only the three HPKE dependency requirements from 0.6 to the
API-compatible 0.7.0 release. This keeps the OpenMLS provider implementation
unchanged while using the fixed `libcrux-sha3` and `libcrux-secrets` dependency
line and excluding the unused vulnerable libcrux HPKE backend from resolution.

The patch is intentionally local and pinned so both the application and test
driver resolve the same reviewed provider. Remove it after an upstream
`openmls_rust_crypto` release adopts HPKE 0.7 or later and passes Nyarl's full
release gate.
