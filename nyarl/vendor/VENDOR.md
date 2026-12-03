# vendor/ 清单

本目录存放 Nyarl 的本地 patch crate。接线方式：`Cargo.toml` 的 `[patch.crates-io]`
以 path 依赖指向本目录，不走 `[source]` 目录替换，因此这里没有 cargo 的
`.cargo-checksum.json`（那是 `cargo vendor` 源替换的凭据文件）。校验用本目录的
`checksums.sha256`。

## crate 一览

| 目录 | 上游包名 | 版本 | 来源 | 接线 |
| --- | --- | --- | --- | --- |
| `openmls_rust_crypto/` | `openmls_rust_crypto` | 0.5.1 | crates.io；仓库 <https://github.com/openmls/openmls>，commit `47dbedecad0c1fd8eb5368d582250ebfcc1e1ce6`，`path_in_vcs` = `openmls_rust_crypto` | `Cargo.toml` 的 `[patch.crates-io]` → `vendor/openmls_rust_crypto` |

```toml
[patch.crates-io]
openmls_rust_crypto = { path = "vendor/openmls_rust_crypto" }
```

## openmls_rust_crypto 0.5.1 改动

对照 registry 中的 0.5.1 原件逐文件核对：

| 文件 | 改动 |
| --- | --- |
| `Cargo.toml`（cargo 实际读取） | `hpke` 依赖由 `hpke-rs 0.6.0`（rename 为 `hpke`，features `hazmat`、`serialization`）换成 crates.io `hpke` 0.13.0（rust-hpke），`default-features = false`，features `alloc`、`x25519`；删除 `hpke-rs-crypto 0.6.0`、`hpke-rs-rust-crypto 0.6.0`、`p256 0.13`；新增 `rand 0.9`（别名 `rand09`）、`zeroize 1` |
| `src/provider.rs` | HPKE 调用改为 `hpke` 0.13 API（`single_shot_seal`/`single_shot_open`、`setup_sender`/`setup_receiver`、`X25519HkdfSha256::derive_keypair`）；新增 `check_hpke`，只接受 DHKEM(X25519)/HKDF-SHA256/AES-128-GCM，其余返回 `UnsupportedCiphersuite`；`supports`/`supported_ciphersuites` 只保留 `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`；签名只保留 Ed25519，P-256（`ECDSA_SECP256R1_SHA256`）签名/验签路径删除 |
| `src/lib.rs` | 为 `OpenMlsRustCrypto` 增加 `Drop`，drop 时对内存 key store 的全部键值调用 `zeroize` |
| 新增文件 | `LICENSE`（MIT，与清单 `license` 字段一致）、`NYARL_PATCH.md` |
| 未随附 | registry 目录里的 `.cargo-ok`、`Cargo.lock`（cargo 记账文件，非 crate 内容） |
| 与上游逐字节相同 | `.cargo_vcs_info.json`、`CHANGELOG.md`、`README.md`、`src/hmac.rs` |

已知不一致（本次未改动，记录备查）：`Cargo.toml.orig` 仍写 `hpke-rs =0.7.0`、
`hpke-rs-crypto =0.7.0`、`hpke-rs-rust-crypto =0.7.0`，与实际生效的 `Cargo.toml`
（`hpke` 0.13）不符。cargo 对 path 依赖只读 `Cargo.toml`。

## 已移除

`vendor/hpke-rs`（`hpke-rs` 0.7.0 副本）已删除。删除前核对无任何构建路径引用：

- 根 `Cargo.toml` 的 `[patch.crates-io]` 只指向 `openmls_rust_crypto`；`nyarl/.cargo/config.toml` 无 source 替换；
- `Cargo.lock` 中无 `hpke-rs*` 包，HPKE 解析为 crates.io `hpke` 0.13.0；
- `cargo metadata --offline` 的 613 个包中，manifest 落在 `vendor/` 的只有 `openmls_rust_crypto`；
- 全仓（除 `vendor/`）搜 `hpke-rs`、`hpke_rs`、`vendor/hpke` 无命中。

恢复：`git checkout 8788499 -- nyarl/vendor/hpke-rs`。

## 校验

- 清单 `checksums.sha256` 为 `sha256sum` 文本格式：`<sha256>  <相对 vendor/ 的路径>`，
  覆盖 `openmls_rust_crypto/` 下全部 10 个文件；`VENDOR.md`、`checksums.sha256`、
  `.gitattributes` 是清单自身，不在覆盖范围。
- 复核：`cd nyarl/vendor && sha256sum -c checksums.sha256`
- 门禁：`tools/release/Invoke-OfflineReleaseGate.ps1:106-114` 要求 `vendor/` 下每个文件都被 git 跟踪（`git ls-files --error-unmatch`），新增/改名的文件必须先 `git add` 才能过发布门禁。
- 重新生成（PowerShell，在 `vendor/` 下执行）：

```powershell
$root = (Get-Location).Path
$files = Get-ChildItem -Recurse -File (Join-Path $root 'openmls_rust_crypto') | Sort-Object { $_.FullName }
$lines = foreach ($f in $files) {
  '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLower(),
               $f.FullName.Substring($root.Length + 1).Replace('\', '/')
}
[IO.File]::WriteAllText((Join-Path $root 'checksums.sha256'),
  (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
```

- bash 等价：`cd nyarl/vendor && find openmls_rust_crypto -type f | LC_ALL=C sort | xargs sha256sum > checksums.sha256`
- 字节稳定性：`vendor/.gitattributes` 设 `* -text`，checkout 不做行尾转换（当前 git 配置
  `core.autocrlf=true`，不设则清单在新 clone 上会失配）。`checksums.sha256` 必须保持 LF。
