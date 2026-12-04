#!/usr/bin/env bash
# 为 iOS 编 nyarl staticlib，并合成 Nyarl.xcframework 供 Xcode 工程链接。
#
# 产物（相对 crate 根 nyarl/）：
#   target/aarch64-apple-ios/release/libnyarl.a       device（arm64）
#   target/aarch64-apple-ios-sim/release/libnyarl.a   模拟器（Apple Silicon / arm64）
#   target/ios/Nyarl.xcframework                      两个切片打包，交给 ios/project.yml 链接
#
# 用法：
#   ios/build-xcframework.sh             # release（默认）
#   ios/build-xcframework.sh --debug     # debug
#
# 两个 .a 都是 arm64，lipo 合不了（不同 platform），所以用 xcodebuild -create-xcframework。
# lipo 在本脚本里只用来确认每个 .a 的架构。
#
# 需要 macOS + Xcode（xcodebuild）。本文件在 Windows 上只过了 bash -n 与静态检查，
# 没真跑过；未验证项与失败时先看什么见 ios/README.md 的「XcodeGen / CI 链路」一节。

set -euo pipefail

DEVICE_TARGET=aarch64-apple-ios
SIM_TARGET=aarch64-apple-ios-sim
OUTPUT_REL=target/ios/Nyarl.xcframework

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$ROOT"

# C 依赖（ring）由 cc-rs 编：它拿这个值写目标文件的最低系统版本。不设时会跟 runner 上
# 最新 SDK（如 26.5）走，链接到 15.0 会刷 "was built for newer 'iOS-simulator' version"
# 警告，产物与部署目标也不一致。显式给 15.0，调用方已有值时以调用方为准。
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"

# macOS 自带的 bash 是 3.2：这里不用关联数组、不用空数组展开（set -u 下会炸），
# release 开关用字符串而不是数组。
profile=release
release_flag=--release
if [[ ${1:-} == --debug ]]; then
  profile=debug
  release_flag=
  shift
fi
if (( $# > 0 )); then
  printf 'error: 未知参数：%s\n用法：ios/build-xcframework.sh [--debug]\n' "$*" >&2
  exit 2
fi

fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '==> %s\n' "$*"; }

# ---- 1. 工具链 ----
command -v cargo >/dev/null 2>&1 || fail '找不到 cargo：先装 Rust（版本见 rust-toolchain.toml）'
command -v rustup >/dev/null 2>&1 || fail '找不到 rustup：本项目的 target 由 rustup 管'
command -v lipo >/dev/null 2>&1 || fail '找不到 lipo：需要 Xcode 自带的命令行工具'
command -v xcodebuild >/dev/null 2>&1 \
  || fail '找不到 xcodebuild：合成 xcframework 需要 macOS + Xcode（sudo xcode-select -s /Applications/Xcode.app）'
xcodebuild -version >/dev/null 2>&1 \
  || fail 'xcodebuild 跑不起来（常见原因：只装了 Command Line Tools）。执行 sudo xcode-select -s /Applications/Xcode.app/Contents/Developer'

# ---- 2. 两个 Rust target 都要在 ----
installed=$(rustup target list --installed)
missing=()
for target in "$DEVICE_TARGET" "$SIM_TARGET"; do
  if ! grep -qxF -- "$target" <<<"$installed"; then
    missing+=("$target")
  fi
done
if (( ${#missing[@]} > 0 )); then
  printf 'error: 缺 Rust target：%s\n' "${missing[*]}" >&2
  printf '先运行：\n\n    rustup target add %s\n\n' "${missing[*]}" >&2
  exit 1
fi

# ---- 3. 编静态库 ----
build_staticlib() {
  local target=$1
  note "cargo build --lib --target $target --locked $release_flag"
  if cargo build --lib --target "$target" --locked $release_flag; then
    return 0
  fi
  # Cargo.toml 的 crate-type 里还有 cdylib，而 iOS 设备不允许动态库：那一支的链接会失败。
  # 只把 staticlib 单独编一次，不碰 Cargo.toml。
  note 'cargo build 失败，改为只编静态库：cargo rustc --lib --crate-type staticlib'
  cargo rustc --lib --target "$target" --locked $release_flag --crate-type staticlib
}

build_staticlib "$DEVICE_TARGET"
build_staticlib "$SIM_TARGET"

DEVICE_LIB="target/$DEVICE_TARGET/$profile/libnyarl.a"
SIM_LIB="target/$SIM_TARGET/$profile/libnyarl.a"

for lib in "$DEVICE_LIB" "$SIM_LIB"; do
  [[ -f $lib ]] || fail "没产出 ${lib}：cargo 说成功却没生成静态库，检查 Cargo.toml 的 [lib] crate-type 是否含 staticlib"
  archs=$(lipo -info "$lib" 2>&1) || fail "lipo 读不了 ${lib}：${archs}"
  case $archs in
    *arm64*) note "${lib}（${archs}）" ;;
    *) fail "${lib} 不是 arm64：${archs}" ;;
  esac
done

# ---- 4. 合成 xcframework ----
case $OUTPUT_REL in
  target/ios/Nyarl.xcframework) ;;
  *) fail "内部不一致：输出路径是 ${OUTPUT_REL}，不是预期的 target/ios/Nyarl.xcframework" ;;
esac
mkdir -p target/ios
rm -rf -- "$OUTPUT_REL"
note "xcodebuild -create-xcframework -library $DEVICE_LIB -library $SIM_LIB -output $OUTPUT_REL"
xcodebuild -create-xcframework \
  -library "$DEVICE_LIB" \
  -library "$SIM_LIB" \
  -output "$OUTPUT_REL"

# ---- 5. 校验产物 ----
[[ -f $OUTPUT_REL/Info.plist ]] || fail "$OUTPUT_REL 里没有 Info.plist，xcframework 没生成完整"
slices=$(find "$OUTPUT_REL" -name libnyarl.a -type f | wc -l | tr -d ' ')
[[ $slices == 2 ]] || fail "$OUTPUT_REL 里应有 2 个 libnyarl.a（device + 模拟器），实际 $slices 个"

printf '\nNyarl.xcframework 就绪：%s\n' "$OUTPUT_REL"
printf '  device: %s\n' "$DEVICE_LIB"
printf '  sim:    %s\n' "$SIM_LIB"
printf '下一步：xcodegen generate --spec ios/project.yml（工程从这里链接）\n'
