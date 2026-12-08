#!/usr/bin/env bash
# 用 xcodebuild 把 ios/project.yml 的 app 打成 .xcarchive，再导出 IPA。
#
# 只做 archive + export：真机切片（aarch64-apple-ios）已经由 ios/build-xcframework.sh
# 放进 target/ios/Nyarl.xcframework，本脚本不重复编 Rust 静态库。
#
# 用法（在 crate 根 nyarl/ 下）：
#   ios/build-xcframework.sh                                  # 先出 xcframework（含 device 切片）
#   ios/release-ios.sh --team-id ABCDE12345 --output dist/ios
#   ios/release-ios.sh --team-id ABCDE12345 --method app-store --output dist/ios
#
# 产物（都在 --output 目录下）：
#   NyarlRoom.xcarchive       archive 结果
#   ipa/NyarlRoom.ipa         导出的 IPA（结尾打印路径、大小、SHA256）
#   archive.log export.log    xcodebuild 的完整输出；失败时脚本另外打印最后 40 行
#
# 本文件不含任何认证信息：没有证书名、Apple ID、口令或描述文件。签名走 Xcode 里已登录
# 账号的 automatic signing（CODE_SIGN_STYLE=Automatic + --team-id 传进来的 DEVELOPMENT_TEAM）。
#
# 需要 macOS + Xcode。本文件在 Windows 上只过了 bash -n 与桩 xcodebuild 的试跑，没在
# 真机、真账号上跑过；没验到的部分见 ios/README.md 的「真机与上架」一节。

set -euo pipefail

# 被 bash 调用时取脚本自身位置；被 sh 调用（没有 BASH_SOURCE）时退回 $0。
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")/.." && pwd)
INVOKED_PWD=$PWD

XCFRAMEWORK_REL=target/ios/Nyarl.xcframework
DEVICE_SLICE_REL=$XCFRAMEWORK_REL/ios-arm64/libnyarl.a
PROJECT_REL=ios/NyarlRoom.xcodeproj
SPEC_REL=ios/project.yml
SCHEME=NyarlRoom

team_id=
method=development
output=

usage() {
  cat <<'TEXT'
用法：ios/release-ios.sh --team-id <TeamID> --output <目录> [--method <方法>]

  --team-id <TeamID>   Apple 开发者账号的 Team ID（10 位字母数字）。archive 的
                       DEVELOPMENT_TEAM 与 ExportOptions.plist 的 teamID 都用它。
  --method <方法>      导出方式：app-store | ad-hoc | development | enterprise，
                       默认 development。
  --output <目录>      .xcarchive、IPA 与 xcodebuild 日志放这里；不存在会创建。
                       相对路径按你执行命令时所在的目录解析。
  -h, --help           打印本段并退出。

前置：先跑 ios/build-xcframework.sh，产出 target/ios/Nyarl.xcframework 与它的 device 切片。
签名是 automatic：先在 Xcode → Settings → Accounts 登录开发者账号；脚本里不放任何证书、口令或 Apple ID。
TEXT
}

usage_err() {
  printf 'error: %s\n\n' "$*" >&2
  usage >&2
  exit 2
}

fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
note() { printf '==> %s\n' "$*"; }

# ---- 1. 参数 ----
while (( $# > 0 )); do
  case $1 in
    --team-id)
      (( $# >= 2 )) || usage_err '--team-id 后面缺少取值'
      team_id=$2
      shift 2
      ;;
    --method)
      (( $# >= 2 )) || usage_err '--method 后面缺少取值'
      method=$2
      shift 2
      ;;
    --output)
      (( $# >= 2 )) || usage_err '--output 后面缺少取值'
      output=$2
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage_err "不认识的参数：$1"
      ;;
  esac
done

[[ -n $team_id ]] || usage_err '缺少 --team-id'
[[ -n $output ]] || usage_err '缺少 --output'

case $method in
  app-store|ad-hoc|development|enterprise) ;;
  *) usage_err "--method 只接受 app-store / ad-hoc / development / enterprise，收到：${method}" ;;
esac

# Team ID 是 10 位字母数字。挡在生成 plist 之前：值要原样写进 XML，先确认它干净。
if [[ ${#team_id} -ne 10 || $team_id == *[!A-Za-z0-9]* ]]; then
  usage_err "--team-id 不像 Team ID：应为 10 位字母数字（Xcode → Settings → Accounts，或 developer.apple.com 的 Membership 页）。收到：${team_id}"
fi

# 相对路径按调用者的当前目录解析，之后再 cd 到 crate 根，避免目录含义漂移。
case $output in
  /*) ;;
  *) output=$INVOKED_PWD/$output ;;
esac

cd -- "$ROOT"

# ---- 2. 前置检查 ----
command -v xcodebuild >/dev/null 2>&1 \
  || fail '找不到 xcodebuild：archive 需要 macOS + Xcode（sudo xcode-select -s /Applications/Xcode.app/Contents/Developer）'
xcodebuild -version >/dev/null 2>&1 \
  || fail 'xcodebuild 跑不起来（常见原因：只装了 Command Line Tools）。执行 sudo xcode-select -s /Applications/Xcode.app/Contents/Developer'

[[ -f $XCFRAMEWORK_REL/Info.plist ]] \
  || fail "缺少 ${XCFRAMEWORK_REL}：先跑 ios/build-xcframework.sh（它编 device 与 Apple Silicon 模拟器两份 staticlib 再合成）"
# 真机 archive 只认 device 切片；xcframework 在但没有这条切片，说明脚本没跑完。
[[ -f $DEVICE_SLICE_REL ]] \
  || fail "${XCFRAMEWORK_REL} 里没有 device 切片（${DEVICE_SLICE_REL}）：重跑 ios/build-xcframework.sh"

# 工程是 xcodegen 的生成物，不入库（见 nyarl/.gitignore）。有 xcodegen 就按 spec 重新生成，
# 保证工程和 project.yml 一致；没有就用已有工程走 xcodebuild -project。
if command -v xcodegen >/dev/null 2>&1; then
  note "xcodegen generate --spec ${SPEC_REL}（按 spec 重写 ios/Info.plist：自定义键都写在 spec 的 info.properties 里）"
  xcodegen generate --spec "$SPEC_REL" \
    || fail "xcodegen 生成工程失败：先修 ${SPEC_REL}（它要求 ${XCFRAMEWORK_REL} 已存在，否则报依赖路径找不到）"
  [[ -d $PROJECT_REL ]] || fail "xcodegen 退出码是 0，但没生成 ${PROJECT_REL}"
elif [[ -d $PROJECT_REL ]]; then
  note "没有 xcodegen，用已有工程：${PROJECT_REL}（xcodebuild -project；它可能落后于 ${SPEC_REL}）"
else
  fail "没有 xcodegen，也没有 ${PROJECT_REL}：装 xcodegen 后跑 xcodegen generate --spec ${SPEC_REL}，或用 Xcode 打开 ${SPEC_REL} 生成工程；之后本脚本用 xcodebuild -project ${PROJECT_REL} 直接编它，不需要 xcodegen"
fi

mkdir -p -- "$output" || fail "建不了输出目录：${output}"

archive=$output/$SCHEME.xcarchive
ipa_dir=$output/ipa
archive_log=$output/archive.log
export_log=$output/export.log

# 只清本脚本自己产出的那两个路径，而且先确认它们确实是本脚本的形状：
# 形状不对就停下来让人自己看，不递归删别人的目录。
clean_archive() {
  local dir=$1
  [[ -n $dir && $dir == "$output"/* ]] || fail "内部不一致：archive 路径不在输出目录里：${dir}"
  [[ -e $dir ]] || return 0
  if [[ -d $dir && -f $dir/Info.plist && -d $dir/Products ]]; then
    note "删掉上一次的 archive：${dir}"
    rm -rf -- "$dir"
  else
    fail "${dir} 已存在但不是 .xcarchive（缺 Info.plist 或 Products）：换一个 --output，或自己确认后删掉它"
  fi
}

clean_ipa_dir() {
  local dir=$1
  [[ -n $dir && $dir == "$output"/* ]] || fail "内部不一致：导出目录不在输出目录里：${dir}"
  [[ -e $dir ]] || return 0
  [[ -d $dir ]] || fail "${dir} 已存在且不是目录：换一个 --output，或自己确认后删掉它"
  local extra
  extra=$(find "$dir" -mindepth 1 -maxdepth 1 ! -name '*.ipa' -print -quit)
  if [[ -n $extra ]]; then
    fail "${dir} 里有不是 .ipa 的东西（例如 ${extra}）：换一个 --output，或自己确认后清掉它（本脚本只删自己导出的 .ipa）"
  fi
  note "清掉上一次导出的 IPA：${dir}"
  rm -f -- "$dir"/*.ipa
}

# ---- 3. 临时 ExportOptions.plist ----
tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/nyarl-release.XXXXXX") || fail 'mktemp 失败：没有可写的临时目录'
export_opts=$tmp_dir/ExportOptions.plist
cleanup() {
  rm -f -- "$export_opts"
  rmdir -- "$tmp_dir" 2>/dev/null || true
}
# 中断也要把临时 plist 清掉：EXIT 负责清理，INT/TERM 先退出去让 EXIT 跑到。
trap cleanup EXIT
trap 'exit 130' INT TERM

# 四个键都是导出这一步必须的：方式是白名单、Team ID 只含字母数字，所以不会有 XML 转义问题。
# 这里不写任何证书、口令或 Apple ID。
cat >"$export_opts" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>method</key>
	<string>${method}</string>
	<key>teamID</key>
	<string>${team_id}</string>
	<key>signingStyle</key>
	<string>automatic</string>
	<key>stripSwiftSymbols</key>
	<true/>
</dict>
</plist>
PLIST

# xcodebuild 输出同时进日志与屏幕；失败时把最后 40 行单独打一遍（屏幕可能已经刷过去了）。
run_xcodebuild() {
  local log=$1
  shift
  note "xcodebuild $*"
  : >"$log"
  if xcodebuild "$@" 2>&1 | tee -a "$log"; then
    return 0
  fi
  printf '\n---- xcodebuild 失败，%s 的最后 40 行 ----\n' "$log" >&2
  tail -n 40 "$log" >&2
  printf -- '---- 结束 ----\n' >&2
  return 1
}

# ---- 4. archive ----
clean_archive "$archive"
clean_ipa_dir "$ipa_dir"

note "archive：Release / generic/platform=iOS，automatic signing，DEVELOPMENT_TEAM=${team_id}"
if ! run_xcodebuild "$archive_log" archive \
  -project "$PROJECT_REL" \
  -scheme "$SCHEME" \
  -configuration Release \
  -destination 'generic/platform=iOS' \
  -archivePath "$archive" \
  -derivedDataPath "$output/DerivedData" \
  -allowProvisioningUpdates \
  DEVELOPMENT_TEAM="$team_id" \
  CODE_SIGN_STYLE=Automatic; then
  fail "archive 失败：签名相关先看 Xcode → Settings → Accounts 是否登录了 Team ${team_id} 的账号（自动签名要从那里取证书和描述文件）；其它原因看上面 40 行与 ${archive_log}"
fi

[[ -d $archive ]] || fail "xcodebuild archive 退出码是 0，但没生成 ${archive}"

# ---- 5. 导出 IPA ----
note "exportArchive → ${ipa_dir}"
if ! run_xcodebuild "$export_log" -exportArchive \
  -archivePath "$archive" \
  -exportPath "$ipa_dir" \
  -exportOptionsPlist "$export_opts" \
  -allowProvisioningUpdates; then
  fail "导出 IPA 失败：method=${method}、teamID=${team_id}；证书/账号类型和 method 不匹配（例如企业计划账号才有的 enterprise）、描述文件里没有这台设备（ad-hoc）都会在这一步报错。完整输出见 ${export_log}"
fi

ipa=
for candidate in "$ipa_dir"/*.ipa; do
  [[ -f $candidate ]] || continue
  ipa=$candidate
  break
done
if [[ -z $ipa ]]; then
  printf '\n---- %s 里没有 .ipa，%s 的最后 40 行 ----\n' "$ipa_dir" "$export_log" >&2
  tail -n 40 "$export_log" >&2
  fail "导出目录里没有 .ipa：${ipa_dir}"
fi

# ---- 6. 结论 ----
bytes=$(wc -c <"$ipa" | tr -d ' ')
[[ -n $bytes ]] || fail "读不到 ${ipa} 的大小"

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    return 1
  fi
}
sha256=$(sha256_of "$ipa") || fail '找不到 shasum 或 sha256sum：算不出 SHA256（不会打印没算过的值）'

printf '\nIPA：      %s\n' "$ipa"
printf '大小：     %s（%s 字节）\n' "$(awk -v b="$bytes" 'BEGIN { printf "%.1f MiB", b / 1048576 }')" "$bytes"
printf 'SHA256：   %s\n' "$sha256"
printf 'xcarchive：%s\n' "$archive"

case $method in
  development) printf '\nmethod=development：只能装到该账号描述文件里登记的设备，签名到期后要重新导出。\n' ;;
  ad-hoc)      printf '\nmethod=ad-hoc：装到描述文件里登记的 UDID 设备；换成没登记的设备会直接安装失败。\n' ;;
  app-store)   printf '\nmethod=app-store：IPA 用于上传 App Store Connect（Xcode Organizer 或 Transporter），上传前要先在 App Store Connect 建好 app 记录。\n' ;;
  enterprise)  printf '\nmethod=enterprise：需要 Apple Developer Enterprise Program 账号，导出后走企业内部分发。\n' ;;
esac

# 本脚本不保管任何凭据，只说明凭据该放哪。
printf '\n本脚本不保存任何认证信息：没有证书名、Apple ID 或口令。\n'
printf '  自动签名用的是 Xcode → Settings → Accounts 里已登录的账号；没登录时 archive 会报找不到签名。\n'
printf '  以后要在命令行上传或做 macOS 侧公证，先用 xcrun notarytool store-credentials 建一个钥匙串 profile，\n'
printf '  再把 profile 名传给对应工具——凭据在钥匙串里，不进本仓库。\n'
