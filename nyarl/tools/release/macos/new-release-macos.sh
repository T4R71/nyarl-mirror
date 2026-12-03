#!/bin/sh
# new-release-macos.sh — build nyarl for macOS and assemble a .app bundle.
#
# Skeleton for CI and macOS release hosts. The script downloads nothing: the
# Rust toolchain, sips, iconutil and ditto must already be installed. Signing
# and notarization live in sign-and-notarize-macos.sh, because those steps need
# an Apple Developer ID identity and network access to Apple.
#
# See README.md in this directory for the toolchain setup and for the steps
# that could not be verified without a macOS host.
set -eu

program=$(basename -- "$0")

die() { printf '%s: %s\n' "$program" "$*" >&2; exit 1; }
warn() { printf '%s: warning: %s\n' "$program" "$*" >&2; }
note() { printf '%s: %s\n' "$program" "$*" >&2; }

require() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1${2:+ ($2)}"
}

usage() {
    cat <<'USAGE'
usage: new-release-macos.sh [options]

Build the nyarl release binaries for macOS and assemble Nyarl.app.

Options:
  --output-directory PATH      Artifact directory. Default: <crate>/dist
  --arch auto|arm64|x86_64|universal
                               Bundle architecture. Default: auto (uname -m).
                               universal builds both targets and joins them
                               with lipo.
  --target TRIPLE              Explicit single cargo target triple. Overrides
                               --arch.
  --bundle-id ID               CFBundleIdentifier. Default: $NYARL_BUNDLE_ID,
                               else org.nyarl.Nyarl with a warning.
  --skip-build                 Bundle the existing release binaries.
  --offline                    Add --offline to cargo. Default: $NYARL_CARGO_OFFLINE.
  --staging-directory PATH     Use this empty directory instead of mktemp.
  --keep-staging               Keep and print the staging directory.
  --no-zip                     Do not write the notarization .zip.
  -h, --help                   Print this help.

Environment:
  NYARL_BUNDLE_ID, NYARL_CARGO_OFFLINE, SOURCE_DATE_EPOCH
  NYARL_PACKAGING_ALLOW_FOREIGN_HOST
                               1 to skip the macOS host check. The bundle is
                               then only good for inspecting the layout.

Layout inputs (optional, each falls back to a generated file):
  assets/nyarl-256.png         Icon source; assets/nyarl-256.png.b64 is decoded
                               when the PNG is absent.

Output: <output-directory>/nyarl-<version>-macos-<arch>/Nyarl.app plus
        <output-directory>/nyarl-<version>-macos-<arch>.zip and SHA256SUMS.
The bundle is unsigned. Run sign-and-notarize-macos.sh on a macOS host with a
Developer ID identity to sign, notarize, and staple it.
USAGE
}

output_directory=
bundle_arch=auto
target=
bundle_id=${NYARL_BUNDLE_ID:-}
skip_build=0
cargo_offline=${NYARL_CARGO_OFFLINE:-0}
staging_directory=
keep_staging=0
zip_enabled=1

while [ "$#" -gt 0 ]; do
    case $1 in
    --output-directory) [ "$#" -ge 2 ] || die "--output-directory requires a value"; output_directory=$2; shift 2 ;;
    --arch) [ "$#" -ge 2 ] || die "--arch requires a value"; bundle_arch=$2; shift 2 ;;
    --target) [ "$#" -ge 2 ] || die "--target requires a value"; target=$2; shift 2 ;;
    --bundle-id) [ "$#" -ge 2 ] || die "--bundle-id requires a value"; bundle_id=$2; shift 2 ;;
    --skip-build) skip_build=1; shift ;;
    --offline) cargo_offline=1; shift ;;
    --staging-directory) [ "$#" -ge 2 ] || die "--staging-directory requires a value"; staging_directory=$2; shift 2 ;;
    --keep-staging) keep_staging=1; shift ;;
    --no-zip) zip_enabled=0; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
    esac
done

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../../.." && pwd)
[ -f "$root/Cargo.toml" ] || die "expected a Cargo.toml at $root"

kernel=$(uname -s)
machine=$(uname -m)
case $kernel in
Darwin) ;;
*)
    if [ "${NYARL_PACKAGING_ALLOW_FOREIGN_HOST:-0}" = 1 ]; then
        warn "host is $kernel, not Darwin: the bundle is for layout inspection only"
    else
        die "host is $kernel; run this on macOS, or set NYARL_PACKAGING_ALLOW_FOREIGN_HOST=1 to inspect the bundle layout"
    fi
    ;;
esac

read_version() {
    raw=$(awk '
        /^\[/ { package = ($0 == "[package]"); next }
        package && /^[[:space:]]*version[[:space:]]*=/ {
            line = $0
            sub(/^[^=]*=[[:space:]]*/, "", line)
            sub(/[[:space:]]*#.*/, "", line)
            print line
            exit
        }
    ' "$root/Cargo.toml")
    [ -n "$raw" ] || die "could not read the [package] version from $root/Cargo.toml"
    version=$(printf '%s' "$raw" | tr -d " \"'")
    case $version in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) die "unexpected [package] version in $root/Cargo.toml: $version" ;;
    esac
}
read_version

case $bundle_arch in
auto)
    case $machine in
    arm64) bundle_arch=arm64 ;;
    x86_64) bundle_arch=x86_64 ;;
    *) die "unsupported machine $machine; pass --arch arm64, --arch x86_64, or --arch universal" ;;
    esac
    ;;
arm64 | x86_64 | universal) ;;
*) die "--arch must be auto, arm64, x86_64, or universal (got $bundle_arch)" ;;
esac

if [ -n "$target" ]; then
    case $target in
    aarch64-apple-darwin) bundle_arch=arm64; build_targets=$target ;;
    x86_64-apple-darwin) bundle_arch=x86_64; build_targets=$target ;;
    *) die "--target must be aarch64-apple-darwin or x86_64-apple-darwin (got $target)" ;;
    esac
else
    case $bundle_arch in
    arm64) build_targets=aarch64-apple-darwin ;;
    x86_64) build_targets=x86_64-apple-darwin ;;
    universal) build_targets='aarch64-apple-darwin x86_64-apple-darwin' ;;
    esac
fi

if [ -z "$bundle_id" ]; then
    bundle_id=org.nyarl.Nyarl
    warn "no --bundle-id and no NYARL_BUNDLE_ID: using $bundle_id; set a reverse-DNS identifier this project controls before notarizing"
fi
case $bundle_id in
*[!A-Za-z0-9.-]* | .* | *. | *..*) die "--bundle-id is not a valid CFBundleIdentifier: $bundle_id" ;;
esac

target_directory=${CARGO_TARGET_DIR:-$root/target}

if [ -z "$output_directory" ]; then
    output_directory=$root/dist
fi
mkdir -p -- "$output_directory"
output_directory=$(CDPATH= cd -- "$output_directory" && pwd)

if [ -n "$staging_directory" ]; then
    mkdir -p -- "$staging_directory"
    staging_root=$(CDPATH= cd -- "$staging_directory" && pwd)
    [ -z "$(ls -A -- "$staging_root")" ] || die "--staging-directory must be empty: $staging_root"
    created_staging=0
else
    staging_root=$(mktemp -d "${TMPDIR:-/tmp}/nyarl-macos-packaging.XXXXXXXX") ||
        die "could not create a staging directory"
    created_staging=1
fi

cleanup() {
    status=$?
    trap - EXIT
    if [ "$created_staging" = 1 ] && [ "$keep_staging" != 1 ]; then
        rm -rf -- "$staging_root" || true
    fi
    exit "$status"
}
trap cleanup EXIT

bundle_dir=$staging_root/Nyarl.app
macos_dir=$bundle_dir/Contents/MacOS
resources_dir=$bundle_dir/Contents/Resources
release_name=nyarl-${version}-macos-${bundle_arch}
release_dir=$output_directory/$release_name

note "nyarl $version, bundle arch $bundle_arch, host $kernel $machine"
note "crate $root"
note "targets $build_targets"
note "output $output_directory"

build_binaries() {
    if [ "$skip_build" = 1 ]; then
        note "skipping cargo build (--skip-build)"
    else
        require cargo "install the pinned 1.96.0 toolchain"
        for build_target in $build_targets; do
            set -- build --release --locked --bins --target "$build_target"
            if [ "$cargo_offline" = 1 ]; then
                set -- "$@" --offline
            fi
            note "cargo $*"
            (cd "$root" && cargo "$@")
        done
    fi
    for build_target in $build_targets; do
        for name in nyarl nyarl-gui nyarl-relay; do
            candidate=$target_directory/$build_target/release/$name
            [ -f "$candidate" ] || die "missing release binary: $candidate"
            [ -x "$candidate" ] || die "release binary is not executable: $candidate"
        done
    done
}

decode_base64() {
    if base64 -d <"$1" >"$2" 2>/dev/null; then return 0; fi
    if base64 -D <"$1" >"$2" 2>/dev/null; then return 0; fi
    if command -v openssl >/dev/null 2>&1; then
        if tr -d '\r\n' <"$1" | openssl base64 -d -A >"$2" 2>/dev/null; then return 0; fi
    fi
    return 1
}

stage_icon_source() {
    source_icon=$root/tools/release/assets/nyarl-256.png
    source_blob=$root/tools/release/assets/nyarl-256.png.b64
    icon_source=$staging_root/icon-source.png
    if [ -f "$source_icon" ]; then
        install -m 0644 "$source_icon" "$icon_source"
    elif [ -f "$source_blob" ]; then
        require base64 "macOS ships base64"
        decode_base64 "$source_blob" "$icon_source" ||
            die "could not decode $source_blob"
        chmod 0644 "$icon_source"
    else
        die "no icon: expected $source_icon or $source_blob"
    fi
    magic=$(head -c 8 -- "$icon_source" | od -An -tx1 | tr -d ' \n')
    [ "$magic" = 89504e470d0a1a0a ] || die "not a PNG: $icon_source"
}

# iconutil takes an .iconset directory with fixed file names and sizes.
stage_icon() {
    if ! command -v sips >/dev/null 2>&1 || ! command -v iconutil >/dev/null 2>&1; then
        warn "sips/iconutil not found: the bundle ships no nyarl.icns"
        return 0
    fi
    stage_icon_source
    iconset=$staging_root/nyarl.iconset
    mkdir -p -- "$iconset"
    for size in 16 32 64 128 256 512 1024; do
        sips --setProperty format png --resampleHeightWidth "$size" "$size" \
            "$icon_source" --out "$staging_root/icon-$size.png" >/dev/null ||
            die "sips could not render a $size px icon"
    done
    install -m 0644 "$staging_root/icon-16.png" "$iconset/icon_16x16.png"
    install -m 0644 "$staging_root/icon-32.png" "$iconset/icon_16x16@2x.png"
    install -m 0644 "$staging_root/icon-32.png" "$iconset/icon_32x32.png"
    install -m 0644 "$staging_root/icon-64.png" "$iconset/icon_32x32@2x.png"
    install -m 0644 "$staging_root/icon-128.png" "$iconset/icon_128x128.png"
    install -m 0644 "$staging_root/icon-256.png" "$iconset/icon_128x128@2x.png"
    install -m 0644 "$staging_root/icon-256.png" "$iconset/icon_256x256.png"
    install -m 0644 "$staging_root/icon-512.png" "$iconset/icon_256x256@2x.png"
    install -m 0644 "$staging_root/icon-512.png" "$iconset/icon_512x512.png"
    install -m 0644 "$staging_root/icon-1024.png" "$iconset/icon_512x512@2x.png"
    iconutil --convert icns --output "$resources_dir/nyarl.icns" "$iconset" ||
        die "iconutil could not build nyarl.icns"
    chmod 0644 "$resources_dir/nyarl.icns"
}

write_info_plist() {
    cat >"$bundle_dir/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Nyarl</string>
    <key>CFBundleExecutable</key>
    <string>nyarl-gui</string>
    <key>CFBundleIconFile</key>
    <string>nyarl</string>
    <key>CFBundleIdentifier</key>
    <string>$bundle_id</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Nyarl</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>$version</string>
    <key>CFBundleSignature</key>
    <string>????</string>
    <key>CFBundleVersion</key>
    <string>$version</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.social-networking</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
PLIST
    chmod 0644 "$bundle_dir/Contents/Info.plist"
    if command -v plutil >/dev/null 2>&1; then
        plutil -lint "$bundle_dir/Contents/Info.plist" >/dev/null ||
            die "Info.plist failed plutil -lint"
    fi
}

stage_bundle() {
    mkdir -p -- "$macos_dir" "$resources_dir"
    printf 'APPL????' >"$bundle_dir/Contents/PkgInfo"
    chmod 0644 "$bundle_dir/Contents/PkgInfo"
    write_info_plist
    stage_icon

    if [ "$bundle_arch" = universal ]; then
        require lipo "install Xcode command line tools"
        for name in nyarl nyarl-gui nyarl-relay; do
            lipo -create -output "$macos_dir/$name" \
                "$target_directory/aarch64-apple-darwin/release/$name" \
                "$target_directory/x86_64-apple-darwin/release/$name" ||
                die "lipo could not combine $name"
            chmod 0755 "$macos_dir/$name"
        done
    else
        for name in nyarl nyarl-gui nyarl-relay; do
            install -m 0755 "$target_directory/$build_targets/release/$name" "$macos_dir/$name"
        done
    fi
}

sanitize_mtimes() {
    [ -n "${SOURCE_DATE_EPOCH:-}" ] || return 0
    # touch -t reads local time while the stamp is UTC, so pin TZ for the touch.
    stamp=$(date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null) ||
        stamp=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S) ||
        die "could not format SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
    TZ=UTC0 find "$1" -exec touch -t "$stamp" {} + || die "could not clamp mtimes in $1"
}

publish_bundle() {
    mkdir -p -- "$release_dir"
    case $release_dir in
    '' | / | */..) die "refusing to replace $release_dir" ;;
    esac
    if [ -e "$release_dir/Nyarl.app" ]; then
        # Only the bundle this run owns is replaced; the output directory may
        # hold other versions.
        rm -rf -- "$release_dir/Nyarl.app" || die "could not replace $release_dir/Nyarl.app"
    fi
    cp -R -- "$bundle_dir" "$release_dir/Nyarl.app"
    chmod 0755 "$release_dir/Nyarl.app/Contents/MacOS/nyarl-gui"
    note "wrote $release_dir/Nyarl.app"
}

write_zip() {
    [ "$zip_enabled" = 1 ] || return 0
    require ditto "install Xcode command line tools"
    (cd "$release_dir" && ditto -c -k --keepParent --sequesterRsrc Nyarl.app "../$release_name.zip") ||
        die "ditto could not create $output_directory/$release_name.zip"
    note "wrote $output_directory/$release_name.zip"
}

write_checksums() {
    [ "$zip_enabled" = 1 ] || return 0
    if command -v sha256sum >/dev/null 2>&1; then
        sha_tool=sha256sum
    elif command -v shasum >/dev/null 2>&1; then
        sha_tool=shasum
    else
        warn "no sha256sum or shasum: no SHA256SUMS was written"
        return 0
    fi
    (
        cd "$output_directory"
        if [ "$sha_tool" = sha256sum ]; then
            sha256sum -- "$release_name.zip"
        else
            shasum -a 256 -- "$release_name.zip" | awk '{print $1 "  " $2}'
        fi | LC_ALL=C sed 's/^\([0-9a-f]\{64\}\) [ *]/\1  /' | LC_ALL=C sort -k2 >SHA256SUMS
    ) || die "could not write $output_directory/SHA256SUMS"
    if [ "$sha_tool" = sha256sum ]; then
        (cd "$output_directory" && sha256sum -c SHA256SUMS) ||
            die "SHA256SUMS does not match the artifacts in $output_directory"
    else
        (cd "$output_directory" && shasum -a 256 -c SHA256SUMS) ||
            die "SHA256SUMS does not match the artifacts in $output_directory"
    fi
    note "wrote $output_directory/SHA256SUMS"
}

build_binaries
stage_bundle
publish_bundle
sanitize_mtimes "$release_dir/Nyarl.app"
write_zip
write_checksums

printf 'nyarl %s (%s) bundled on %s %s\n' "$version" "$bundle_arch" "$kernel" "$machine"
printf 'artifacts in %s:\n' "$output_directory"
printf '  %s/Nyarl.app\n' "$release_name"
if [ "$zip_enabled" = 1 ]; then
    printf '  %s.zip\n' "$release_name"
fi
printf 'unsigned: run sign-and-notarize-macos.sh before distributing.\n'
if [ "$keep_staging" = 1 ] || [ -n "$staging_directory" ]; then
    printf 'staging tree: %s\n' "$staging_root"
fi
