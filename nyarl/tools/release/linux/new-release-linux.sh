#!/bin/sh
# new-release-linux.sh — build nyarl for Linux and package it as a .deb and/or
# an AppImage.
#
# Skeleton for CI and release hosts. The script downloads nothing: dpkg-deb,
# appimagetool, gzip, base64 and the Rust toolchain must already be installed.
# Runtime dependencies of the packaged application are expressed as system
# package names in the .deb control file and are never vendored here.
#
# See README.md in this directory for the apt package list and for the steps
# that could not be verified without a Linux host.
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
usage: new-release-linux.sh [options]

Build the nyarl release binaries for Linux and package them.

Options:
  --format deb|appimage|all    Package to produce. Default: deb.
  --output-directory PATH      Artifact directory. Default: <crate>/dist
  --arch auto|amd64|arm64      Package architecture. Default: auto (uname -m).
  --target TRIPLE              Cargo target triple. Default: host triple.
  --maintainer "Name <mail>"   Debian Maintainer field. Default:
                               $NYARL_DEB_MAINTAINER, else a placeholder that
                               is reported on stderr.
  --appimage-tool PATH         appimagetool executable. Default:
                               $NYARL_APPIMAGETOOL, else a PATH lookup.
  --skip-build                 Package the existing release binaries.
  --offline                    Add --offline to cargo. Default: $NYARL_CARGO_OFFLINE.
  --staging-directory PATH     Use this empty directory instead of mktemp.
  --keep-staging               Keep and print the staging directory.
  -h, --help                   Print this help.

Environment:
  NYARL_DEB_MAINTAINER, NYARL_APPIMAGETOOL, NYARL_CARGO_OFFLINE
  SOURCE_DATE_EPOCH            Clamp staged file mtimes for repeatable output.
  NYARL_PACKAGING_ALLOW_FOREIGN_HOST
                               1 to skip the Linux host check. The artifacts are
                               then only good for inspecting the package layout.

Layout inputs (optional, each falls back to a generated minimal file):
  linux/desktop/nyarl.desktop  Desktop entry.
  linux/man/<name>.1           Man pages for nyarl, nyarl-gui, nyarl-relay.
  assets/nyarl-256.png         Icon; assets/nyarl-256.png.b64 is decoded when
                               the PNG is absent.

Output: <output-directory>/nyarl_<version>_<arch>.deb,
        <output-directory>/nyarl-<version>-<appimage-arch>.AppImage,
        <output-directory>/SHA256SUMS covering whatever was produced.
USAGE
}

format=deb
output_directory=
arch=auto
target=
maintainer=${NYARL_DEB_MAINTAINER:-}
appimage_tool=${NYARL_APPIMAGETOOL:-}
skip_build=0
cargo_offline=${NYARL_CARGO_OFFLINE:-0}
staging_directory=
keep_staging=0

while [ "$#" -gt 0 ]; do
    case $1 in
    --format) [ "$#" -ge 2 ] || die "--format requires a value"; format=$2; shift 2 ;;
    --output-directory) [ "$#" -ge 2 ] || die "--output-directory requires a value"; output_directory=$2; shift 2 ;;
    --arch) [ "$#" -ge 2 ] || die "--arch requires a value"; arch=$2; shift 2 ;;
    --target) [ "$#" -ge 2 ] || die "--target requires a value"; target=$2; shift 2 ;;
    --maintainer) [ "$#" -ge 2 ] || die "--maintainer requires a value"; maintainer=$2; shift 2 ;;
    --appimage-tool) [ "$#" -ge 2 ] || die "--appimage-tool requires a value"; appimage_tool=$2; shift 2 ;;
    --skip-build) skip_build=1; shift ;;
    --offline) cargo_offline=1; shift ;;
    --staging-directory) [ "$#" -ge 2 ] || die "--staging-directory requires a value"; staging_directory=$2; shift 2 ;;
    --keep-staging) keep_staging=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
    esac
done

case $format in
deb | appimage | all) ;;
*) die "--format must be deb, appimage, or all (got $format)" ;;
esac

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../../.." && pwd)
[ -f "$root/Cargo.toml" ] || die "expected a Cargo.toml at $root"

kernel=$(uname -s)
machine=$(uname -m)
case $kernel in
Linux) ;;
*)
    if [ "${NYARL_PACKAGING_ALLOW_FOREIGN_HOST:-0}" = 1 ]; then
        warn "host is $kernel, not Linux: artifacts are for layout inspection only"
    else
        die "host is $kernel; run this on Linux, or set NYARL_PACKAGING_ALLOW_FOREIGN_HOST=1 to inspect the package layout"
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

case $arch in
auto)
    case $machine in
    x86_64 | amd64) package_arch=amd64; appimage_arch=x86_64 ;;
    aarch64 | arm64) package_arch=arm64; appimage_arch=aarch64 ;;
    *) die "unsupported machine $machine; pass --arch amd64 or --arch arm64" ;;
    esac
    ;;
amd64) package_arch=amd64; appimage_arch=x86_64 ;;
arm64) package_arch=arm64; appimage_arch=aarch64 ;;
*) die "--arch must be auto, amd64, or arm64 (got $arch)" ;;
esac

read_version

target_directory=${CARGO_TARGET_DIR:-$root/target}
if [ -n "$target" ]; then
    binary_directory=$target_directory/$target/release
else
    binary_directory=$target_directory/release
fi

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
    staging_root=$(mktemp -d "${TMPDIR:-/tmp}/nyarl-linux-packaging.XXXXXXXX") ||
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

payload_root=$staging_root/payload
payload_bin=$payload_root/usr/bin
payload_share=$payload_root/usr/share
icon_path=$payload_share/icons/hicolor/256x256/apps/nyarl.png
artifacts=

note "nyarl $version, package arch $package_arch, host $kernel $machine"
note "crate $root"
note "output $output_directory"

build_binaries() {
    if [ "$skip_build" = 1 ]; then
        note "skipping cargo build (--skip-build)"
    else
        require cargo "install the pinned 1.96.0 toolchain"
        set -- build --release --locked --bins
        if [ -n "$target" ]; then
            set -- "$@" --target "$target"
        fi
        if [ "$cargo_offline" = 1 ]; then
            set -- "$@" --offline
        fi
        note "cargo $*"
        (cd "$root" && cargo "$@")
    fi
    for name in nyarl nyarl-gui nyarl-relay; do
        [ -f "$binary_directory/$name" ] || die "missing release binary: $binary_directory/$name"
        [ -x "$binary_directory/$name" ] || die "release binary is not executable: $binary_directory/$name"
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

stage_icon() {
    source_icon=$root/tools/release/assets/nyarl-256.png
    source_blob=$root/tools/release/assets/nyarl-256.png.b64
    if [ -f "$source_icon" ]; then
        install -m 0644 "$source_icon" "$icon_path"
    elif [ -f "$source_blob" ]; then
        require base64 "coreutils"
        decode_base64 "$source_blob" "$icon_path" ||
            die "could not decode $source_blob"
        chmod 0644 "$icon_path"
    else
        die "no icon: expected $source_icon or $source_blob"
    fi
    magic=$(head -c 8 -- "$icon_path" | od -An -tx1 | tr -d ' \n')
    [ "$magic" = 89504e470d0a1a0a ] || die "not a PNG: $icon_path"
}

stage_desktop_file() {
    entry=$payload_share/applications/nyarl.desktop
    source_entry=$here/desktop/nyarl.desktop
    if [ -f "$source_entry" ]; then
        install -m 0644 "$source_entry" "$entry"
    else
        cat >"$entry" <<'DESKTOP'
[Desktop Entry]
Type=Application
Version=1.5
Name=Nyarl
GenericName=Encrypted group chat
Comment=End-to-end encrypted group chat for small groups
Exec=nyarl-gui
TryExec=nyarl-gui
Icon=nyarl
Terminal=false
Categories=Network;Chat;InstantMessaging;
Keywords=nyarl;chat;encrypted;p2p;mls;
StartupWMClass=nyarl-gui
DESKTOP
        chmod 0644 "$entry"
    fi
}

generate_man_page() {
    case $1 in
    nyarl)
        cat <<MAN
.TH NYARL 1 "$version" "nyarl $version" "User Commands"
.SH NAME
nyarl \- Nyarl group chat command line client
.SH SYNOPSIS
.B nyarl
.RI [ options ]
.br
.B nyarl
.B group
.I subcommand
.RI [ args ]
.SH DESCRIPTION
Nyarl is an end-to-end encrypted group chat for small groups.
.B nyarl
is the command line client: it creates a room, joins a room from a one-time
invitation code, and runs the text session. Inside a session, commands start
with a slash.
.SH OPTIONS
.TP
.BI \-\-data\-root " PATH"
Directory for logs, state files, and room data. Also read from
.BR NYARL_DATA_ROOT .
.TP
.B \-\-version
Print the version and exit.
.TP
.B \-\-help
Print the usage summary and exit.
.SH COMMANDS
.TP
.B group create
Create a room and print invitation codes.
.TP
.B group join
Join a room with an invitation code.
.TP
.B group list
List saved rooms.
.SH FILES
.TP
.I data root
Room data, logs, and state. Defaults to the platform user data directory
unless
.B \-\-data\-root
or
.B NYARL_DATA_ROOT
is set.
.SH SEE ALSO
.BR nyarl-gui (1),
.BR nyarl-relay (1)
MAN
        ;;
    nyarl-gui)
        cat <<MAN
.TH NYARL-GUI 1 "$version" "nyarl $version" "User Commands"
.SH NAME
nyarl-gui \- Nyarl desktop client
.SH SYNOPSIS
.B nyarl-gui
.RI [ \-\-version | \-\-help ]
.SH DESCRIPTION
Desktop front end for Nyarl, an end-to-end encrypted group chat for small
groups. It shares the data root with
.BR nyarl (1),
so rooms created or joined on one front end appear in the other.
.SH OPTIONS
.TP
.B \-\-version
Print the version and exit.
.TP
.B \-\-help
Print the usage summary and exit.
.SH ENVIRONMENT
.TP
.B NYARL_DATA_ROOT
Data root override. Without it the platform user data directory is used.
.SH SEE ALSO
.BR nyarl (1),
.BR nyarl-relay (1)
MAN
        ;;
    nyarl-relay)
        cat <<MAN
.TH NYARL-RELAY 1 "$version" "nyarl $version" "User Commands"
.SH NAME
nyarl-relay \- Nyarl group message relay
.SH SYNOPSIS
.B nyarl-relay
.RI [ \-\-data\-root " PATH" ]
.B \-\-board
.RI [ PORT | IP:PORT ]
.SH DESCRIPTION
Relay that forwards ciphertext between the members of a room and stores the
ciphertext of a message until the room's devices have acknowledged it. The
default port is 9000. A deployment unit is available in
.I deploy/relay/
in the source tree.
.SH OPTIONS
.TP
.BI \-\-data\-root " PATH"
Directory for relay state. Also read from
.BR NYARL_DATA_ROOT .
.TP
.BI \-\-board " PORT"
Listen port or
.IR IP:PORT .
.SH SEE ALSO
.BR nyarl (1),
.BR nyarl-gui (1)
MAN
        ;;
    *) die "internal: no man page template for $1" ;;
    esac
}

stage_man_pages() {
    require gzip "gzip"
    mkdir -p -- "$staging_root/man" "$payload_share/man/man1"
    for name in nyarl nyarl-gui nyarl-relay; do
        page=$staging_root/man/$name.1
        if [ -f "$here/man/$name.1" ]; then
            install -m 0644 "$here/man/$name.1" "$page"
        else
            generate_man_page "$name" >"$page"
            chmod 0644 "$page"
        fi
        gzip -9 -n -c "$page" >"$payload_share/man/man1/$name.1.gz"
        chmod 0644 "$payload_share/man/man1/$name.1.gz"
    done
}

stage_copyright() {
    destination=$payload_share/doc/nyarl/copyright
    for candidate in "$root/LICENSE" "$root/LICENSE.md" "$root/COPYING"; do
        if [ -f "$candidate" ]; then
            install -m 0644 "$candidate" "$destination"
            return 0
        fi
    done
    cat >"$destination" <<COPYRIGHT
Nyarl $version

The source tree contains no LICENSE or COPYING file, so this package ships no
license text. Consult the distribution notes or the upstream source tree for
the terms that apply.
COPYRIGHT
    chmod 0644 "$destination"
}

stage_payload() {
    mkdir -p -- "$payload_bin" "$payload_share/applications" \
        "$payload_share/icons/hicolor/256x256/apps" "$payload_share/man/man1" \
        "$payload_share/doc/nyarl"
    for name in nyarl nyarl-gui nyarl-relay; do
        install -m 0755 "$binary_directory/$name" "$payload_bin/$name"
    done
    stage_desktop_file
    stage_icon
    stage_man_pages
    stage_copyright
}

sanitize_mtimes() {
    [ -n "${SOURCE_DATE_EPOCH:-}" ] || return 0
    # touch -t reads local time while the stamp is UTC, so pin TZ for the touch.
    stamp=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null) ||
        stamp=$(date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S) ||
        die "could not format SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
    TZ=UTC0 find "$1" -exec touch -t "$stamp" {} + || die "could not clamp mtimes in $1"
}

write_control_file() {
    if [ -z "$maintainer" ]; then
        maintainer='Nyarl Release <nyarl-release@example.invalid>'
        warn "no --maintainer and no NYARL_DEB_MAINTAINER: using the placeholder '$maintainer'"
    fi
    installed_size=$(du -sk "$payload_root" | awk '{print $1}')
    cat >"$1" <<CONTROL
Package: nyarl
Version: $version
Architecture: $package_arch
Maintainer: $maintainer
Installed-Size: $installed_size
Section: net
Priority: optional
Depends: libc6 (>= 2.31), libx11-6, libxkbcommon0, libxkbcommon-x11-0, libxcursor1, libxrandr2, libxi6, libwayland-client0, libfontconfig1, libfreetype6, libgl1, libegl1
Description: end-to-end encrypted group chat for small groups
 Nyarl is an end-to-end encrypted group chat for small groups. Members join
 with one-time invitation codes and reach each other through a relay, so no
 member has to open an inbound port.
 .
 This package installs the desktop client (nyarl-gui), the command line
 client (nyarl), and the relay (nyarl-relay).
CONTROL
    chmod 0644 "$1"
}

write_md5sums() {
    directory=$1
    if command -v md5sum >/dev/null 2>&1; then
        # Debian md5sums is "<hash>  <path>". Hosts whose md5sum defaults to
        # binary mode emit "<hash> *<path>"; normalize so dpkg can parse it.
        (cd "$directory" && find usr -type f -exec md5sum {} + |
            LC_ALL=C sed 's/^\([0-9a-f]\{32\}\) [ *]/\1  /' |
            LC_ALL=C sort -k2 >DEBIAN/md5sums) ||
            die "could not write $directory/DEBIAN/md5sums"
        chmod 0644 "$directory/DEBIAN/md5sums"
    else
        warn "md5sum not found: the .deb ships no DEBIAN/md5sums"
    fi
}

build_deb() {
    require dpkg-deb "apt-get install dpkg-dev"
    deb_root=$staging_root/deb
    deb_name=nyarl_${version}_${package_arch}.deb
    mkdir -p -- "$deb_root/DEBIAN"
    cp -R -- "$payload_root/usr" "$deb_root/usr"
    write_control_file "$deb_root/DEBIAN/control"
    write_md5sums "$deb_root"
    chmod 0755 "$deb_root/DEBIAN"
    sanitize_mtimes "$deb_root"
    note "dpkg-deb --build $deb_root"
    if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
        dpkg-deb --root-owner-group --build "$deb_root" "$output_directory/$deb_name" >/dev/null
    else
        warn "dpkg-deb has no --root-owner-group: file ownership comes from this user"
        dpkg-deb --build "$deb_root" "$output_directory/$deb_name" >/dev/null
    fi
    [ -s "$output_directory/$deb_name" ] || die "dpkg-deb produced no output"
    artifacts="${artifacts}${artifacts:+ }$deb_name"
    note "wrote $output_directory/$deb_name"
}

resolve_appimage_tool() {
    if [ -n "$appimage_tool" ]; then
        [ -x "$appimage_tool" ] || die "--appimage-tool is not executable: $appimage_tool"
        printf '%s\n' "$appimage_tool"
        return 0
    fi
    found=$(command -v appimagetool || true)
    [ -n "$found" ] || die "appimagetool not found (--appimage-tool PATH, or install it from your distribution; this script never downloads it)"
    printf '%s\n' "$found"
}

build_appimage() {
    tool=$(resolve_appimage_tool)
    appimage_name=nyarl-${version}-${appimage_arch}.AppImage
    appdir=$staging_root/appdir
    mkdir -p -- "$appdir"
    cp -R -- "$payload_root/usr" "$appdir/usr"
    install -m 0644 "$payload_share/applications/nyarl.desktop" "$appdir/nyarl.desktop"
    install -m 0644 "$icon_path" "$appdir/nyarl.png"
    cat >"$appdir/AppRun" <<'APPRUN'
#!/bin/sh
# AppImage entry point: the desktop client.
set -eu
here=${APPDIR:-$(dirname "$(readlink -f "$0")")}
exec "$here/usr/bin/nyarl-gui" "$@"
APPRUN
    chmod 0755 "$appdir/AppRun"
    sanitize_mtimes "$appdir"
    set -- "$tool"
    case $tool in
    *.AppImage) set -- "$@" --appimage-extract-and-run ;;
    esac
    set -- "$@" --no-appstream "$appdir" "$output_directory/$appimage_name"
    note "appimagetool (ARCH=$appimage_arch)"
    (cd "$staging_root" && ARCH="$appimage_arch" "$@") >&2
    [ -s "$output_directory/$appimage_name" ] || die "appimagetool produced no output"
    chmod 0755 "$output_directory/$appimage_name"
    artifacts="${artifacts}${artifacts:+ }$appimage_name"
    note "wrote $output_directory/$appimage_name"
}

write_checksums() {
    [ -n "$artifacts" ] || return 0
    if ! command -v sha256sum >/dev/null 2>&1; then
        warn "sha256sum not found: no SHA256SUMS was written"
        return 0
    fi
    # Same "<hash>  <path>" format as New-ReleaseChecksums.ps1, sorted by path.
    (
        cd "$output_directory"
        for artifact in $artifacts; do
            sha256sum -- "$artifact"
        done | LC_ALL=C sed 's/^\([0-9a-f]\{64\}\) [ *]/\1  /' | LC_ALL=C sort -k2 \
            >SHA256SUMS
    ) || die "could not write $output_directory/SHA256SUMS"
    if ! (cd "$output_directory" && sha256sum --check --strict SHA256SUMS); then
        die "SHA256SUMS does not match the artifacts in $output_directory"
    fi
    note "wrote $output_directory/SHA256SUMS"
}

build_binaries
stage_payload
case $format in
deb) build_deb ;;
appimage) build_appimage ;;
all) build_deb; build_appimage ;;
esac
write_checksums

printf 'nyarl %s (%s) built on %s %s\n' "$version" "$package_arch" "$kernel" "$machine"
printf 'artifacts in %s:\n' "$output_directory"
for artifact in $artifacts; do
    printf '  %s\n' "$artifact"
done
printf 'unsigned: no dpkg signature, no AppImage signature.\n'
if [ "$keep_staging" = 1 ] || [ -n "$staging_directory" ]; then
    printf 'staging tree: %s\n' "$staging_root"
fi
