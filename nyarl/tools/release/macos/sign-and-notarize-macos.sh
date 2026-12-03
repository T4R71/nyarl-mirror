#!/bin/sh
# sign-and-notarize-macos.sh — Developer ID sign, notarize, and staple Nyarl.app.
#
# Every credential comes from the environment and is required: nothing is
# hardcoded and no default keychain profile is assumed. A missing parameter is
# named in the error message and the script exits non-zero before it touches
# the bundle.
#
#   NYARL_MACOS_SIGNING_IDENTITY   e.g. 'Developer ID Application: Name (TEAMID)'
#   NYARL_NOTARY_KEYCHAIN_PROFILE  profile created with
#                                  'xcrun notarytool store-credentials'
#   or all three of
#   NYARL_APPLE_ID, NYARL_APPLE_TEAM_ID, NYARL_APPLE_APP_PASSWORD
#
# The app-specific password is handed to notarytool as @env:, so it never
# appears on a command line or in this script's output.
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
usage: sign-and-notarize-macos.sh --app PATH [options]

Sign Nyarl.app with a Developer ID identity, submit it to the Apple notary
service, staple the ticket, and verify the result.

Options:
  --app PATH                   Bundle to sign. Required.
  --output-directory PATH      Where the .zip and notarization.json go.
                               Default: the directory above the bundle, so the
                               stapled archive replaces the
                               <release-name>.zip that new-release-macos.sh
                               wrote next to it.
  --zip-name FILE              Archive file name. Default: <release-name>.zip
                               when the directory above the bundle is used,
                               otherwise <bundle>.zip.
  --entitlements PATH          Entitlements plist for the main executable.
  --keychain PATH              Keychain that holds the signing identity.
  --sign-only                  Sign and verify; skip notarization and stapling.
  --no-timestamp               Sign without a trusted timestamp (offline hosts).
  -h, --help                   Print this help.

Environment:
  NYARL_MACOS_SIGNING_IDENTITY  Required. Certificate common name.
  NYARL_MACOS_ENTITLEMENTS      Default for --entitlements.
  NYARL_MACOS_KEYCHAIN          Default for --keychain.
  NYARL_NOTARY_KEYCHAIN_PROFILE Use this stored notarytool profile.
  NYARL_APPLE_ID                Apple ID, when no profile is used.
  NYARL_APPLE_TEAM_ID           Team ID, when no profile is used.
  NYARL_APPLE_APP_PASSWORD      App-specific password, read by notarytool via
                                @env: and never printed.

Order of operations: sign the binaries in Contents/MacOS, sign the bundle,
verify, zip, submit, wait, staple, verify, re-zip the stapled bundle.
USAGE
}

app=
output_directory=
zip_name=
entitlements=${NYARL_MACOS_ENTITLEMENTS:-}
keychain=${NYARL_MACOS_KEYCHAIN:-}
sign_only=0
timestamp=1

while [ "$#" -gt 0 ]; do
    case $1 in
    --app) [ "$#" -ge 2 ] || die "--app requires a value"; app=$2; shift 2 ;;
    --output-directory) [ "$#" -ge 2 ] || die "--output-directory requires a value"; output_directory=$2; shift 2 ;;
    --zip-name) [ "$#" -ge 2 ] || die "--zip-name requires a value"; zip_name=$2; shift 2 ;;
    --entitlements) [ "$#" -ge 2 ] || die "--entitlements requires a value"; entitlements=$2; shift 2 ;;
    --keychain) [ "$#" -ge 2 ] || die "--keychain requires a value"; keychain=$2; shift 2 ;;
    --sign-only) sign_only=1; shift ;;
    --no-timestamp) timestamp=0; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
    esac
done

[ -n "$app" ] || die "--app is required (try --help)"
[ -d "$app" ] || die "no such bundle: $app"
[ -f "$app/Contents/Info.plist" ] || die "not an app bundle (no Contents/Info.plist): $app"
[ -d "$app/Contents/MacOS" ] || die "not an app bundle (no Contents/MacOS): $app"
macos_dir=$app/Contents/MacOS

identity=${NYARL_MACOS_SIGNING_IDENTITY:-}
[ -n "$identity" ] || die "NYARL_MACOS_SIGNING_IDENTITY is not set (e.g. 'Developer ID Application: Name (TEAMID)')"

if [ -n "$entitlements" ] && [ ! -f "$entitlements" ]; then
    die "no such entitlements file: $entitlements"
fi

profile=${NYARL_NOTARY_KEYCHAIN_PROFILE:-}
if [ "$sign_only" = 0 ] && [ -z "$profile" ]; then
    [ -n "${NYARL_APPLE_ID:-}" ] ||
        die "set NYARL_NOTARY_KEYCHAIN_PROFILE, or NYARL_APPLE_ID together with NYARL_APPLE_TEAM_ID and NYARL_APPLE_APP_PASSWORD"
    [ -n "${NYARL_APPLE_TEAM_ID:-}" ] || die "NYARL_APPLE_TEAM_ID is not set"
    [ -n "${NYARL_APPLE_APP_PASSWORD:-}" ] || die "NYARL_APPLE_APP_PASSWORD is not set"
fi

case $(uname -s) in
Darwin) ;;
*) die "codesign, notarytool, and stapler exist only on macOS (host is $(uname -s))" ;;
esac

if [ -z "$output_directory" ]; then
    bundle_parent=$(CDPATH= cd -- "$app/.." && pwd)
    output_directory=$(CDPATH= cd -- "$bundle_parent/.." && pwd)
    [ -n "$zip_name" ] || zip_name=$(basename -- "$bundle_parent").zip
else
    mkdir -p -- "$output_directory"
    output_directory=$(CDPATH= cd -- "$output_directory" && pwd)
    [ -n "$zip_name" ] || zip_name=$(basename -- "$app" .app).zip
fi
zip_path=$output_directory/$zip_name

require codesign "install Xcode command line tools"
if [ "$sign_only" = 0 ]; then
    require xcrun "install Xcode command line tools"
    require ditto "install Xcode command line tools"
fi

# codesign options are assembled argument by argument so paths with spaces
# survive. $* is only used for the progress line.
sign_target() {
    sign_path=$1
    set -- --force --options runtime
    if [ "$timestamp" = 1 ]; then set -- "$@" --timestamp; fi
    if [ -n "$entitlements" ]; then set -- "$@" --entitlements "$entitlements"; fi
    if [ -n "$keychain" ]; then set -- "$@" --keychain "$keychain"; fi
    set -- "$@" --sign "$identity" "$sign_path"
    note "codesign $*"
    codesign "$@" || die "codesign failed for $sign_path"
}

# Nested code first, then the bundle that contains it.
for candidate in "$macos_dir"/*; do
    [ -f "$candidate" ] || continue
    sign_target "$candidate"
done
sign_target "$app"

note "codesign --verify --deep --strict"
codesign --verify --deep --strict --verbose=2 "$app" ||
    die "codesign --verify failed for $app"

if [ "$sign_only" = 1 ]; then
    note "signed only (--sign-only); notarization and stapling were skipped"
    printf 'signed %s\n' "$app"
    printf 'certificate: %s\n' "$identity"
    exit 0
fi

note "ditto -c -k --keepParent --sequesterRsrc $app $zip_path"
(cd "$(dirname -- "$app")" &&
    ditto -c -k --keepParent --sequesterRsrc "$(basename -- "$app")" "$zip_path") ||
    die "ditto could not create $zip_path"

if [ -n "$profile" ]; then
    note "xcrun notarytool submit $zip_path --keychain-profile <profile> --wait"
    submission=$(xcrun notarytool submit "$zip_path" --keychain-profile "$profile" \
        --wait --output-format json) || die "notarytool submit failed for $zip_path"
else
    note "xcrun notarytool submit $zip_path --apple-id <id> --team-id <team> --password @env: --wait"
    submission=$(xcrun notarytool submit "$zip_path" \
        --apple-id "$NYARL_APPLE_ID" \
        --team-id "$NYARL_APPLE_TEAM_ID" \
        --password "@env:NYARL_APPLE_APP_PASSWORD" \
        --wait --output-format json) || die "notarytool submit failed for $zip_path"
fi

printf '%s\n' "$submission" >"$output_directory/notarization.json"
submission_id=$(printf '%s\n' "$submission" |
    sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
status=$(printf '%s\n' "$submission" |
    sed -n 's/.*"status"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
note "notarization id: ${submission_id:-unknown}, status: ${status:-unknown}"

if [ "$status" != Accepted ]; then
    if [ -n "$profile" ]; then
        log_hint="xcrun notarytool log $submission_id --keychain-profile <profile>"
    else
        log_hint="xcrun notarytool log $submission_id --apple-id <id> --team-id <team> --password @env:NYARL_APPLE_APP_PASSWORD"
    fi
    die "notarization status is '${status:-unknown}'; inspect the log with: $log_hint"
fi

note "xcrun stapler staple $app"
xcrun stapler staple "$app" || die "stapler could not staple $app"
xcrun stapler validate "$app" || die "stapler validate failed for $app"

note "spctl --assess --type execute $app"
spctl --assess --type execute --verbose=2 "$app" ||
    die "Gatekeeper rejected $app after stapling"

# Re-zip so the distributed archive carries the stapled ticket.
note "ditto -c -k --keepParent --sequesterRsrc $app $zip_path (stapled)"
(cd "$(dirname -- "$app")" &&
    ditto -c -k --keepParent --sequesterRsrc "$(basename -- "$app")" "$zip_path") ||
    die "ditto could not re-create $zip_path"

printf 'signed and notarized %s\n' "$app"
printf 'certificate: %s\n' "$identity"
printf 'notarization: %s (%s)\n' "${status:-unknown}" "${submission_id:-unknown}"
printf 'distribution archive: %s\n' "$zip_path"
printf 'evidence: %s\n' "$output_directory/notarization.json"
