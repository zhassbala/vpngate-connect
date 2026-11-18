#!/bin/bash
# Build the Apple silicon release and, with Developer ID credentials, notarize it.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export PATH="$HOME/.cargo/bin:$PATH"
export MACOSX_DEPLOYMENT_TARGET=13.0
export SWIFT_MODULE_CACHE_PATH="$root/src-tauri/target/swift-module-cache"
unset CARGO_TARGET_DIR
out="$root/packaging/dist"
mkdir -p "$out"

identity=${DEVELOPER_ID:-}
if [[ -n "$identity" ]]; then
    [[ ${VPNGATE_TEAM_ID:-} =~ ^[A-Z0-9]{10}$ ]] || { echo "Set VPNGATE_TEAM_ID to the signing Team ID." >&2; exit 1; }
    [[ -n ${NOTARY_KEYCHAIN_PROFILE:-} ]] || { echo "Set NOTARY_KEYCHAIN_PROFILE for a release." >&2; exit 1; }
else
    unset VPNGATE_TEAM_ID
fi

/bin/bash scripts/build-macos-openvpn.sh
npm ci
npm --prefix apps/desktop ci
cargo build --release --locked --manifest-path src-tauri/Cargo.toml --bin helper
npm run tauri build -- --bundles app

# Finish the app Tauri reports so that path is also usable after packaging.
app="$root/src-tauri/target/release/bundle/macos/VPN Gate Connect.app"
macos="$app/Contents/MacOS"
contents="$app/Contents"
launcher="$contents/Library/LoginItems/VPN Gate Connect Login.app"
engine_dir=${VPNGATE_ENGINE_BUILD_DIR:-"$out/engine"}
mkdir -p "$contents/Library/LaunchDaemons" "$contents/Resources/Sources" "$launcher/Contents/MacOS"
cp src-tauri/target/release/helper "$macos/"
cp "$engine_dir/prefix/sbin/openvpn" "$macos/openvpn"
rm -f "$macos/render-config" "$macos/directory-worker"
cp packaging/helper.plist "$contents/Library/LaunchDaemons/app.vpngateconnect.helper.v1.plist"
cp packaging/login.plist "$launcher/Contents/Info.plist"
swiftc -O -target arm64-apple-macos13.0 -module-cache-path "$SWIFT_MODULE_CACHE_PATH" \
    -o "$launcher/Contents/MacOS/login" packaging/login.swift
cp packaging/NOTICE.txt "$contents/Resources/"
cp "$engine_dir"/sources/*.tar.gz "$engine_dir"/sources/*.txt "$contents/Resources/Sources/"
cp scripts/build-macos-openvpn.sh "$contents/Resources/Sources/"

for name in openvpn helper; do
    [[ -f "$macos/$name" && -x "$macos/$name" ]] || { echo "Missing executable: $macos/$name" >&2; exit 1; }
done

while IFS= read -r -d '' executable; do
    if ! /usr/bin/file "$executable" | grep -q 'Mach-O'; then continue; fi
    architectures=$(xcrun lipo -archs "$executable")
    minimum=$(xcrun vtool -show-build "$executable" | awk '$1 == "minos" {print $2}')
    if [[ "$architectures" != arm64 || -z "$minimum" ]] ||
        ! awk -v version="$minimum" 'BEGIN { exit !(version + 0 <= 13) }'; then
        echo "$executable must target Apple silicon and macOS 13 or earlier (found $architectures / $minimum)." >&2
        exit 1
    fi
    /usr/bin/otool -L "$executable" | awk 'NR > 1 && $1 !~ /^\/(usr\/lib|System\/Library)\// { print; unexpected = 1 } END {exit unexpected}'
done < <(find "$app" -type f -print0)

if [[ -z "$identity" ]]; then
    /usr/bin/codesign --force --deep --sign - "$app"
    /usr/bin/codesign --verify --deep --strict "$app"
    preview="$out/VPN Gate Connect (Unsigned Preview).app"
    /usr/bin/ditto "$app" "$preview"
    rm -f "$preview/Contents/MacOS/directory-worker"
    /usr/bin/codesign --force --deep --sign - "$preview"
    /usr/bin/codesign --verify --deep --strict "$preview"
    printf 'Open the packaged preview at:\n  %s\n' "$preview"
    echo "Relay directory sources are configurable in Settings. The privileged VPN helper requires a Developer ID build."
    exit 0
fi

sign() {
    /usr/bin/codesign --force --options runtime --timestamp --sign "$identity" "$@"
}
sign --identifier app.vpngateconnect.openvpn "$macos/openvpn"
sign --identifier app.vpngateconnect.helper.v1 "$macos/helper"
sign "$launcher"
sign --entitlements src-tauri/entitlements.plist "$app"
/usr/bin/codesign --verify --deep --strict "$app"
stage=$(mktemp -d "$out/stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT
ditto -c -k --keepParent "$app" "$stage/notarization.zip"
xcrun notarytool submit "$stage/notarization.zip" --keychain-profile "$NOTARY_KEYCHAIN_PROFILE" --wait
xcrun stapler staple "$app"
xcrun stapler validate "$app"
/usr/sbin/spctl --assess --type execute "$app"
ditto -c -k --keepParent "$app" "$out/VPN-Gate-Connect.zip"
echo "$out/VPN-Gate-Connect.zip"
