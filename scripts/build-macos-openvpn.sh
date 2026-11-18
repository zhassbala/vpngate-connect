#!/bin/bash
# Build the versioned OpenVPN engine and its static crypto dependency for macOS 13.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=${VPNGATE_ENGINE_BUILD_DIR:-"$root/packaging/dist/engine"}
sources="$work/sources"
prefix="$work/prefix"
mkdir -p "$sources" "$prefix"

openvpn=openvpn-2.7.9
openssl=openssl-3.5.9
download() {
    local url=$1 filename=$2 digest=$3
    if [[ ! -f "$sources/$filename" ]]; then
        /usr/bin/curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --connect-timeout 12 --retry 2 --output "$sources/$filename.part" "$url"
        mv "$sources/$filename.part" "$sources/$filename"
    fi
    (cd "$sources" && printf '%s  %s\n' "$digest" "$filename" | shasum -a 256 --check --status)
}

download "https://swupdate.openvpn.net/community/releases/$openvpn.tar.gz" "$openvpn.tar.gz" \
    c42a6ed892ddfe2d6e3317a5040f19bec5827564affb2fe3f2b3904a94daacb1
download "https://github.com/openssl/openssl/releases/download/$openssl/$openssl.tar.gz" "$openssl.tar.gz" \
    603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
tar -xf "$sources/$openssl.tar.gz" -C "$work"
tar -xf "$sources/$openvpn.tar.gz" -C "$work"

export MACOSX_DEPLOYMENT_TARGET=13.0
export SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
export CC=$(xcrun --find clang)
export CFLAGS="-O2 -arch arm64 -mmacosx-version-min=13.0"
export LDFLAGS="-arch arm64 -mmacosx-version-min=13.0"
jobs=$(sysctl -n hw.logicalcpu 2>/dev/null || printf 4)
mkdir -p "$work/build-ssl" "$work/build-vpn"
(
    cd "$work/build-ssl"
    "$work/$openssl/Configure" darwin64-arm64-cc no-shared no-module no-tests \
        --prefix="$prefix" --openssldir="/etc/ssl" --libdir=lib
    make -s -j "$jobs" build_sw
    make install_sw
)
(
    cd "$work/build-vpn"
    export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"
    export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
    "$work/$openvpn/configure" --prefix="$prefix" --disable-plugins --disable-lz4 --disable-lzo \
        --enable-comp-stub --disable-dns-updown-by-default --disable-dco
    make -s -j "$jobs"
    make install
)
cp "$work/$openvpn/COPYING" "$sources/OpenVPN-COPYING.txt"
cp "$work/$openvpn/COPYRIGHT.GPL" "$sources/OpenVPN-GPL.txt"
cp "$work/$openssl/LICENSE.txt" "$sources/OpenSSL-LICENSE.txt"
