#!/bin/bash
# Copies Homebrew OpenVPN and its non-system libraries into a bundle directory.
# Rewrites install names so a Mac without Homebrew can load them.
set -euo pipefail

src=${1:-/opt/homebrew/sbin/openvpn}
dest=${2:?destination directory}
mkdir -p "$dest/Frameworks"
cp "$src" "$dest/openvpn"
chmod 755 "$dest/openvpn"

copy_lib() {
  local lib=$1
  local base
  base=$(basename "$lib")
  if [[ -e "$dest/Frameworks/$base" ]]; then
    return
  fi
  cp -L "$lib" "$dest/Frameworks/$base"
  chmod 755 "$dest/Frameworks/$base"
  otool -L "$lib" | awk 'NR>1 {print $1}' | while read -r dep; do
    case "$dep" in
      /usr/lib/*|/System/*) ;;
      *) copy_lib "$dep" ;;
    esac
  done
}

otool -L "$src" | awk 'NR>1 {print $1}' | while read -r dep; do
  case "$dep" in
    /usr/lib/*|/System/*) ;;
    *) copy_lib "$dep" ;;
  esac
done

rewrite() {
  local bin=$1
  otool -L "$bin" | awk 'NR>1 {print $1}' | while read -r dep; do
    case "$dep" in
      /usr/lib/*|/System/*) ;;
      *)
        local base
        base=$(basename "$dep")
        install_name_tool -change "$dep" "@executable_path/../Frameworks/$base" "$bin"
        ;;
    esac
  done
  local id
  id=$(otool -D "$bin" | awk 'NR==2 {print}')
  if [[ -n "$id" && "$id" != "@executable_path/../Frameworks/$(basename "$bin")" && "$bin" == *Frameworks* ]]; then
    install_name_tool -id "@executable_path/../Frameworks/$(basename "$bin")" "$bin"
  fi
}

rewrite "$dest/openvpn"
for lib in "$dest"/Frameworks/*; do
  rewrite "$lib"
done

echo "bundled $(basename "$src") into $dest"
