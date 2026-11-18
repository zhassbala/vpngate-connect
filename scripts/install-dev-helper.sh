#!/bin/bash
# Installs the helper once, as root. Later connects do not prompt.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: install-dev-helper.sh /path/to/helper" >&2
  exit 1
fi

src=$1
label=app.vpngateconnect.helper
dest=/Library/PrivilegedHelperTools/$label
plist=/Library/LaunchDaemons/$label.plist

install -o root -g wheel -m 755 "$src" "$dest"
cat >"$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$label</string>
  <key>ProgramArguments</key>
  <array>
    <string>$dest</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF
chown root:wheel "$plist"
chmod 644 "$plist"
launchctl bootout system "$plist" 2>/dev/null || true
launchctl bootstrap system "$plist"
launchctl enable "system/$label" 2>/dev/null || true
launchctl kickstart -k "system/$label"
