# VPN Gate Connect

An unofficial macOS menu bar client for the volunteer VPN Gate network. Closing the relay window keeps the session available in the menu bar. Quit stops the tunnel. Settings is available via Command–Comma or the menu bar.

## Local development

Install Rust, Node.js, Xcode Command Line Tools, and an OpenVPN 2.7 build. Run `npm ci`, `npm --prefix apps/desktop ci`, then `npm run dev`. The unbundled debug app uses a separate development helper. The first connection prompts for administrator authorization to install it. The debug helper uses `/opt/homebrew/sbin/openvpn`. Packaged builds use a signed, bundled engine and authenticated XPC.

Run the tests with `cargo test --locked --manifest-path src-tauri/Cargo.toml` and check the frontend with `npm --prefix apps/desktop run build`.

## Apple silicon release

Run `bash scripts/package-macos.sh` on Apple silicon. The script builds the pinned OpenVPN and OpenSSL sources for macOS 13 and checks the deployment target and dynamic dependencies of every Mach-O in the bundle. Build dependencies include the standard Xcode toolchain, Perl, and pkg-config.

Set `DEVELOPER_ID` to the Developer ID Application identity, `VPNGATE_TEAM_ID` to its Team ID, and `NOTARY_KEYCHAIN_PROFILE` to a configured notarytool profile to build the signed, stapled ZIP in `packaging/dist`. Without a signing identity, open `packaging/dist/VPN Gate Connect (Unsigned Preview).app` after the script finishes. The preview supports directory recovery. The privileged VPN helper requires a Developer ID build.

Only the official HTTPS response can update the verified directory. If it fails, a native prompt offers recovery for that refresh. Recovery tries the official HTTP list, then the raw HTTPS CSV mirrors in Settings → Directory Recovery. It keeps candidate lists in memory and uses an unprivileged OpenVPN packet socket to fetch the official HTTPS endpoint through the first usable relay. A mirror-based attempt resolves the official hostname inside the temporary tunnel.

Settings → Directory Recovery → Open Recovery Log shows the latest approved attempt. The local log records candidate sources, public relay addresses, and connection stages. It omits raw OpenVPN output, profiles, credentials, and directory contents.

Run `bash scripts/prove-recovery-transport.sh` after building the engine and debug worker to check the isolated OpenVPN transport locally. On a network that blocks official HTTPS, exercise consent, cancellation, and successful recovery. Capture traffic from a second app and compare the default routes and DNS before, during, and after recovery.

Before publishing, test the signed ZIP on clean Apple silicon Macs running macOS 13 and current macOS. Verify background-item approval, repeated connections, close and reopen, sleep and wake, network changes, disconnect and Quit. While connected, validate IPv4 routing and DNS via the tunnel and test that public IPv6 destinations are blocked. Confirm cleanup with a separate network service active.

## Remove a helper

Disconnect and quit the app first. To remove the old development installation, run:

```sh
sudo launchctl bootout system /Library/LaunchDaemons/app.vpngateconnect.helper.plist
sudo rm /Library/LaunchDaemons/app.vpngateconnect.helper.plist
sudo rm /Library/PrivilegedHelperTools/app.vpngateconnect.helper
```

For a packaged app, turn off Launch at Login in app Settings. Disable VPN Gate Connect under Allow in the Background in macOS System Settings → General → Login Items, then move the app to the Trash if you want to remove it.
