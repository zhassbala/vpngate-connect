# VPN Gate Connect

An unofficial macOS menu bar client for the volunteer VPN Gate network. Closing the relay window keeps the session available in the menu bar. Quit stops the tunnel. Settings is available via Command–Comma or the menu bar.

## Local development

Install Rust, Node.js, Xcode Command Line Tools, and an OpenVPN 2.7 build. Run `npm ci`, `npm --prefix apps/desktop ci`, then `npm run dev`. The unbundled debug app uses a separate development helper. The first connection prompts for administrator authorization to install it. The debug helper uses `/opt/homebrew/sbin/openvpn`. Packaged builds use a signed, bundled engine and authenticated XPC.

Run the tests with `cargo test --locked --manifest-path src-tauri/Cargo.toml` and check the frontend with `npm --prefix apps/desktop run build`.

## Apple silicon release

Run `bash scripts/package-macos.sh` on Apple silicon. The script builds the pinned OpenVPN and OpenSSL sources for macOS 13 and checks the deployment target and dynamic dependencies of every Mach-O in the bundle. Build dependencies include the standard Xcode toolchain, Perl, and pkg-config.

Set `DEVELOPER_ID` to the Developer ID Application identity, `VPNGATE_TEAM_ID` to its Team ID, and `NOTARY_KEYCHAIN_PROFILE` to a configured notarytool profile to build the signed, stapled ZIP in `packaging/dist`. Without a signing identity, open `packaging/dist/VPN Gate Connect (Unsigned Preview).app` after the script finishes. The preview supports relay directory downloads and source settings. The privileged VPN helper requires a Developer ID build.

## Relay directory sources

Open **Settings → Relay Directory Sources** (Command–Comma). Use **Add Source**, edit the URL in its row, use **↑ / ↓** to change priority, or **Remove** to delete a row. Click **Save Sources** to persist changes; they take effect on the next **Refresh** in the relay window. **Restore Defaults** immediately saves the default list. At least one source is required; up to ten distinct URLs are supported. Closing Settings without saving discards edits.

The first row has highest priority. Each refresh tries sources sequentially and stops at the first response that parses into a nonempty VPN Gate relay catalog. DNS/network errors, HTTP errors, redirects, invalid/empty CSV and timeouts advance to the next row. Each source has a 15-second deadline including DNS and response download (DNS lookup: at most 3 seconds; connection: at most 4 seconds), with an 8 MiB body limit. A full ten-source refresh can therefore take about 150 seconds. If every source fails, the previous cached list and its timestamp are retained and the error identifies failed row numbers. This ordering controls **catalog downloads**, not VPN server selection or connection priority. There is no temporary VPN bootstrap, automatic mirror discovery or HTTPS re-fetch through a relay.

Sources must return the original UTF-8 VPN Gate CSV format: `*vpn_servers`, the 15-column rows, and Base64 OpenVPN profiles. Use the direct raw CSV URL, not a GitHub HTML page, a JSON endpoint, a ZIP or an individual `.ovpn` file. HTTP on port 80 and HTTPS on port 443 are supported; credentials, fragments and custom ports are rejected. Only public IPv4 endpoints are used; proxies and redirects are disabled. HTTPS certificates and hostnames remain validated. HTTP catalogs can be modified in transit, and third-party mirrors can be stale or changed by their operators. A successfully parsed mirror/HTTP catalog is used directly and cached; it is not described as an independently verified official list. Maintain and update your URLs manually.

Default order: official HTTP, the GeorgeXie2333 GitHub mirror, the independent funcra GitHub mirror, then official HTTPS. On upgrade, existing recovery mirrors retain their relative order between official HTTP and HTTPS. Previously saved directory caches and other preferences are preserved. Settings are stored in `~/Library/Application Support/VPN Gate Connect/state.json`.

### Copyable source URLs

The following are real endpoints checked on **18 November 2026**. Availability and freshness can change; successful download does not mean every listed relay is reachable.

- **Official HTTP API** — `http://www.vpngate.net/api/iphone/`. It returned HTTP CSV data here but did not finish within a 20-second check; it is supported, but a refresh may fall back on this network.
- **GitHub mirror (GeorgeXie2333)** — `https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv`. Complete download and compatibility with the application's CSV/profile parser checked. [Mirror project and update policy](https://github.com/GeorgeXie2333/vpngate-list-mirror).
- **Independent GitHub mirror (funcra)** — `https://raw.githubusercontent.com/funcra/vg-mirror/main/servers.csv`. Complete download and parser compatibility checked. [Mirror project](https://github.com/funcra/vg-mirror).
- **jsDelivr CDN copy of the first GitHub mirror** — `https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/data/vpngate.csv`. Complete download and parser compatibility checked. This is an alternative delivery host, sharing the same upstream mirror, and can serve an older cached snapshot.
- **Official HTTPS API** — `https://www.vpngate.net/api/iphone/`. Supported original endpoint; the live TLS connection timed out here, so a complete download was not confirmed on this network.

For example, add these three URLs as separate rows and save them in this order:

```text
http://www.vpngate.net/api/iphone/
https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv
https://raw.githubusercontent.com/funcra/vg-mirror/main/servers.csv
```

To recheck one source using the app's actual downloader and parser:

```sh
VPNGATE_TEST_SOURCE='https://raw.githubusercontent.com/funcra/vg-mirror/main/servers.csv' \
  cargo test --locked --manifest-path src-tauri/Cargo.toml \
  live_fetch_parses_the_public_directory -- --ignored --nocapture
```

## Release validation

Before publishing, test the signed ZIP on clean Apple silicon Macs running macOS 13 and current macOS. Verify background-item approval, repeated connections, close and reopen, sleep and wake, network changes, disconnect and Quit. While connected, validate IPv4 routing and DNS via the tunnel and test that public IPv6 destinations are blocked. Confirm cleanup with a separate network service active.

## Remove a helper

Disconnect and quit the app first. To remove the old development installation, run:

```sh
sudo launchctl bootout system /Library/LaunchDaemons/app.vpngateconnect.helper.plist
sudo rm /Library/LaunchDaemons/app.vpngateconnect.helper.plist
sudo rm /Library/PrivilegedHelperTools/app.vpngateconnect.helper
```

For a packaged app, turn off Launch at Login in app Settings. Disable VPN Gate Connect under Allow in the Background in macOS System Settings → General → Login Items, then move the app to the Trash if you want to remove it.
