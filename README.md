<div align="center">

<img src="docs/logo.svg" width="96" alt="Phi2ray logo" />

# Phi2ray

**An Xray client for Windows and Linux that tries hard not to leak.🐱**

[![Latest release](https://img.shields.io/github/v/release/Phoenix15049/Phi2ray?label=release&color=6c5cf6)](https://github.com/Phoenix15049/Phi2ray/releases/latest)
![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%7C%2011-1fb6d0)
![Linux](https://img.shields.io/badge/Linux-deb%20%7C%20rpm%20%7C%20Arch%20%7C%20AppImage-1fb6d0)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ee6a6)](LICENSE)

[Download](https://github.com/Phoenix15049/Phi2ray/releases/latest) · [فارسی](README.fa.md)

<br />

<img src="docs/screenshot-dark.jpg" width="280" alt="Phi2ray connected, dark theme" />
&nbsp;
<img src="docs/screenshot-light.jpg" width="280" alt="Phi2ray connected, light theme" />
&nbsp;
<img src="docs/screenshot-fa.jpg" width="280" alt="Phi2ray in Persian" />

</div>

---

You paste a link, press the big button, and your whole computer goes through your server. If the
connection drops, your traffic waits for it to come back instead of quietly going out over your
real network. That's most of what Phi2ray is about.

## Why I made it

I use Xray configs every day, and I kept running into the same two problems. Some clients had so
many options that I was never sure what I'd turned on. Others looked simple but did things I wasn't
comfortable with: a SOCKS port open on `1080` for any program to find, DNS going straight to my ISP,
and a few seconds of leaking every time the connection hiccuped.

So I wrote my own. [Xray-core](https://github.com/XTLS/Xray-core) handles the protocols and
[sing-box](https://github.com/SagerNet/sing-box) the VPN adapter. Phi2ray is the small Rust app in
between that sets them up safely, watches them, and stays out of your way.

## What's new in 0.2.4

- Import OpenVPN profiles, supported sing-box outbounds and chains, OpenConnect endpoints,
  MASQUE Xray outbounds and ZIP bundles.
- File import keeps the supported entries of a mixed selection and explains skipped formats.
- Console disable cancels pending requests. Windows Console response I/O has a deadline,
  and direct DNS tests are synchronized with connection switching.
- Preserves damaged proxy recovery files, escapes control characters in logs, and reuses
  the traffic counter's HTTP client.

## What's new in 0.2.3

- Absolute applies Windows location protection before connecting and offers an optional
  Chrome and Edge policy. It tries the selected server when enabled.
- Connection settings include a configurable startup timeout. Pressing Connect with an empty
  list opens Add and checks the clipboard.
- Import standard SOCKS5 links and see format-specific guidance for files from other clients.
- Manual HTTP proxy and traffic statistics use authenticated loopback endpoints. Saved
  profiles are checked before they can start a core.
- The Windows kill switch uses the TUN interface identity and limits DHCP to the Windows
  DHCP service. Subscription refresh cannot switch to a direct connection during reconnects.
- AppImage VPN mode uses the same-version helper installed by a Linux package.
- Windows executables include full product and file version information. GitHub Actions checks
  the executable's metadata and reports whether release signing is configured.

## What's new in 0.2.2

- Import advanced Xray JSON and XHTTP profiles, plus single-peer WireGuard and compatible
  TunSafe configs. Import standard Xray, share-link and WireGuard exports from NPV.
- Manage groups and servers with context menus, favorites, per-group latency sorting,
  animated drag reordering, and file or text import into a chosen group.
- **Absolute on Windows** adds a confirmation shortcut and applies the exit-derived
  timezone under the strict network policy, with restoration when disabled.
- Connection info uses updated HTTPS geolocation providers and shows the source of
  the exit-address risk score, with IPQuery as a fallback.

## Install

Get the file for your system from the [latest release](https://github.com/Phoenix15049/Phi2ray/releases/latest).

| Your system | File |
|---|---|
| Windows 10 and 11 | `Phi2ray-<version>-windows-x64.exe` |
| Ubuntu, Debian, Linux Mint, Pop!_OS, Zorin, Kali | `Phi2ray-<version>-linux-amd64.deb` |
| Fedora, RHEL, AlmaLinux, Rocky | `Phi2ray-<version>-linux-x86_64.rpm` |
| Arch, Manjaro, EndeavourOS | `phi2ray-bin-<version>-1-x86_64.pkg.tar.zst` |
| Anything else, openSUSE included | `Phi2ray-<version>-linux-x86_64.AppImage` |

Linux builds are for 64-bit Intel and AMD and need Ubuntu 22.04, Debian 12, Fedora 38 or newer.

### Windows

Run the exe. Windows asks for administrator rights, which the VPN adapter and the firewall rules
need. There's nothing to install.

Check the release notes for the Windows executable's signing status. In File Explorer, the
executable's **Properties → Details** lists the product, version and developer. For a signed
build, **Properties → Digital Signatures** displays the certificate's publisher. Windows may
show **Unknown publisher** for an unsigned file. SmartScreen can also warn about a newly
released signed file while it builds reputation. Verify the download before running it.
[Microsoft's SmartScreen guidance](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation)

### Linux

Install the package with your system's own tool, from the folder you downloaded it to:

```bash
sudo apt install ./Phi2ray-*-linux-amd64.deb
```

```bash
sudo dnf install ./Phi2ray-*-linux-x86_64.rpm
```

```bash
sudo pacman -U phi2ray-bin-*.pkg.tar.zst
```

Then open Phi2ray from your apps menu.

The AppImage needs no install. Make it runnable and open it:

```bash
chmod +x Phi2ray-*-linux-x86_64.AppImage
./Phi2ray-*-linux-x86_64.AppImage
```

The AppImage can run in System proxy or Manual mode by itself, with the kill switch turned off.
VPN mode and the kill switch require the matching system package, which installs the privileged
helper. The system asks for permission when the helper starts.

## First steps

1. Click **Add** and paste a server link or subscription URL, or choose a config file.
2. Press the power button.

With an empty list, the power button opens **Add** and offers a supported clipboard config,
just like the **Add** button.

## What you get

### Supported formats

- `vless://`, `vmess://`, `trojan://` and `ss://` links, plus base64 lists, with REALITY, XHTTP,
  WebSocket, gRPC, HTTPUpgrade and TLS.
- Standard `socks5://` and `socks://` links, with optional username/password. Plain SOCKS5
  is unencrypted and is rejected by Absolute.
- `http-proxy://` and `https-proxy://` links, with optional credentials. HTTP(S) web
  URLs go to **Subscription**.
- Hysteria 2 links (`hysteria2://`, `hy2://`) and native Xray v2 Hysteria outbounds with
  verified TLS, one UDP port, and optional certificate pin. Single-port links using Salamander
  go through sing-box. Port hopping is unsupported.
- Xray JSON exports and standalone outbounds (VLESS, VMess, Trojan, Shadowsocks, HTTP, SOCKS,
  Hysteria 2, WireGuard and MASQUE CONNECT-IP),
  including JSON arrays and base64 JSON subscriptions. XHTTP extra/download settings, VLESS
  encryption and TLS certificate pins are preserved. Paste JSON in **Add → Links**.
- Subscriptions that refresh by themselves and show your remaining data and days.
- Three modes: **VPN** for the whole system, **System proxy** for apps that follow the system's
  proxy settings, and **Proxy only** if you'd rather point apps at it yourself. System proxy's
  HTTP listener is usable by other local accounts. VPN or Proxy only with credentials keep the
  proxy endpoints private on shared computers.
- A real test: it sends a request through each server, so a server that's up but not working
  shows as failed. Unsafe servers get a small ⚠.
- **Connection timeout** defaults to Automatic. Choose 5–120 seconds to require a successful
  response from the configured test URL through the private proxy before opening user routes.
  The timer starts when the local proxy is ready. Automatic keeps the background health checks.
  In Automatic, sing-box bridge profiles wait up to 20 seconds for their first successful probe.

Phi2ray builds its own listeners, DNS, logs and routes from the imported connection settings.
Xray `proxySettings` chains, reverse proxies and external certificate files are unsupported.
Use a trusted certificate or `pinnedPeerCertSha256` for Xray servers. MASQUE accepts Xray JSON
with verified TLS and HTTP/2 or HTTP/3.

### sing-box profiles

| Protocol | Import format |
| --- | --- |
| TUIC v5, AnyTLS, Hysteria 1 | `tuic://`, `anytls://`, `hysteria://` and JSON |
| Hysteria 2 | JSON and single-port Salamander links |
| NaïveProxy | `naive+https://`, `naive+quic://` and JSON with a system-trusted certificate |
| SSH | JSON with a pinned `host_key` and a password or inline private key. `ssh://` links support password and a URL-encoded `host_key`. |
| Snell | JSON for v4 and v6 |
| ShadowTLS 3 | JSON chain with a Shadowsocks outbound using the ShadowTLS hop as its `detour` |
| SOCKS5, HTTP(S), Shadowsocks, VLESS, VMess, Trojan | JSON subset for the bundled core. VLESS, VMess and Trojan require TLS in this importer. |
| OpenConnect | A single userspace endpoint in JSON with password or session cookie and verified TLS |

Paste an outbound or an export containing one proxy path in **Add → Links**. For a chain of up
to four outbounds, use `route.final` to select the exit and connect the hops with `detour`.
Use literal IPs for inner hops and set TLS `server_name` to keep certificate verification.
Use the app's own settings for routes and DNS. Profiles run in ordinary VPN and proxy modes.
Absolute still requires a compatible Xray profile.

Mieru, TrustTunnel, AmneziaWG, DNSTT, VayDNS, MasterDNS and XDRIVE are unsupported. Imports
cannot start a new executable or apply a full provider configuration as-is.

### Config files and archives

- OpenVPN `.ovpn` support covers single-server TCP/UDP TLS client profiles with inline trusted
  CA certificates or SHA-256 certificate pins, optional inline client certificates and keys,
  and inline username/password. The bundled sing-box endpoint runs in userspace with Phi2ray's
  routing. VPN, System proxy and Proxy only modes can use it. Absolute requires another protocol.
  Hostnames sent to the endpoint use Cloudflare DoH through the OpenVPN connection. External
  files, scripts, plugins and unrecognised directives are rejected. System routing and DNS
  options from the profile or peer are ignored.
- Choose or drop a ZIP of supported config files. Extraction stays in memory, with up to 128
  entries and an 8 MiB archive and expanded-data limit. Supported entries are available for
  import while unsupported entries are reported. Nested archives and symlinks are skipped.

- Paste or choose a standard WireGuard or compatible TunSafe `.conf` under **Add → Links**.
  Single-peer UDP client configs support IPv4/IPv6 addresses, AllowedIPs, DNS IPs, MTU,
  preshared keys and keepalive. The config's DNS servers handle names resolved inside the
  WireGuard outbound. VPN-mode DNS for system apps still follows Phi2ray's DNS settings.
- System hooks, custom routing tables, TunSafe's TCP transport and other unsupported options
  produce an import error. For peers with restricted AllowedIPs, use a delay/health URL
  reachable through that peer. To reach a private subnet through WireGuard in VPN mode,
  turn off **Local network outside the VPN**.
  Absolute requires a full IPv4 route.
- Open NPV/NapsternetV exports with the `NPVO1` header can be imported as `.npvs` files,
  including inside ZIP. Supported entries include VLESS, VMess, Trojan, Shadowsocks and
  compatible embedded Xray JSON. Entries with creator restrictions are skipped with an error.
  For encrypted `NPVS` files, request an open NPV export, a standard link or compatible JSON
  from the provider. [NPV format reference](https://github.com/TheLouisMahdi/npvt-terminal-converter/blob/main/docs/NPVS.md)
- The file picker and drag-and-drop recognise DarkTunnel (`.dark`), HTTP Custom (`.hc`),
  HTTP Injector (`.ehi`), SocksHTTP (`.sks`) and NetMod (`.nm`). These app-specific containers
  require a supported standard export from the original app or the provider. The import dialog
  identifies the format and shows available alternatives.

### Connection protection

- **Absolute (Windows).** An optional strict mode in Settings → Protection with its own status
  badge. It rejects profiles marked unencrypted or unverified, requires whole-system VPN and
  kill switch, suspends all direct bypasses, blocks
  IPv6 user traffic and uses encrypted DNS through the tunnel. User traffic stays blocked while
  the protected IPv4 exit and its estimated timezone are checked. On enable, Absolute backs up
  the Windows settings, applies the Windows Location block and switches off automatic timezone
  adjustment before the first connection. It immediately tries the selected server, or the first
  server if none is selected. An opted-in Chrome/Edge policy also blocks geolocation by default.
  Site exceptions managed by your organisation can take precedence. The timezone follows
  the exit, with DST handled by Windows. If detection fails, choose a destination timezone
  in Settings → Protection → Absolute and reconnect. Search the list by city or current GMT
  offset. Turning Absolute off
  restores the saved Windows and opted-in browser policies. Disconnecting alone keeps the
  network and Location blocked. A separate recovery process retries restoration after an app crash;
  power loss may require recovery on the next launch. Absolute firewall rules persist across
  reboots: open Phi2ray and disable Absolute to restore normal access. The app's normal Quit
  restores Windows settings and releases the block.

  Absolute does not isolate desktop applications, erase cached identifiers, conceal physical
  adapter details from local programs, or guarantee anonymity. Restart sensitive apps after
  activation. Exit geolocation is approximate and checked periodically; rotating exits cannot
  guarantee one timezone for every request. Loopback, DHCP, IPv6 neighbour discovery, VPN
  transport and the app's limited encrypted DNS bootstrap remain necessary exceptions. Windows
  location policy controls the Windows location service and supported APIs. Apps can still
  obtain location clues through other hardware, account data or saved information.

  Timezone mapping data and aliases come from Unicode CLDR 48 (`windowsZones.xml`,
  `supplementalMetadata.xml`, `bcp47/timezone.xml`); see
  [Unicode license](src-tauri/src/windows-time-zones.LICENSE).

- **Kill switch.** Phi2ray checks the installed firewall rules while connected and rebuilds a
  protected connection if the check fails. A crash leaves the rules in place. Restarting clears
  the ordinary kill switch. Absolute rules persist until explicitly released.
- **Protected reconnection.** Phi2ray withdraws the old proxy and adapter before replacing Xray.
  Automatic ports and credentials are refreshed. Health and exit checks run through the private
  proxy independently of split rules. Direct server tests are unavailable while Absolute is on.
- **DNS through the tunnel**, over HTTPS, with a *Test* button to find the fastest server.
- **Connection info** (the globe button) compares geolocation from ipapi.co, FreeIPAPI and IPQuery
  with Cloudflare's exit report. It shows IP reputation as 100 minus the risk estimate from
  proxycheck.io or IPQuery and lists available detection and IPv4 blocklist results. Provider
  failures leave other results visible. Requests travel through your server while the page is in use.

**Day to day**

- **Split tunnel.** Let some apps or sites skip the VPN, or send only the ones you choose through it.
- **Groups and servers.** Right-click for actions, or drag the two-line handle to reorder.
  Starred servers stay above the others. Each group has its own delay-sort setting. Clear search
  and choose manual order before dragging a server. Drop a text or config file to choose a group,
  or use **Add → Links → Choose a file**, including when Windows blocks drag from Explorer into an
  elevated app.
- The two rays on the main screen are your download and upload, moving with your real traffic.
- A tray icon shows the state at a glance. Dark and light themes, and a full Persian interface.

**From the terminal**

Turn on *Settings → Console*, open a new terminal, and:

```bash
phi2ray                    # where things stand
phi2ray connect Germany    # by number, name or id; no name = the selected one
phi2ray disconnect
phi2ray servers
phi2ray test
phi2ray mode proxy         # vpn, proxy or manual
phi2ray killswitch off
phi2ray add                # the links you copied
phi2ray logs -f
phi2ray help
```

Every command takes `--json`, and exits with 0 on success, 1 on an error, 2 for a typo and 3 when
Phi2ray isn't running. Links contain your passwords, so don't type them after `phi2ray add`: shells
keep a history. Copy them first, or pipe them in with `phi2ray add -`.

## Build it yourself

Install stable [Rust](https://rustup.rs) and [Node.js](https://nodejs.org) 22 or newer.

```bash
git clone https://github.com/Phoenix15049/Phi2ray.git
cd Phi2ray
npm ci
```

**On Linux**, install the libraries (this is the Ubuntu and Debian list), get the cores, and build:

```bash
sudo apt install build-essential libwebkit2gtk-4.1-dev libayatana-appindicator3-dev \
  librsvg2-dev libxdo-dev libssl-dev patchelf libfuse2 file rpm curl unzip
```

```bash
sh scripts/get-linux-cores.sh
```

```bash
npm run build:linux
```

The packages land in `src-tauri/target/release/bundle/`.

**On Windows**, you also need the Visual Studio C++ build tools. Download the cores by hand into
`src-tauri/core/` ([which files](src-tauri/core/README.md)), then:

```bash
npm run build:exe
```

The exe lands in `src-tauri/target/release/phi2ray.exe`.

Both builds check every core against the hashes pinned in `src-tauri/core`, and stop if one doesn't
match.

**To work on it:**

```bash
npm run dev
```

opens the interface in a browser with fake data, and touches nothing on your network.

```bash
npm run tauri dev
```

runs the real app. For VPN mode, open the terminal as administrator on Windows, or install a
package first on Linux so the helper is there.

## Build a GitHub release

Commit and push the final changes to `main`. In GitHub, select **Actions → Release → Run
workflow**, choose `main`, then open the run's **Summary**. The **Windows signing** summary
shows which signing settings are present for a tagged run. The trial produces an unsigned
Windows executable and Linux build artifacts and skips `publish`.

For a verified Windows publisher, configure SignPath as described in [Code
signing](CODE_SIGNING.md) before pushing the tag. To release an unsigned Windows executable
instead, use **Settings → Secrets and variables → Actions → Variables → New repository
variable** and set `ALLOW_UNSIGNED_WINDOWS_RELEASE` to `true`. SignPath settings take
precedence and must be complete when present.

Run these commands from the final commit on `main` after the trial build succeeds.

```bash
node scripts/check-release-version.mjs
git tag -a v0.2.4 -m "Phi2ray 0.2.4"
git push origin refs/tags/v0.2.4
```

If a failed run already used the tag and no release was published, check which tag object and
commit the remote currently points to with `git ls-remote origin "refs/tags/v0.2.4*"`. From
the corrected commit, recreate the local tag with `git tag -fa v0.2.4 -m "Phi2ray 0.2.4"`.
Push the ref with `git push --force-with-lease=refs/tags/v0.2.4:OLD_TAG_OBJECT origin refs/tags/v0.2.4`,
replacing `OLD_TAG_OBJECT` with the hash from the row without `^{}`. Re-running the old
workflow would build the old commit.

After the tagged run succeeds, open **Releases**, review the draft and its files and select
**Publish release**. If SignPath is configured, approve its request during the Windows job.
The draft includes the Windows executable, DEB, RPM, AppImage, Arch package and their SHA-256
checksums. Arch packaging verifies the SHA-256 of the Debian package from the same run.

## Verify the release files

Releases are built by GitHub Actions straight from the tagged commit
([workflow](.github/workflows/release.yml)), never on my own computer, and only if the dependency
audits pass and every core matches its pinned hash. Compare a file's SHA-256 with the one in the
release notes or verify its build attestation.

```bash
gh attestation verify <file> -R Phoenix15049/Phi2ray
```

For a release announced as signed, run `Get-AuthenticodeSignature .\Phi2ray-0.2.4-windows-x64.exe`
in PowerShell. Check for `Valid` and compare the certificate's subject with the expected publisher.

## Things people ask

**Google thinks I'm in Iran, but every other site shows the server's country.**
Check the location source at the bottom of the results. **From your device** can come from
browser permission or a recent location cookie. **From your internet address** can reflect
Google's country estimate for the exit IP. Compare the browser's public IP with **Connection
info** using VPN mode and split tunnelling off. Connection info itself measures through the
app's private proxy. [Google's location help](https://support.google.com/websearch/answer/179386)

**It says connected, but nothing loads.**
The button turns orange and says "No internet". Set the log level to *Info* in Settings, reconnect,
and open Logs. The reason is usually right there.

**Split tunnelling for apps does nothing in System proxy mode.**
That's expected. Only VPN mode can see which app a connection comes from. Sites work in every mode.

**Some VLESS configs without TLS won't connect.**
Newer Xray versions refuse unencrypted VLESS unless the server is on a private network.

**Linux: it never asks for my password and VPN mode fails.**
The system needs a polkit agent to ask. Desktops like GNOME, KDE, Cinnamon and Xfce have one. On a
bare window manager, start one yourself, such as `lxpolkit`.

**Linux: I can't see the tray icon.**
GNOME hides tray icons unless you add the AppIndicator extension, which Ubuntu has by default. That's
why *Minimize to tray* starts off on Linux.

**Linux: System proxy mode says my desktop isn't supported.**
It works on GNOME, KDE and desktops built on their settings. Use VPN mode elsewhere.

## More

- [How Phi2ray works](docs/how-it-works.md): the kill switch, the Linux helper and everything else
  under the hood, and what doesn't go through the tunnel.
- [Privacy policy](PRIVACY.md). There's no telemetry, no analytics and no update check.
- [Code signing policy](CODE_SIGNING.md), which also explains how to remove Phi2ray.

## Thanks

None of this would exist without [Xray-core](https://github.com/XTLS/Xray-core) (MPL-2.0),
[sing-box](https://github.com/SagerNet/sing-box) (GPL-3.0) and [Tauri](https://tauri.app). Their
licenses and source links are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

Phi2ray's own code is under the [MIT License](LICENSE). The bundled cores keep their own licenses.
Use it responsibly, and within the laws that apply where you live.

If you run into a bug or have an idea, [open an issue](https://github.com/Phoenix15049/Phi2ray/issues).
I read them all.
