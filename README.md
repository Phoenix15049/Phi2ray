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

[Xray-core](https://github.com/XTLS/Xray-core) handles the protocols and
[sing-box](https://github.com/SagerNet/sing-box) the VPN adapter. Phi2ray is the small Rust app in
between that sets them up safely, watches them, and stays out of your way.

## Contents

- [Why I made it](#why-i-made-it)
- [What's new in 0.2.5](#whats-new-in-025)
- [Install](#install)
- [First steps](#first-steps)
- [Supported configurations](#supported-configurations)
- [Features](#features)
- [Privacy and security](#privacy-and-security)
- [From the terminal](#from-the-terminal)
- [Build it yourself](#build-it-yourself)
- [Publish a release](#publish-a-release)
- [Verify the release files](#verify-the-release-files)
- [Things people ask](#things-people-ask)

## Why I made it

I use Xray configs every day, and I kept running into the same two problems. Some clients had so
many options that I was never sure what I'd turned on. Others looked simple but did things I wasn't
comfortable with: a SOCKS port open on `1080` for any program to find, DNS going straight to my ISP,
and a few seconds of leaking every time the connection hiccuped. So I wrote my own.

## What's new in 0.2.5

**New**

- **Introduction.** The first launch shows four short pages: what Phi2ray is, how to add a server,
  how to connect, and what happens when the connection drops. *Settings → About* shows it again.
- **Get update, on the main screen.** Phi2ray looks for a new release each time it opens, and a
  button appears when there is one. On Windows it downloads the release, verifies it, puts it in
  place and restarts; elsewhere it opens the release page.
- **Your own connection.** While disconnected, the globe shows your current IP and provider, with
  latency, jitter and rough packet loss.
- **Usage log.** Settings keep 30 days of connections with time and data per server, only on your
  computer.
- **Tray button** next to minimize, a ping button for each server, and a question before switching
  servers while connected.

**Fixed**

- WireGuard DNS goes through the tunnel.
- A test URL that stops answering no longer counts as a dropped connection while traffic still
  gets through.
- The exit IP and country come back after every automatic restart.
- Pressing connect no longer waits for an update download to finish.

Earlier versions are described on the [releases page](https://github.com/Phoenix15049/Phi2ray/releases).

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
need. There's nothing to install, and later versions can update the same file in place.

Check the release notes for the executable's signing status. **Properties → Details** lists the
product, version and developer; for a signed build, **Properties → Digital Signatures** shows the
publisher. Windows may show **Unknown publisher** for an unsigned file, and SmartScreen can warn
about a newly released file while it builds reputation. Verify the download before running it
([below](#verify-the-release-files)).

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

The AppImage runs System proxy and Manual mode by itself, with the kill switch off. VPN mode and
the kill switch need the matching system package, which installs the privileged helper. The
system asks for your password when the helper starts.

## First steps

1. Click **Add** and paste a server link or subscription URL, or choose a config file.
2. Press the power button.

With an empty list, the power button opens **Add** and offers a supported config from the
clipboard.

## Supported configurations

Phi2ray builds its own listeners, DNS, logs and routes. From an imported profile it takes only the
connection settings, so a provider's file can never open a port, write a file or change your
routing. Every format below ends up in the same checks: unverified TLS, unknown options and
unsupported transports are refused with an explanation instead of being guessed at.

### Share links

| Protocol | Links | Notes |
|---|---|---|
| VLESS | `vless://` | TCP/RAW, WebSocket, gRPC, HTTPUpgrade, XHTTP, mKCP; TLS, REALITY, Vision flow, VLESS encryption, XHTTP `extra` |
| VMess | `vmess://` (v2rayN JSON) | Same transports as VLESS |
| Trojan | `trojan://` | Same transports, TLS |
| Shadowsocks | `ss://` (SIP002 and legacy) | Including 2022 ciphers; plugins unsupported |
| SOCKS5 | `socks5://`, `socks://` | Optional username/password. Plain SOCKS5 is unencrypted |
| HTTP(S) proxy | `http-proxy://`, `https-proxy://` | Optional credentials. Plain `https://` URLs go to **Subscription** |
| Hysteria 2 | `hysteria2://`, `hy2://` | Verified TLS, one UDP port, optional certificate pin; Salamander through sing-box. Port hopping unsupported |
| TUIC v5 | `tuic://` | Through sing-box |
| AnyTLS | `anytls://` | Through sing-box |
| Hysteria 1 | `hysteria://` | Through sing-box |
| NaïveProxy | `naive+https://`, `naive+quic://` | System-trusted certificate |
| SSH | `ssh://` | Password and a URL-encoded pinned `host_key` |

### Files and subscriptions

| Format | How to import |
|---|---|
| Plain or base64 link lists | Subscription URL, paste, file |
| **Clash / Mihomo YAML** (`proxies:`) | Subscription URL, file (`.yaml`, `.yml`), paste, ZIP |
| **SIP008** JSON (`{"version": 1, "servers": [...]}`) | Subscription URL, file, paste |
| Xray JSON: full exports, standalone outbounds, arrays, base64 JSON subscriptions | Paste in **Add → Links**, file |
| sing-box JSON: outbounds, endpoints, chains of up to four hops | Paste, file |
| WireGuard / TunSafe `.conf` (single peer, UDP) | Paste, file |
| OpenVPN `.ovpn` (inline certificates and credentials, TCP/UDP) | File, paste, ZIP |
| NPV / NapsternetV open exports (`NPVO1`) | `.npvs`/`.npvo` file, ZIP |
| ZIP of any of the above | File or drop (in memory, up to 128 entries and 8 MiB) |

**Clash / Mihomo** entries supported: `vless` (including REALITY), `vmess`, `trojan`, `ss`,
`hysteria2`, `tuic`, `anytls`, `socks5`, `http`, `ssh` (password and one pinned host key) and
single-peer `wireguard`, with `tcp`, `ws`, `grpc`, `xhttp` and HTTP-header transports. Proxy
groups, rules, DNS and other settings in the file are ignored. YAML anchors, aliases and tags
are refused, so a file can't expand itself.

**Xray JSON** covers VLESS, VMess, Trojan, Shadowsocks, HTTP, SOCKS, Hysteria 2, WireGuard and
MASQUE CONNECT-IP, with XHTTP extra/download settings, VLESS encryption and TLS certificate pins.
Xray `proxySettings` chains, reverse proxies and external certificate files are unsupported. Use a
trusted certificate or `pinnedPeerCertSha256`.

### sing-box profiles

| Protocol | Import format |
|---|---|
| TUIC v5, AnyTLS, Hysteria 1 | Links and JSON |
| Hysteria 2 | JSON and single-port Salamander links |
| NaïveProxy | Links and JSON with a system-trusted certificate |
| SSH | JSON with a pinned `host_key` and a password or inline private key |
| Snell | JSON for v4 and v6 |
| ShadowTLS 3 | JSON chain with a Shadowsocks outbound using the ShadowTLS hop as its `detour` |
| SOCKS5, HTTP(S), Shadowsocks, VLESS, VMess, Trojan | JSON subset; VLESS, VMess and Trojan need TLS here |
| OpenConnect | One userspace endpoint in JSON, with password or session cookie and verified TLS |

For a chain of up to four outbounds, use `route.final` to select the exit and connect the hops
with `detour`. Use literal IPs for inner hops and set TLS `server_name` to keep certificate
verification. These profiles run in VPN and proxy modes; Absolute needs an Xray profile.

### More about some formats

- **OpenVPN** covers single-server TLS client profiles with inline trusted CA certificates or
  SHA-256 pins, optional inline client certificates, keys and username/password. The bundled
  sing-box endpoint runs in userspace with Phi2ray's routing. External files, scripts, plugins,
  unrecognised directives and the profile's own routes and DNS are refused or ignored.
- **WireGuard** supports IPv4/IPv6 addresses, AllowedIPs, DNS IPs, MTU, preshared keys and
  keepalive. Hooks, custom routing tables and TunSafe's TCP transport produce an import error.
  To reach a private subnet through WireGuard in VPN mode, turn off **Local network outside the
  VPN**. Absolute needs a full IPv4 route.
- **NPV**: open `NPVO1` exports import their VLESS, VMess, Trojan, Shadowsocks and compatible Xray
  JSON entries. Encrypted `NPVS` files, and entries their creator restricted, stay locked by
  design: ask the provider for an open export, a standard link or Xray JSON.
- **App containers** from DarkTunnel (`.dark`), HTTP Custom (`.hc`), HTTP Injector (`.ehi`),
  SocksHTTP (`.sks`) and NetMod (`.nm`) are recognised, and the import explains which standard
  export to ask for instead.

### Not supported

ShadowsocksR, Mieru, TrustTunnel, AmneziaWG, DNSTT, VayDNS, MasterDNS and XDRIVE need cores that
Phi2ray doesn't ship. Every bundled core is built by its own project, pinned by hash and checked
before it runs, and adding more is a decision for a later version rather than something an
import can do. Imports can never start a new program or apply a provider's whole configuration
as-is.

## Features

### Three modes

- **VPN** sends the whole system through a virtual network adapter.
- **System proxy** covers apps that follow the system's proxy settings. Its HTTP port is open to
  other local programs, for compatibility.
- **Proxy only** gives you local SOCKS and HTTP ports, protected with a password. Click an
  endpoint to copy its URL.

### Connection protection

- **Kill switch.** Firewall rules, not a timer: while it's on, only the tunnel, the cores and
  your local network (if you allow it) get out. Phi2ray checks the installed rules while
  connected and rebuilds a protected connection if the check fails. A crash leaves the rules in
  place; restarting clears them.
- **Protected reconnection.** Before replacing Xray, Phi2ray withdraws the old proxy and adapter,
  and rotates its private ports and passwords. If the server stops answering, Xray restarts
  after 15 seconds, then less and less often, since every restart drops open connections.
- **DNS through the tunnel**, over HTTPS, with a *Test* button to find the fastest server.
- **Absolute (Windows).** An optional strict mode in *Settings → Protection*:
  - rejects unencrypted or unverified profiles, and requires whole-system VPN with the kill switch;
  - suspends every direct bypass, blocks IPv6 user traffic and uses encrypted DNS through the tunnel;
  - keeps user traffic blocked while the protected exit and its timezone are checked;
  - applies the Windows Location block, sets the timezone to the exit's and, opted in, a Chrome
    and Edge policy that blocks geolocation;
  - restores the saved Windows settings when you turn it off or quit normally; a recovery
    process retries after a crash. Its firewall rules persist across reboots until you disable it.

  Absolute doesn't isolate desktop apps, erase cached identifiers, hide physical adapter details
  or guarantee anonymity. Restart sensitive apps after turning it on. Exit geolocation is
  approximate, and the timezone data comes from Unicode CLDR 48
  ([license](src-tauri/src/windows-time-zones.LICENSE)).

### Day to day

- **Drop counter**: a badge counts drops that came back by themselves; hover for the times.
- **A real server test**: it sends a request through each server, so a server that's up but not
  working shows as failed. Unsafe servers get a small ⚠.
- **Detailed test**: a separate page that measures one server or a whole group: delay, jitter, how
  many requests succeed and, if you ask for it, download speed.
- **Pick the fastest** (off by default): pressing connect first tests the servers in the selected
  one's group and uses the quickest. It never switches servers while you're connected.
- **Copy link, QR code, and reading a QR** from the screen or a picture.
- **Connection timeout**: Automatic by default, or 5–120 seconds of required success before
  your apps' routes open.
- **Split tunnel**: let some apps or sites skip the VPN, or send only the ones you choose through
  it. Apps need VPN mode; sites work in every mode.
- **Groups and servers**: right-click for actions, drag the handle to reorder, star favourites,
  sort a group by delay.
- **Subscriptions** that refresh by themselves and show remaining data and days.
- **Connection info** (the globe): geolocation from several databases, Cloudflare's exit report,
  IP reputation and blocklists, all looked up through your server. While disconnected it shows your
  own connection instead: IP, provider, latency, jitter and rough packet loss.
- **Usage log** (Settings): 30 days of connections with time and data per server, kept only on your
  computer.
- **Backup** (Settings): servers, groups and settings in one file, encrypted with a password you choose.
- **Start with Windows** (off by default): opens Phi2ray after you sign in. It connects only if
  *Connect on launch* is on too.
- **TLS fragment** (off by default): sends the start of each TLS connection to your server in small
  pieces, for networks that block servers by the name in it. Absolute doesn't use it.
- **Updates**: a check when Phi2ray opens and once a day after that; one-click verified update on
  Windows.
- The two rays on the main screen are your download and upload, moving with your real traffic.
- A tray icon, dark and light themes, and a full Persian interface.

## Privacy and security

- No accounts, telemetry or analytics, and no Phi2ray server. The update check talks only to
  GitHub, through your server while connected. Details: [privacy policy](PRIVACY.md).
- Saved servers are encrypted for your account (DPAPI on Windows, a keyring key on Linux).
  Server details reach the cores through stdin and never touch the disk in plain text.
- Local proxy ports use random numbers and passwords. Error messages and logs never include a
  subscription link or a password.
- Windows: the cores are unpacked into `Program Files\Phi2ray`, hash-checked and locked; the
  elevated app ignores untrusted environment variables and DLLs next to the exe.
- Linux: only a small helper runs as root, started through `pkexec`; the cores run under their
  own account and every config is checked by the helper before a core starts.
- How it all works: [docs/how-it-works.md](docs/how-it-works.md).

## From the terminal

Turn on *Settings → Console*, open a new terminal, and:

```bash
phi2ray                    # where things stand, drops included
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

The exe lands in `src-tauri/target/release/phi2ray.exe`. Both builds check every core against the
hashes pinned in `src-tauri/core` and stop if one doesn't match.

**To work on it:** `npm run dev` opens the interface in a browser with fake data and touches
nothing on your network. `npm run tauri dev` runs the real app; for VPN mode, open the terminal
as administrator on Windows, or install a package first on Linux so the helper is there.

**Tests:** `cargo test --manifest-path src-tauri/Cargo.toml` and
`cargo test --manifest-path src-tauri/cli/Cargo.toml`. They change nothing on the system. GitHub
Actions runs them on Windows and Linux for every push.

## Publish a release

Releases are built only by GitHub Actions, from a version tag.

1. **Check the version.** It must be the same in `src-tauri/tauri.conf.json`, `package.json`,
   `package-lock.json`, `packaging/arch/PKGBUILD` and the `Cargo.toml`/`Cargo.lock` of the app,
   `src-tauri/cli` and `src-tauri/helper`:

   ```bash
   node scripts/check-release-version.mjs
   ```

2. **Commit and push to `main`**, and wait until the **Linux check**, **Windows check** and
   **Dependency audit** workflows are green.
3. **Trial build.** In GitHub, open **Actions → Release → Run workflow** on `main`. It builds
   every file without publishing. Its **Summary** shows the **Windows signing** status.
4. **Choose signing.** For a verified Windows publisher, set up SignPath as described in
   [Code signing](CODE_SIGNING.md). To release an unsigned exe instead, add the repository variable
   `ALLOW_UNSIGNED_WINDOWS_RELEASE` = `true` (**Settings → Secrets and variables → Actions →
   Variables**). Complete SignPath settings take precedence.
5. **Tag the release** from that same commit:

   ```bash
   git tag -a v0.2.5 -m "Phi2ray 0.2.5"
   git push origin refs/tags/v0.2.5
   ```

6. **Publish.** When the tagged run succeeds, open **Releases**, review the draft (the Windows
   exe, DEB, RPM, AppImage, Arch package and their SHA-256 checksums) and select **Publish
   release**. If SignPath is configured, approve its signing request during the Windows job.

Keep the Windows file name `Phi2ray-<version>-windows-x64.exe`: the in-app updater looks for
exactly that asset and its GitHub digest.

If a failed run already used the tag and nothing was published, check what the remote tag points
to with `git ls-remote origin "refs/tags/v0.2.5*"`. From the corrected commit, recreate the tag
with `git tag -fa v0.2.5 -m "Phi2ray 0.2.5"` and push it with
`git push --force-with-lease=refs/tags/v0.2.5:OLD_TAG_OBJECT origin refs/tags/v0.2.5`, replacing
`OLD_TAG_OBJECT` with the hash from the row without `^{}`. Re-running the old workflow would build
the old commit.

## Verify the release files

Releases are built by GitHub Actions straight from the tagged commit
([workflow](.github/workflows/release.yml)), only if the dependency audits pass and every core
matches its pinned hash. Compare a file's SHA-256 with the one in the release notes, or verify its
build attestation:

```bash
gh attestation verify <file> -R Phoenix15049/Phi2ray
```

For a release announced as signed, run `Get-AuthenticodeSignature .\Phi2ray-0.2.5-windows-x64.exe`
in PowerShell, check for `Valid`, and compare the certificate's subject with the expected publisher.

## Things people ask

**Google thinks I'm in Iran, but every other site shows the server's country.**
Check the location source at the bottom of Google's results. **From your device** can come from
browser permission or a recent location cookie. **From your internet address** can reflect
Google's own estimate for the exit IP. Compare the browser's public IP with **Connection info**
using VPN mode and split tunnelling off.

**It says connected, but nothing loads.**
The button turns orange and says "No internet". Set the log level to *Info* in Settings,
reconnect, and open Logs. The reason is usually right there.

**What does the small badge next to the clock mean?**
The connection dropped and came back by itself that many times since you connected. Hover it to
see when.

**Split tunnelling for apps does nothing in System proxy mode.**
That's expected. Only VPN mode can see which app a connection comes from. Sites work in every mode.

**Some VLESS configs without TLS won't connect.**
Newer Xray versions refuse unencrypted VLESS unless the server is on a private network.

**My Clash subscription imports only some servers.**
The import lists each skipped entry with the reason, such as port hopping, a plugin or an
unverified certificate. Everything else in the file (groups, rules, DNS) is ignored on purpose.

**Linux: it never asks for my password and VPN mode fails.**
The system needs a polkit agent to ask. Desktops like GNOME, KDE, Cinnamon and Xfce have one. On a
bare window manager, start one yourself, such as `lxpolkit`.

**Linux: I can't see the tray icon.**
GNOME hides tray icons unless you add the AppIndicator extension, which Ubuntu has by default.
Without it, use the normal minimize button: the tray button next to it hides the window with no icon
to bring it back. If that happened, start Phi2ray again and the running window returns.

**Linux: System proxy mode says my desktop isn't supported.**
It works on GNOME, KDE and desktops built on their settings. Use VPN mode elsewhere.

## More

- [How Phi2ray works](docs/how-it-works.md): the kill switch, the Linux helper, updates and what
  doesn't go through the tunnel.
- [Privacy policy](PRIVACY.md).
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
