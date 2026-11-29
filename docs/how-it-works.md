# How Phi2ray works

The [README](../README.md) covers using Phi2ray. This page is for people who want to know what it
does under the hood and why.

```
 your apps ──► Phi2ray VPN adapter (sing-box) ──► Xray ──► your server ──► internet
                          │                         │
                          └──── DNS over HTTPS ─────┘
```

- **sing-box** runs the virtual network adapter, routing and DNS in VPN mode. The adapter hands
  connections to Xray, so the same Xray transports work in VPN and proxy modes.
- **Xray** talks to your server. Its own connection is routed around the tunnel by the system
  itself, so it can't loop back into it.
- Supported sing-box outbounds and userspace endpoints use an additional sing-box process.
  Xray reaches it over a private, authenticated loopback proxy. Phi2ray chooses its listeners
  and routes and pins the outer server IP. The Linux helper runs the bridge as its core account
  with no additional capabilities.
- On Linux the cores use a dedicated route exemption by UID. On Windows the VPN server's IP
  needs a host route outside the TUN. Keep the kill switch on to block ordinary applications
  from using that route directly.
- Your server details reach the cores through stdin and are never written to disk as plain text.

## Windows and Linux

The two versions share everything above, the interface and the connection logic. They differ in
how they get the rights a VPN needs.

| | Windows | Linux |
|---|---|---|
| Who runs as admin | The whole app (one UAC prompt at start) | Only `phi2ray-helper`, started through `pkexec` the first time it's needed |
| Cores live in | `C:\Program Files\Phi2ray`, unpacked from the exe | `/usr/lib/phi2ray`, from the package. AppImage bundles cores for unprivileged proxy use. |
| Cores run as | Elevated | The `phi2ray-core` system account, not root |
| Kill switch | Windows Filtering Platform | An nftables table |
| Saved servers | DPAPI | A key in the desktop's keyring |
| System proxy | WinINet | GNOME (GSettings) and KDE (`kioslaverc`) settings |
| Console pipe | Named pipe | Unix socket in `$XDG_RUNTIME_DIR/phi2ray` |

### The Linux helper

On Linux the window never runs as root. A web view has no business being root, and Wayland
wouldn't show it anyway. Everything that needs root is in one small program with three
dependencies, `src-tauri/helper`.

- `pkexec` starts it with pipes on its stdin and stdout. There's no socket and no background
  service, so only the app that started it can talk to it. It's gone when the app is, and nothing
  runs as root while the app isn't running.
- It runs cores only from its own folder, and refuses to start if anyone but root could change
  that folder.
- Xray runs as `phi2ray-core` with no extra rights. sing-box runs as the same account, with only
  the five capabilities its own systemd unit asks for. Both lose every other capability, can't gain
  new ones, and die with the helper.
- It doesn't take the app's word for the sing-box config: it accepts exactly the shape Phi2ray
  builds and refuses anything that could name a file or open a control port
  (`check_tun_config` in `src-tauri/src/helper_protocol.rs`).
- The proxy modes without the kill switch need no root at all, so no password is asked for.

## The kill switch

It's a set of firewall rules, not a timer. While it's on, only these get out:

- loopback,
- the two cores. On Windows only as Phi2ray starts them, with administrator rights. On Linux only
  the `phi2ray-core` account, which only root can use,
- traffic through the VPN adapter,
- DHCP and selected IPv6 link-local traffic, so your network keeps working. Windows matches
  DHCP traffic to the Windows DHCP service. Linux matches the client and server UDP ports,
- your local network, if you want printers and the router to stay reachable.

If Phi2ray crashes while the kill switch is active, the rules stay and the app offers to reconnect or unblock
when opened again. Restarting clears ordinary rules. Absolute uses persistent Windows rules.
The ordinary kill switch starts protecting traffic during a connection attempt and releases the
block after a first failed attempt from idle. An already protected connection keeps its block.
While connected, Phi2ray checks its Windows filter identities or compares the live Linux table
with the rules recorded by the helper.

On Windows, Phi2ray also checks which interface the OS selects for sample public routes before
reporting VPN mode ready and periodically while connected. The check sends no packets.

Replacing the rules never leaves a gap: Windows adds the new set before removing the old one, and
Linux swaps them in a single nftables transaction. The Linux rules cover forwarding through
the host's nftables chain. VM, container and bridge coverage depends on the host network setup.

## Keeping things private

- The SOCKS port and Manual mode's HTTP port require credentials. Click the endpoints to copy
  connection URLs. System proxy mode's loopback HTTP port is open to local programs for
  compatibility. VPN mode exposes only the authenticated endpoints used by Phi2ray and the adapter.
- Phi2ray checks the owners of the expected TCP listeners on startup and during connection
  monitoring. Xray recovery withdraws its dependants and rotates automatic endpoints and
  credentials. This check does not cover dynamic UDP sockets or replace packet-level verification.
- In System proxy mode, automatic proxy detection (WPAD) and setup scripts are off while you're
  connected, so a fake one on public Wi-Fi can't send your browser around the proxy.
- Your server's name is looked up over encrypted DNS first. Ordinary mode may fall back to a
  recent public DNS result or to system DNS. Absolute uses encrypted DNS through the current
  tunnel where available, or directly through fixed HTTPS resolvers under its firewall barrier.
  A healthy connection to the same authenticated profile can supply its current address during
  the switch. If encrypted DNS is unavailable, Absolute tries the same profile's verified address
  from the past 24 hours, a recent public address learned in ordinary mode, or an unexpired public
  address in the Windows DNS cache. The cache lookup sends no DNS traffic. Only transports that
  authenticate the server qualify for these cached addresses. From the server menu,
  **Absolute entry IP** accepts a provider-confirmed public IP without changing the hostname
  or port in the profile. Absolute checks the new connection through the protected probe
  before opening user routes.
- Saved servers are encrypted for your account, which keeps them safe if the file is copied
  somewhere else. Programs running as you can still read them, as with any app. On Linux systems
  with no keyring the key sits in a file next to them, readable only by you, which protects less.
- Subscriptions are capped at 8 MB and 2000 servers. Direct downloads reject unsafe redirects
  and check resolved hostnames for public addresses. Proxied subscriptions require the final
  URL. Plain `http://` subscriptions never update by themselves.
- Error messages never include a subscription link or a server's password, so logs are safe to
  share, and the window itself never receives your servers' passwords.

## Staying connected

- Phi2ray only reports *connected* once the VPN adapter is really up.
- When something breaks, Phi2ray stops the old adapter and proxy before rebuilding them.
  Keep the kill switch on to block direct traffic during recovery.
- If the server stops answering, Xray is restarted after 15 seconds, then less and less often (up
  to every two minutes), since every restart drops all open connections.
- While connected, subscription updates and the DNS test always go through your server, even when
  the split tunnel would send other traffic directly.

## Protecting the cores on Windows

Phi2ray runs as admin there, so anyone able to swap a core would gain admin rights. The cores are
unpacked into `C:\Program Files\Phi2ray`, where only administrators can change anything. Each file
is checked against the hash recorded at build time and kept open with writing blocked until
Phi2ray exits. Your data lives in the same place, in a folder per account, so Phi2ray never writes
where other programs could redirect it.

## Console control

It's off until you turn it on. The `phi2ray` command talks to the app over a local channel only
your account can open, and never from another computer. Commands do what the window does, and no
answer includes a server password or the SOCKS credentials. While it's on, programs running as you
can control the connection and read the log, so leave it off if you don't use it.

On Windows the command also checks that the other end belongs to Administrators, which only
Phi2ray itself can do. On Linux the app runs as you, so that check doesn't exist: the command
trusts your own runtime folder, and the app checks that the caller is your account.

## What doesn't go through the tunnel

- Your local network, while *Local network outside the VPN* is on.
- Apps and sites you exclude with split tunnel, or with *Only via VPN*, everything you didn't list.
- Iranian sites, if you turn that option on. Their names are also looked up with your network's
  DNS.
- Anything addressed to your server's own IP. That's how the tunnel itself gets out; it only matters
  if your server sits behind a CDN address other sites share.
- *Test* on the server list connects straight to each server, as every client does.

## Where things live

```
src/                      the interface (React)
src-tauri/src/
  connection.rs           connecting, disconnecting, and the watcher that keeps things alive
  firewall.rs             the kill switch
  config.rs, tun.rs       Xray and sing-box configs
  split.rs                split tunnel rules
  parser.rs               share links and subscriptions
  subscription.rs         downloading and merging subscriptions
  netinfo.rs              the connection info lookup
  platform.rs             what differs between systems (Linux: the *_linux.rs files)
  helper.rs               the app's end of the Linux helper
  helper_protocol.rs      what both ends agree on, including the nftables rules
src-tauri/helper/         the Linux helper
src-tauri/cli/            the phi2ray command
src-tauri/core/           Xray and sing-box binaries (not in git)
packaging/arch/           the Arch package
```
