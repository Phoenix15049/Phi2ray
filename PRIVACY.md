# Privacy policy

Phi2ray has no accounts, telemetry or analytics, and there's no Phi2ray server.
Your servers, subscriptions and settings stay on your computer, encrypted for your account.
Logs are kept in memory only and are gone when Phi2ray closes.

Phi2ray only contacts other systems for the things below.

## Systems you choose

- **Your servers and subscription links**, when you connect, test or update them. *Test* contacts
  each server directly, so it sees your real IP, as with any client.
  While disconnected and unblocked, subscription refresh also runs directly. A refresh started
  during a connection change reports that the connection is busy. Use HTTPS to protect
  subscription links.
- **Your DNS server** (Settings → DNS), for lookups in VPN mode. It's reached through your
  connection. The default is Cloudflare. The sing-box bridge uses Cloudflare DNS-over-HTTPS
  through the selected proxy path when the bridge needs to resolve a destination.
- **Your test URL** (Settings → Diagnostics), to check that traffic gets through. It's requested
  through your server after connecting, every 15 seconds while connected, and during *Test*.
  The default is Google's `generate_204`.

*Pick the fastest*, when you turn it on, tests the servers of one group the same way each time you
press connect. Backups, QR codes and reading a QR from the screen stay on your computer.

## Systems Phi2ray chooses

- **Encrypted DNS: Cloudflare (`1.1.1.1`), Google (`8.8.8.8`) and Quad9 (`9.9.9.9`).** When you
  connect in VPN mode, with the kill switch on or using a sing-box bridge, and your server is a domain name, they're asked
  for that name, so your network's DNS doesn't see it. In ordinary mode, if they don't answer and no address was
  confirmed in the last 7 days, your system's DNS is asked instead. Using a server's IP address
  in its link avoids these lookups entirely.
- **Absolute startup DNS.** Direct encrypted lookups also try Cloudflare's `1.0.0.1` and Google's
  `8.8.4.4` with their TLS hostnames. If none of them answers and no address from the last day is
  known, Quad9's `149.112.112.112` and AdGuard's unfiltered `94.140.14.140` are asked as well. The public address confirmed through a successful HTTPS
  probe for the same authenticated profile can be reused from the encrypted store, for 24 hours normally and for 30 days
  when no encrypted DNS server answers.
  If encrypted DNS is unavailable, Absolute can also check a recent public address learned in
  ordinary mode or read the Windows DNS cache locally. It sends no ordinary DNS query for the
  address and verifies the new tunnel before opening user traffic.
- **Cloudflare (`speed.cloudflare.com`), for the download part of the detailed test.** Only when you
  turn that part on. The file is downloaded through the server being tested, which is contacted
  directly like in *Test*.
- **Cloudflare (`1.1.1.1/cdn-cgi/trace`).** Asked through your connection after connecting, to
  show your exit IP and country.
- **Connection info: ipapi.co, IPQuery, FreeIPAPI, Cloudflare and proxycheck.io.** Requests run
  through your server while this page is in use. ipapi.co and IPQuery receive the public entry IP
  when it is available. The displayed exit IP is checked with proxycheck.io. If that service has no
  risk score, IPQuery's score is used for the same exit IP, with an explicit lookup if its first
  answer reported a different exit. IPv4 exits are also checked against public DNS blocklists
  (Barracuda, blocklist.de, DroneBL, SpamCop and s5h) through Cloudflare's encrypted DNS.
- **Connection info while disconnected: Cloudflare, Google, Quad9 and ipapi.co.** Opening this page
  without a connection checks your own line, so these requests go out directly and show your real
  IP. Phi2ray opens 20 short connections to each of `1.1.1.1`, `8.8.8.8` and `9.9.9.9` to measure
  latency and loss, and asks Cloudflare and ipapi.co (or IPQuery, if that fails) for your address
  and provider. It never happens on its own, or while traffic is blocked or Absolute is on.
- **Absolute mode: Cloudflare and ipapi.co.** Through the VPN, Cloudflare reports the IPv4 exit
  and ipapi.co estimates its timezone. The check runs at connection setup and periodically
  while Absolute is active. A manual timezone skips the ipapi.co request.

The connection map can estimate your location from your computer's timezone locally. Absolute
hides that marker because it changes the system timezone to the VPN exit's timezone.

- **GitHub (`api.github.com`), for updates.** With *Settings → About → Check for updates* on
  (the default), Phi2ray asks GitHub for the newest release when it opens, and once a day while
  connected. While connected, this goes through your server and GitHub sees its address. If
  nothing is connected when Phi2ray opens, or when you press *Check now* or *Update*, GitHub is
  asked directly and sees yours, but never while traffic is blocked or Absolute is on. The
  request carries a generic User-Agent and nothing about you. On Windows, *Update* downloads the release file from GitHub through the same path.
  Turn the setting off to stop automatic checks.

These services have their own privacy policies. Your server's operator can see the traffic you
send through it, as with any VPN or proxy.
