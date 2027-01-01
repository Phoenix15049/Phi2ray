// Fake backend for designing the UI in a normal browser. Never touches the network.
import { DEFAULT_SETTINGS } from "./defaults";
import type { Backend, Group, Profile, Session, Settings, UsageRecord } from "./api";

type Listener = (payload: unknown) => void;

const listeners = new Map<string, Set<Listener>>();
const emit = (event: string, payload: unknown) => listeners.get(event)?.forEach((l) => l(payload));
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const GB = 1024 ** 3;

let nextId = 1;
const make = (name: string, protocol: Profile["protocol"], network: string, security: string, groupId = "default"): Profile => ({
  id: String(nextId++),
  name,
  protocol,
  address: `server${nextId}.example.com`,
  port: 443,
  groupId,
  starred: false,
  absoluteEntryIp: null,
  stream: { network, security },
  insecure: security === "none" && protocol !== "shadowsocks" ? "unencrypted" : null,
});

let groups: Group[] = [
  { id: "default", name: "My servers", subscription: null, sortByDelay: false },
  {
    id: "sub1",
    name: "FastNet",
    sortByDelay: false,
    subscription: {
      url: "https://panel.example.com/sub/abc",
      autoUpdate: true,
      intervalHours: 12,
      updatedAt: Date.now() - 2 * 3600_000,
      lastError: null,
      upload: 1.2 * GB,
      download: 31.6 * GB,
      total: 50 * GB,
      expire: Math.floor(Date.now() / 1000) + 23 * 86400,
    },
  },
];
// A month of made-up connections for the usage log: a few a day, mostly on the first servers.
let usage: UsageRecord[] = (() => {
  const day = 86_400_000;
  // The last one is a server that has since been deleted.
  const names = ["🇩🇪 Germany · Reality", "🇹🇷 Istanbul WS CDN", "🇳🇱 Amsterdam XHTTP", "🇸🇬 Singapore (old)"];
  const records: UsageRecord[] = [];
  for (let d = 29; d >= 0; d--) {
    const count = (d * 7) % 4;
    for (let i = 0; i < count; i++) {
      const server = (d + i * 3) % names.length === 3 && i ? 3 : (d + i) % 3;
      const endedAt = Date.now() - d * day - i * 3 * 3_600_000 - 600_000;
      const minutes = 20 + ((d * 13 + i * 29) % 160);
      const down = (40 + ((d * 37 + i * 53) % 900)) * 1_048_576;
      records.push({ profileId: server === 3 ? "removed" : String(server + 1), name: names[server], startedAt: endedAt - minutes * 60_000, endedAt, up: Math.round(down / 9), down });
    }
  }
  return records.sort((a, b) => a.endedAt - b.endedAt);
})();

let profiles: Profile[] = [
  make("🇩🇪 Germany · Reality", "vless", "tcp", "reality"),
  make("🇹🇷 Istanbul WS CDN", "vmess", "ws", "tls"),
  make("🇳🇱 Amsterdam XHTTP", "vless", "xhttp", "tls", "sub1"),
  make("🇫🇮 Helsinki gRPC", "vless", "grpc", "tls", "sub1"),
  make("🇺🇸 New York Trojan", "trojan", "tcp", "tls", "sub1"),
  make("🇬🇧 London SS", "shadowsocks", "tcp", "none", "sub1"),
  make("🇨🇦 Toronto plain", "vless", "ws", "none", "sub1"),
  make("🇫🇷 Paris Reality", "vless", "tcp", "reality", "sub1"),
];
// Screenshot helpers: ?demo=connected&lang=fa&theme=light starts the mock in that state.
const params = new URLSearchParams(location.search);
if (params.has("intro")) profiles = [];
let settings: Settings = {
  ...DEFAULT_SETTINGS,
  selected: profiles[0]?.id ?? null,
  // ?intro shows the first-run pages, over an empty list.
  introduced: !params.has("intro"),
  language: params.get("lang") === "fa" ? "fa" : "en",
  theme: (params.get("theme") as Settings["theme"]) ?? DEFAULT_SETTINGS.theme,
  // ?absolute previews the Absolute palette.
  absoluteMode: params.has("absolute"),
  split: params.get("split")
    ? { enabled: true, mode: "exclude", apps: ["Telegram.exe"], sites: ["digikala.com"] }
    : DEFAULT_SETTINGS.split,
};
let session: Session | null =
  params.get("demo") === "connected" || params.get("demo") === "reconnecting" || params.get("demo") === "nointernet"
    ? {
        profileId: profiles[0].id,
        mode: "tun",
        socksPort: 49731,
        httpPort: 50212,
        startedAt: Date.now() - 754_000,
        connectedAt: Date.now() - 754_000,
        state: params.get("demo") === "reconnecting" ? "reconnecting" : "connected",
        health: { ok: params.get("demo") !== "nointernet", ms: params.get("demo") === "nointernet" ? null : 184, checkedAt: Date.now() },
        exit: { ip: "203.0.113.24", country: "DE" },
        reconnects: 0,
        killSwitch: true,
        traffic: { upSpeed: 96_000, downSpeed: 2_300_000, upTotal: 21_000_000, downTotal: 486_000_000 },
        // ?drops shows the drop counter with a few past drops.
        outages: params.has("drops")
          ? [
              { startedAt: Date.now() - 520_000, endedAt: Date.now() - 506_000 },
              { startedAt: Date.now() - 300_000, endedAt: Date.now() - 296_000 },
              { startedAt: Date.now() - 61_000, endedAt: Date.now() - 18_000 },
            ]
          : [],
        outageCount: params.has("drops") ? 3 : 0,
      }
    : null;
let serverTest = 0;
const logs: string[] = [];
/** Lines ever logged, like the backend's numbering: a clear keeps counting. */
let logTotal = 0;
const log = (...lines: string[]) => {
  logs.push(...lines);
  logTotal += lines.length;
};

const blocked = params.get("demo") === "blocked";
const mockStatus = () => ({
  session,
  absoluteSupported: true,
  absolute: {
    phase: settings.absoluteMode ? (session ? "active" : "armed") : "off",
    timezone: settings.absoluteMode && session ? (settings.absoluteTimezone || "America/Toronto") : null,
    exitIp: session?.exit?.ip ?? null,
    error: null,
    locationBlocked: settings.absoluteMode,
    browserLocationPolicy: settings.absoluteMode && settings.absoluteBrowserLocation,
  },
  firewall: settings.absoluteMode || !!session?.killSwitch || blocked,
  blocked: (settings.absoluteMode || blocked) && !session,
  xrayFound: true, tunFound: true, elevated: true, coreError: null,
});

// ?update pretends a newer release exists; ?update=page one that this build can't install itself.
const updateInfo = () => {
  const newer = params.has("update");
  return {
    current: "0.2.6",
    latest: newer ? "0.2.7" : "0.2.6",
    newer,
    page: "https://github.com/Phoenix15049/Phi2ray/releases/tag/v0.2.6",
    notes: "",
    publishedAt: null,
    installable: newer && params.get("update") !== "page",
    checkedAt: Date.now(),
  };
};
if (params.has("update")) setTimeout(() => emit("update-available", updateInfo()), 1500);

const handlers: Record<string, (args: Record<string, any>) => unknown> = {
  get_state: () => ({ groups, profiles, settings, update: null }),
  import_links: ({ text, groupId, newGroupName }) => {
    const links = String(text).split(/\s+/).filter((l) => l.includes("://"));
    if (links.length && newGroupName) {
      groupId = `g${nextId++}`;
      groups = [...groups, { id: groupId, name: newGroupName, subscription: null, sortByDelay: false }];
    }
    profiles = [...profiles, ...links.map((_, i) => make(`Imported ${i + 1}`, "vless", "ws", "tls", groupId))];
    return { groupId, added: links.length, errors: [] };
  },
  update_profile: ({ id, name, starred, absoluteEntryIp }) => {
    profiles = profiles.map((p) => p.id === id ? { ...p, name: name ?? p.name, starred: starred ?? p.starred,
      absoluteEntryIp: absoluteEntryIp === undefined ? p.absoluteEntryIp : absoluteEntryIp || null } : p);
  },
  set_group_sort: ({ id, byDelay }) => {
    groups = groups.map((g) => g.id === id ? { ...g, sortByDelay: byDelay } : g);
  },
  move_library_item: ({ kind, id, earlier, targetId }) => {
    const list = kind === "group" ? groups : profiles;
    const profile = profiles.find((p) => p.id === id);
    const positions = list.map((item, index) => ({ item, index })).filter(({ item }) =>
      kind === "group" || ("starred" in item && item.groupId === profile?.groupId && item.starred === profile?.starred));
    const index = positions.findIndex(({ item }) => item.id === id);
    const to = targetId ? positions.findIndex(({ item }) => item.id === targetId) : index + (earlier ? -1 : 1);
    if (index < 0 || !positions[to]) return;
    const reordered = positions.map(({ item }) => item);
    reordered.splice(to, 0, reordered.splice(index, 1)[0]);
    const byPosition = new Map(positions.map(({ index }, i) => [index, reordered[i]]));
    if (kind === "group") groups = groups.map((item, i) => (byPosition.get(i) as Group) ?? item);
    else profiles = profiles.map((item, i) => (byPosition.get(i) as Profile) ?? item);
  },
  export_library_item: ({ kind, id }) => {
    const data = profiles.filter((p) => kind === "group" ? p.groupId === id : p.id === id)
      .map((p) => ({ remarks: p.name, outbounds: [{ protocol: "trojan", settings: { address: p.address, port: p.port, password: "demo" } }] }));
    return JSON.stringify(kind === "group" ? data : data[0], null, 2);
  },
  delete_profile: ({ id }) => {
    profiles = profiles.filter((p) => p.id !== id);
  },
  create_group: ({ name }) => {
    const id = `g${nextId++}`;
    groups = [...groups, { id, name, subscription: null, sortByDelay: false }];
    return id;
  },
  update_group: ({ id, name, url, autoUpdate }) => {
    groups = groups.map((g) =>
      g.id !== id
        ? g
        : {
            ...g,
            name,
            subscription: g.subscription && {
              ...g.subscription,
              url: url ?? g.subscription.url,
              autoUpdate: autoUpdate ?? g.subscription.autoUpdate,
            },
          },
    );
  },
  delete_group: ({ id }) => {
    groups = groups.filter((g) => g.id !== id);
    profiles = profiles.filter((p) => p.groupId !== id);
  },
  add_subscription: async ({ url }) => {
    await wait(1200);
    if (!String(url).startsWith("http")) throw "Subscription links must start with https:// or http://";
    const id = `g${nextId++}`;
    groups = [
      ...groups,
      {
        id,
        name: new URL(url).host,
        sortByDelay: false,
        subscription: { url, autoUpdate: true, intervalHours: 12, updatedAt: Date.now(), lastError: null, upload: null, download: 0, total: null, expire: null },
      },
    ];
    profiles = [...profiles, make("Imported A", "vless", "ws", "tls", id), make("Imported B", "trojan", "tcp", "tls", id)];
    return { groupId: id, count: 2, skipped: 0 };
  },
  update_subscription: async ({ id }) => {
    await wait(1000);
    groups = groups.map((g) => (g.id === id && g.subscription ? { ...g, subscription: { ...g.subscription, updatedAt: Date.now() } } : g));
    return { groupId: id, count: profiles.filter((p) => p.groupId === id).length, skipped: 0 };
  },
  update_settings: ({ patch }) => {
    const s = { ...settings, ...patch };
    if (s.absoluteMode !== settings.absoluteMode || (s.absoluteMode && s.absoluteTimezone !== settings.absoluteTimezone)) session = null;
    if (s.tunMtu < 1280 || s.tunMtu > 9000) throw "MTU must be between 1280 and 9000.";
    const bad = s.split.sites.find((x: string) => !/^[\w.:/-]+\.[\w.:/-]+$/.test(x.replace(/^https?:\/\//, "")));
    if (bad) throw `"${bad}" isn't a valid site, IP or IP range.`;
    const clean = (x: string) => x.toLowerCase().replace(/^https?:\/\//, "").replace(/^www\./, "").split("/")[0];
    settings = { ...s, split: { ...s.split, sites: [...new Set<string>(s.split.sites.map(clean))] } };
    return settings;
  },
  running_apps: async () => {
    await wait(300);
    return [
      { name: "Telegram.exe", path: "C:\\Users\\you\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe" },
      { name: "chrome.exe", path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" },
      { name: "steam.exe", path: "C:\\Program Files (x86)\\Steam\\steam.exe" },
      { name: "Code.exe", path: "C:\\Users\\you\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe" },
      { name: "Discord.exe", path: "C:\\Users\\you\\AppData\\Local\\Discord\\app-1.0.9\\Discord.exe" },
    ];
  },
  connect: async ({ id, pick }) => {
    if (pick && settings.pickFastest && !settings.absoluteMode) {
      emit("picking", true);
      await wait(1500);
      const group = profiles.find((p) => p.id === id)?.groupId;
      id = profiles.filter((p) => p.groupId === group).pop()?.id ?? id;
      emit("picking", false);
    }
    if (settings.absoluteMode && profiles.find((p) => p.id === id)?.insecure) throw "Absolute requires an encrypted connection with verified security.";
    await wait(900);
    const port = () => 49152 + Math.floor(Math.random() * 10000);
    session = {
      profileId: id,
      mode: settings.absoluteMode ? "tun" : settings.mode,
      socksPort: settings.fixedPorts ? settings.socksPort : port(),
      httpPort: settings.fixedPorts ? settings.httpPort : port(),
      startedAt: Date.now(),
      connectedAt: Date.now(),
      state: "connected",
      health: null,
      exit: null,
      reconnects: 0,
      killSwitch: settings.absoluteMode || settings.killSwitch,
      traffic: { upSpeed: 0, downSpeed: 0, upTotal: 0, downTotal: 0 },
      outages: [],
      outageCount: 0,
    };
    setTimeout(() => {
      if (session) session = { ...session, health: { ok: true, ms: 184, checkedAt: Date.now() }, exit: { ip: "2.59.135.114", country: "DE" } };
    }, 1500);
    log("[app] Connecting (mock)", "[xray] Xray 26.10.21 started (mock)");
    return session;
  },
  disconnect: () => {
    session = null;
  },
  status: () => {
    if (session) {
      // Fake a busy connection so the speed display moves.
      const down = Math.round(200_000 + Math.random() * 2_400_000);
      const up = Math.round(20_000 + Math.random() * 180_000);
      const t = session.traffic;
      session = { ...session, traffic: { downSpeed: down, upSpeed: up, downTotal: t.downTotal + down, upTotal: t.upTotal + up } };
    }
    return mockStatus();
  },
  ping_dns: async ({ servers }) => {
    await wait(700);
    return (servers as string[]).map((s) => (s.startsWith("https") ? (Math.random() < 0.15 ? null : Math.round(40 + Math.random() * 250)) : null));
  },
  quit_app: () => {
    session = null;
    location.reload();
  },
  get_usage: () => usage,
  clear_usage: () => {
    usage = [];
  },
  hide_window: () => {},
  minimize_window: () => {},
  close_window: () => emit("close-requested", null),
  open_link: () => {},
  socks_url: () => {
    if (!session) throw "Not connected.";
    return `socks5://mockuser:mockpass@127.0.0.1:${session.socksPort}`;
  },
  http_url: () => {
    if (!session || session.mode === "tun") throw "No HTTP proxy.";
    const address = `127.0.0.1:${session.httpPort}`;
    return session.mode === "manual" ? `http://mockuser:mockpass@${address}` : address;
  },
  check_connection: async () => {
    await wait(400);
    const health = { ok: true, ms: Math.round(120 + Math.random() * 400), checkedAt: Date.now() };
    if (session) session = { ...session, health };
    return health;
  },
  connection_info: async () => {
    await wait(1100);
    if (!session) throw "Not connected.";
    // Documentation-range IPs: an entry relay in one country, the exit in another.
    const exit = { ip: "203.0.113.24", region: "Hesse", asn: "AS64500", org: "Example Hosting GmbH", proxy: null, latitude: 50.05, longitude: 8.7, error: null };
    return {
      exit: [
        { ...exit, source: "ipapi.co", country: "DE", city: "Neu-Isenburg" },
        { ...exit, source: "IPQuery", country: "DE", city: "Frankfurt am Main" },
        { ...exit, source: "FreeIPAPI", country: "DE", city: "Frankfurt am Main", proxy: false },
      ],
      trace: { ip: "203.0.113.24", country: "DE", colo: "FRA" },
      exitIp: "203.0.113.24",
      entry: {
        address: profiles.find((p) => p.id === session?.profileId)?.address ?? "server.example.com",
        ip: "198.51.100.7",
        public: true,
        geo: [
          { source: "ipapi.co", ip: "198.51.100.7", country: "AE", region: "Dubai", city: "Dubai", asn: "AS64501", org: "Example Telecom", proxy: null, latitude: 25.2, longitude: 55.3, error: null },
          { source: "IPQuery", ip: null, country: null, region: null, city: null, asn: null, org: null, proxy: null, latitude: null, longitude: null, error: "Rate limited, try later" },
        ],
      },
      quality: {
        score: 50,
        scoreSource: "IPQuery",
        risk: 50,
        confidence: 95,
        vpn: true,
        proxy: false,
        tor: false,
        hosting: true,
        compromised: false,
        scraper: null,
        attackCount: 3,
        network: "Hosting",
        operator: null,
        blocklists: [
          { name: "Barracuda", listed: false },
          { name: "blocklist.de", listed: false },
          { name: "DroneBL", listed: false },
          { name: "SpamCop", listed: true },
          { name: "s5h", listed: null },
        ],
        error: null,
      },
      checkedAt: Date.now(),
    };
  },
  // ?line=fair|poor|none previews the other verdicts.
  check_line: async () => {
    await wait(1300);
    if (session) throw "The connection is changing. Try again in a moment.";
    const own = { ip: "198.51.100.42", country: "IR", region: "Tehran", city: "Tehran", asn: "AS64502", org: "Example Broadband", checkedAt: Date.now() };
    const row = (name: string, latency: number | null, lost: number) => ({ name, latency, sent: 20, lost: latency === null ? 20 : lost });
    switch (params.get("line")) {
      case "fair":
        return { ...own, latency: 164, jitter: 22, loss: 2.5, targets: [row("Cloudflare", null, 20), row("Google", 164, 1), row("Quad9", 181, 0)] };
      case "poor":
        return { ...own, latency: 412, jitter: 96, loss: 12.5, targets: [row("Cloudflare", 412, 2), row("Google", 455, 3), row("Quad9", 498, 5)] };
      case "none":
        return { ...own, ip: null, country: null, region: null, city: null, asn: null, org: null, latency: null, jitter: null, loss: null,
          targets: [row("Cloudflare", null, 20), row("Google", null, 20), row("Quad9", null, 20)] };
      default:
        return { ...own, latency: 48, jitter: 4, loss: 0, targets: [row("Cloudflare", 48, 0), row("Google", 61, 0), row("Quad9", 73, 1)] };
    }
  },
  get_logs: ({ since }) => {
    const first = logTotal - logs.length;
    const skip = since == null ? 0 : Math.min(Math.max(since - first, 0), logs.length);
    return { lines: logs.slice(skip), next: logTotal, kept: logs.length };
  },
  clear_logs: () => {
    logs.length = 0;
  },
  check_update: async () => {
    await wait(700);
    return updateInfo();
  },
  install_update: async () => {
    for (let percent = 0; percent <= 100; percent += 4) {
      emit("update-progress", percent);
      await wait(120);
    }
    await wait(1500);
    throw "Updates can't be installed in the preview.";
  },
  test_servers: async ({ ids, megabytes }) => {
    const run = ++serverTest;
    const step = (id: string, stage: string, quality: unknown = null, speed: number | null = null) => {
      if (run === serverTest) emit("server-test", { id, stage, quality, speed });
    };
    const alive: [string, unknown][] = [];
    for (const [i, id] of (ids as string[]).entries()) {
      if (run !== serverTest) return;
      step(id, "measuring");
      await wait(500);
      const dead = i % 5 === 3;
      const first = 380 + ((i * 197) % 900);
      const quality = dead ? { first: null, latency: null, jitter: null, sent: 2, answered: 0 }
        : { first, latency: Math.round(first / 3), jitter: 3 + ((i * 11) % 40), sent: 10, answered: i % 4 === 2 ? 9 : 10 };
      step(id, megabytes && !dead ? "waiting" : "done", quality);
      if (!dead) alive.push([id, quality]);
    }
    if (megabytes) for (const [i, [id, quality]] of alive.entries()) {
      if (run !== serverTest) return;
      step(id, "downloading", quality);
      await wait(700);
      step(id, "done", quality, i % 4 === 3 ? null : 900_000 + i * 1_350_000);
    }
  },
  stop_server_test: () => {
    serverTest++;
  },
  share_profile: async ({ id }) => {
    await wait(150);
    const p = profiles.find((x) => x.id === id);
    if (p?.protocol === "shadowsocks") throw "This server uses options a share link can't carry. Copy its configuration JSON instead.";
    // Not a readable code, only something that looks like one.
    let path = "";
    for (let y = 4; y < 49; y++) for (let x = 4; x < 49; x++) if ((x * 7 + y * 13 + x * y) % 5 < 2) path += `M${x} ${y}h1v1h-1z`;
    return { link: `${p?.protocol}://demo@${p?.address}:443#Demo`, qr: { size: 53, path } };
  },
  scan_screen: async () => {
    await wait(700);
    return params.has("noqr") ? [] : ["vless://demo@server.example.com:443?security=tls&type=ws#From%20QR"];
  },
  read_qr: async () => {
    await wait(200);
    return params.has("noqr") ? [] : ["vless://demo@server.example.com:443?security=tls&type=ws#From%20picture"];
  },
  create_backup: async ({ stamp }) => {
    await wait(700);
    return { path: `C:\\Users\\you\\Downloads\\phi2ray-backup-${stamp}.phi2ray`, groups: groups.length, servers: profiles.length };
  },
  read_backup: async ({ password }) => {
    await wait(600);
    if (password === "wrong") throw "The password is wrong, or the file is damaged.";
    return { createdAt: Date.now() - 86_400_000, appVersion: "0.2.6", groups: groups.length, servers: profiles.length };
  },
  restore_backup: () => wait(600),
  test_delays: async ({ ids }) => {
    const targets = ids.length ? profiles.filter((p) => ids.includes(p.id)) : profiles;
    await Promise.all(
      targets.map(async (p) => {
        await wait(300 + Math.random() * 1500);
        emit("delay", { id: p.id, ms: Math.random() < 0.2 ? null : Math.round(80 + Math.random() * 900) });
      }),
    );
  },
  about: () => ({
    app: "0.1.3",
    xray: "26.10.21",
    singBox: "1.14.4",
    coreDir: "C:\\Phi2ray\\core",
    dataDir: "C:\\Users\\you\\AppData\\Roaming\\com.phi2ray.app",
  }),
  relaunch_as_admin: () => {},
};

export const mock: Backend = {
  async call<T>(cmd: string, args: Record<string, unknown> = {}) {
    const handler = handlers[cmd];
    if (!handler) throw new Error(`mock: unknown command ${cmd}`);
    return (await handler(args)) as T;
  },
  async on<T>(event: string, cb: (payload: T) => void) {
    const set = listeners.get(event) ?? new Set<Listener>();
    set.add(cb as Listener);
    listeners.set(event, set);
    return () => {
      set.delete(cb as Listener);
    };
  },
};
