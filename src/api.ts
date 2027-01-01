import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { mock } from "./mock";

export type Mode = "tun" | "system" | "manual";

export type Profile = {
  id: string;
  name: string;
  protocol: "vless" | "vmess" | "trojan" | "shadowsocks" | "http" | "socks" | "wireguard" | "openvpn" | "hysteria" | "singbox" | "masque";
  address: string;
  port: number;
  groupId: string;
  starred: boolean;
  absoluteEntryIp: string | null;
  stream: { network: string; security: string };
  /** Not encrypted to the server, or its TLS certificate isn't checked. */
  insecure: "unencrypted" | "unverified" | null;
};

export type Subscription = {
  url: string;
  autoUpdate: boolean;
  intervalHours: number;
  updatedAt: number | null;
  lastError: string | null;
  upload: number | null;
  download: number | null;
  total: number | null;
  /** Unix seconds. */
  expire: number | null;
};

export type Group = {
  id: string;
  name: string;
  subscription: Subscription | null;
  sortByDelay: boolean;
};

export type LibraryKind = "group" | "profile";

export const DEFAULT_GROUP = "default";

export type SplitTunnel = {
  enabled: boolean;
  /** exclude: listed apps/sites skip the VPN. include: only they use it. */
  mode: "exclude" | "include";
  apps: string[];
  sites: string[];
};

export type RunningApp = { name: string; path: string };

export type Settings = {
  version: number;
  mode: Mode;
  selected: string | null;
  autoConnect: boolean;
  /** Open Phi2ray when the user signs in to the computer. */
  autostart: boolean;
  /** Pressing connect tests the selected server's group and uses the fastest one. */
  pickFastest: boolean;
  connectTimeout: number | null;
  killSwitch: boolean;
  absoluteMode: boolean;
  absoluteBrowserLocation: boolean;
  absoluteTimezone: string;
  autoReconnect: boolean;
  bypassLan: boolean;
  iranDirect: boolean;
  blockAds: boolean;
  blockQuic: boolean;
  /** Split the TLS handshake with the server into small pieces. */
  fragment: boolean;
  split: SplitTunnel;
  remoteDns: string;
  ipv6: boolean;
  tunStack: "mixed" | "system" | "gvisor";
  tunMtu: number;
  strictRoute: boolean;
  fixedPorts: boolean;
  socksPort: number;
  httpPort: number;
  logLevel: "warning" | "info" | "debug";
  logLines: number;
  testUrl: string;
  language: "en" | "fa";
  theme: "system" | "light" | "dark";
  alwaysOnTop: boolean;
  /** The `phi2ray` console command. */
  console: boolean;
  /** Daily check for a new release, only while connected and through the connection. */
  updateCheck: boolean;
  introduced: boolean;
};

/** The newest release on GitHub, as the last check found it. */
export type UpdateInfo = {
  current: string;
  latest: string;
  newer: boolean;
  page: string;
  notes: string;
  publishedAt: string | null;
  /** This build can download, verify and install it itself (the Windows exe). */
  installable: boolean;
  checkedAt: number;
};

export type Health = { ok: boolean; ms: number | null; checkedAt: number };

/** Bytes per second and session totals through the server. */
export type Traffic = { upSpeed: number; downSpeed: number; upTotal: number; downTotal: number };

export type Session = {
  profileId: string;
  mode: Mode;
  socksPort: number;
  httpPort: number;
  startedAt: number;
  /** When the user connected; automatic restarts don't change it, unlike `startedAt`. */
  connectedAt: number;
  state: "connected" | "reconnecting";
  health: Health | null;
  exit: { ip: string; country: string | null } | null;
  reconnects: number;
  killSwitch: boolean;
  traffic: Traffic;
  /** Drops since the last manual connect, newest last; `outageCount` keeps counting past the list. */
  outages: Outage[];
  outageCount: number;
};

/** One finished connection in the 30-day usage log. Times are Unix ms. */
export type UsageRecord = { profileId: string; name: string; startedAt: number; endedAt: number; up: number; down: number };

/** A stretch when traffic stopped getting through until it came back by itself. Unix ms. */
export type Outage = { startedAt: number; endedAt: number | null };

export type Status = {
  absolute: {
    phase: string;
    timezone: string | null;
    exitIp: string | null;
    error: string | null;
    locationBlocked: boolean;
    browserLocationPolicy: boolean;
  };
  absoluteSupported: boolean;
  session: Session | null;
  firewall: boolean;
  blocked: boolean;
  xrayFound: boolean;
  tunFound: boolean;
  elevated: boolean;
  /** Why the bundled cores couldn't be unpacked (single-exe builds). */
  coreError: string | null;
};

export type About = {
  app: string;
  xray: string | null;
  singBox: string | null;
  coreDir: string;
  dataDir: string;
};

/** One geolocation database's view of an IP. */
export type Geo = {
  source: string;
  ip: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  asn: string | null;
  org: string | null;
  proxy: boolean | null;
  latitude: number | null;
  longitude: number | null;
  error: string | null;
};

/** How the exit IP looks to the rest of the internet. */
export type Quality = {
  /** 0 to 100, higher is better. */
  score: number | null;
  scoreSource: string | null;
  risk: number | null;
  confidence: number | null;
  vpn: boolean | null;
  proxy: boolean | null;
  tor: boolean | null;
  hosting: boolean | null;
  compromised: boolean | null;
  scraper: boolean | null;
  attackCount: number | null;
  network: string | null;
  operator: string | null;
  /** `listed` is null when the list gave no usable answer. */
  blocklists: { name: string; listed: boolean | null }[];
  error: string | null;
};

/** Looked up on request only, always through the server. */
export type ConnectionInfo = {
  exitIp: string;
  exit: Geo[];
  trace: { ip: string; country: string | null; colo: string | null } | null;
  /** Where the connection enters: the server address xray dials. */
  entry: { address: string; ip: string; public: boolean; geo: Geo[] } | null;
  quality: Quality | null;
  checkedAt: number;
};

/** The PC's own connection, checked directly and only while disconnected. Times in ms. */
export type LineReport = {
  ip: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  asn: string | null;
  org: string | null;
  latency: number | null;
  jitter: number | null;
  /** Percent, estimated from short connection attempts. */
  loss: number | null;
  /** `latency` is null when a target never answered. */
  targets: { name: string; latency: number | null; sent: number; lost: number }[];
  checkedAt: number;
};

export type LogPage = { lines: string[]; next: number; kept: number };
export type DelayResult = { id: string; ms: number | null };
/** `qr` is a path of dark squares on a `size` × `size` grid, or null when the link is too long for one. */
export type ShareLink = { link: string; qr: { size: number; path: string } | null };
export type SavedBackup = { path: string; groups: number; servers: number };
export type BackupSummary = { createdAt: number; appVersion: string; groups: number; servers: number };

/** Download sizes of the detailed test in MB; must match `servertest::SIZES`. */
export const SPEED_SIZES = [5, 10, 25];

/** Progress of one server in the detailed test. */
export type ServerTest = {
  id: string;
  /** "waiting" is for its turn to download. */
  stage: "measuring" | "waiting" | "downloading" | "done";
  /** Milliseconds; `first` includes connecting. */
  quality: { first: number | null; latency: number | null; jitter: number | null; sent: number; answered: number } | null;
  /** Bytes per second. */
  speed: number | null;
};
export type SubscriptionResult = { groupId: string; count: number; skipped: number };

/** Error text the backend returns when the chosen options need administrator rights. */
export const ADMIN_REQUIRED = "ADMIN_REQUIRED";

export type Backend = {
  call<T>(cmd: string, args?: Record<string, unknown>): Promise<T>;
  on<T>(event: string, cb: (payload: T) => void): Promise<() => void>;
};

const tauri: Backend = {
  call<T>(cmd: string, args?: Record<string, unknown>) {
    return invoke<T>(cmd, args);
  },
  on<T>(event: string, cb: (payload: T) => void) {
    return listen<T>(event, (e) => cb(e.payload));
  },
};

// Outside Tauri (plain `npm run dev` in a browser) use fake data, so the UI can be
// designed and tested without touching the network.
const backend: Backend = "__TAURI_INTERNALS__" in window || !import.meta.env.DEV ? tauri : mock;

export const api = {
  getState: () => backend.call<{ groups: Group[]; profiles: Profile[]; settings: Settings; update: UpdateInfo | null }>("get_state"),
  importLinks: (text: string, groupId: string, newGroupName?: string) =>
    backend.call<{ groupId: string; added: number; errors: string[] }>("import_links", { text, groupId, newGroupName }),
  readConfigArchive: (base64: string) =>
    backend.call<{ text: string; errors: string[] }>("read_config_archive", { base64 }),
  updateProfile: (id: string, patch: { name?: string; starred?: boolean; absoluteEntryIp?: string }) =>
    backend.call<void>("update_profile", { id, ...patch }),
  moveLibraryItem: (kind: LibraryKind, id: string, earlier: boolean, targetId?: string) =>
    backend.call<void>("move_library_item", { kind, id, earlier, targetId }),
  setGroupSort: (id: string, byDelay: boolean) =>
    backend.call<void>("set_group_sort", { id, byDelay }),
  exportLibraryItem: (kind: LibraryKind, id: string) =>
    backend.call<string>("export_library_item", { kind, id }),
  deleteProfile: (id: string) => backend.call<void>("delete_profile", { id }),
  createGroup: (name: string) => backend.call<string>("create_group", { name }),
  updateGroup: (id: string, name: string, url?: string, autoUpdate?: boolean) =>
    backend.call<void>("update_group", { id, name, url, autoUpdate }),
  deleteGroup: (id: string) => backend.call<void>("delete_group", { id }),
  addSubscription: (url: string) => backend.call<SubscriptionResult>("add_subscription", { url }),
  updateSubscription: (id: string) => backend.call<SubscriptionResult>("update_subscription", { id }),
  /** Returns the settings as saved (split tunnel entries cleaned up). */
  updateSettings: (patch: Partial<Settings>) => backend.call<Settings>("update_settings", { patch }),
  runningApps: () => backend.call<RunningApp[]>("running_apps"),
  /** `pick`: the user pressed connect, so the "pick the fastest" setting may choose another server. */
  connect: (id: string, pick = false) => backend.call<Session>("connect", { id, pick }),
  disconnect: () => backend.call<void>("disconnect"),
  status: () => backend.call<Status>("status"),
  checkConnection: () => backend.call<Health>("check_connection"),
  connectionInfo: () => backend.call<ConnectionInfo>("connection_info"),
  checkLine: () => backend.call<LineReport>("check_line"),
  /** The SOCKS link including its password; fetched only when the user copies it. */
  socksUrl: () => backend.call<string>("socks_url"),
  httpUrl: () => backend.call<string>("http_url"),
  /** Lines after `since` (all kept lines without it), the next number to ask for, and how many the log keeps. */
  getLogs: (since?: number) => backend.call<LogPage>("get_logs", { since }),
  clearLogs: () => backend.call<void>("clear_logs"),
  testDelays: (ids: string[] = []) => backend.call<void>("test_delays", { ids }),
  /** Results arrive as `server-test` events; returns when the test is over or stopped. */
  testServers: (ids: string[], megabytes: number) => backend.call<void>("test_servers", { ids, megabytes }),
  stopServerTest: () => backend.call<void>("stop_server_test"),
  shareProfile: (id: string) => backend.call<ShareLink>("share_profile", { id }),
  /** The text of every QR code on the screen (Windows). Hides the window for a moment. */
  scanScreen: () => backend.call<string[]>("scan_screen"),
  readQr: (width: number, height: number, pixels: string) => backend.call<string[]>("read_qr", { width, height, pixels }),
  createBackup: (password: string, stamp: string) => backend.call<SavedBackup>("create_backup", { password, stamp }),
  readBackup: (text: string, password: string) => backend.call<BackupSummary>("read_backup", { text, password }),
  restoreBackup: (text: string, password: string) => backend.call<void>("restore_backup", { text, password }),
  about: () => backend.call<About>("about"),
  relaunchAsAdmin: () => backend.call<void>("relaunch_as_admin"),
  pingDns: (servers: string[]) => backend.call<(number | null)[]>("ping_dns", { servers }),
  getUsage: () => backend.call<UsageRecord[]>("get_usage"),
  clearUsage: () => backend.call<void>("clear_usage"),
  /** Through the connection when there is one; directly otherwise, since the user asked. */
  checkUpdate: () => backend.call<UpdateInfo>("check_update"),
  /** Downloads and verifies the update, then Phi2ray restarts as the new version. */
  installUpdate: () => backend.call<void>("install_update"),
  quitApp: () => backend.call<void>("quit_app"),
  hideWindow: () => backend.call<void>("hide_window"),
  minimizeWindow: () => backend.call<void>("minimize_window"),
  /** Like the title bar's close button: asks first while connected. */
  closeWindow: () => backend.call<void>("close_window"),
  /** Only the app's own fixed links. */
  openLink: (name: "github" | "site" | "releases") => backend.call<void>("open_link", { name }),
};

export const onEvent = <T,>(event: string, cb: (payload: T) => void) => backend.on<T>(event, cb);
