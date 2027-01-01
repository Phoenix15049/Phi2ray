import { createContext, ReactNode, useContext, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Outage, Profile } from "./api";
import { T, useT } from "./i18n";

/** A server's delay: milliseconds, null for failed, "testing" while running, undefined if never tested. */
export type Delay = number | null | "testing" | undefined;

const svg = (children: ReactNode, size = 18) => (
  <svg
    viewBox="0 0 24 24"
    width={size}
    height={size}
    fill="none"
    stroke="currentColor"
    strokeWidth="1.7"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    {children}
  </svg>
);

export const Icon = {
  grip: () => <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.35" strokeLinecap="round" aria-hidden="true"><path d="M4 6h8M4 10h8" /></svg>,
  edit: () => svg(<path d="m14 6 4 4M4 20l4.5-1L20 7.5 16.5 4 5 15.5z" />, 14),
  star: (filled = false) => svg(<path fill={filled ? "currentColor" : "none"} d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1.1 6.2-5.6-2.9-5.6 2.9 1.1-6.2L3 9.6l6.2-.9z" />, 14),
  power: (size?: number) =>
    svg(
      <>
        <path d="M12 3v8" />
        <path d="M6.6 6.6a8 8 0 1 0 10.8 0" />
      </>,
      size,
    ),
  plus: () => svg(<path d="M12 5v14M5 12h14" />, 16),
  bolt: () => svg(<path d="M13 2 4 14h7l-1 8 9-12h-7z" />, 16),
  search: () =>
    svg(
      <>
        <circle cx="11" cy="11" r="7" />
        <path d="m20 20-3.5-3.5" />
      </>,
      16,
    ),
  settings: () =>
    svg(
      <>
        <path d="M4 7h10M18 7h2M4 17h2M10 17h10" />
        <circle cx="16" cy="7" r="2" />
        <circle cx="8" cy="17" r="2" />
      </>,
    ),
  terminal: () =>
    svg(
      <>
        <path d="m5 8 4 4-4 4M12 16h7" />
        <rect x="2" y="3" width="20" height="18" rx="3" />
      </>,
    ),
  trash: () => svg(<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" />, 16),
  close: () => svg(<path d="M6 6l12 12M18 6 6 18" />),
  copy: () =>
    svg(
      <>
        <rect x="9" y="9" width="11" height="11" rx="2" />
        <path d="M5 15V5a1 1 0 0 1 1-1h9" />
      </>,
      13,
    ),
  sort: () => svg(<path d="M7 4v16M3 16l4 4 4-4M17 20V4M13 8l4-4 4 4" />, 16),
  shield: (size?: number) => svg(<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z" />, size),
  globe: () =>
    svg(
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M3 12h18M12 3c2.5 3 2.5 15 0 18M12 3c-2.5 3-2.5 15 0 18" />
      </>,
    ),
  plug: () => svg(<path d="M9 2v6M15 2v6M6 8h12v3a6 6 0 0 1-12 0zM12 17v5" />),
  check: () => svg(<path d="m5 12 5 5 9-10" />, 16),
  refresh: () => svg(<path d="M20 11a8 8 0 0 0-14.6-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.6 4.5L20 16M20 20v-4h-4" />, 16),
  more: () =>
    svg(
      <>
        <circle cx="5" cy="12" r="1" />
        <circle cx="12" cy="12" r="1" />
        <circle cx="19" cy="12" r="1" />
      </>,
      16,
    ),
  lock: (size = 12) =>
    svg(
      <>
        <rect x="5" y="11" width="14" height="10" rx="2" />
        <path d="M8 11V7a4 4 0 0 1 8 0v4" />
      </>,
      size,
    ),
  palette: () =>
    svg(
      <>
        <path d="M12 3a9 9 0 1 0 0 18c1.2 0 2-.8 2-1.8 0-1.2-1-1.6-1-2.7 0-1 .8-1.5 1.8-1.5H17a4 4 0 0 0 4-4c0-4.4-4-8-9-8z" />
        <path d="M7.5 11.5h.01M10 7.5h.01M15 7.5h.01" />
      </>,
    ),
  language: () => svg(<path d="M4 5h9M8.5 3v2M11 5c-.8 3.6-3 6.5-6 8M6 8.5c1 2 2.8 3.6 5 4.5M12.5 21l4-10 4 10M14 17.5h5" />),
  moon: () => svg(<path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z" />),
  pin: () => svg(<path d="M9 3h6l-1 6 3 3v2H7v-2l3-3zM12 14v7" />),
  tray: () => svg(<path d="M4 14h4l2 3h4l2-3h4M4 14l3-9h10l3 9v5H4z" />),
  play: () => svg(<path d="M8 5v14l11-7z" />),
  route: () =>
    svg(
      <>
        <circle cx="6" cy="18" r="2" />
        <circle cx="18" cy="6" r="2" />
        <path d="M8 18h7a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h7" />
      </>,
    ),
  home: () => svg(<path d="M4 11l8-7 8 7M6 10v10h12V10" />),
  flag: () => svg(<path d="M6 21V4M6 4h12l-3 4 3 4H6" />),
  ban: () =>
    svg(
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="m5.7 5.7 12.6 12.6" />
      </>,
    ),
  noBolt: () => svg(<path d="M13 2 9.5 7M7 10.5 4 14h5M11 22l9-12h-5M3 3l18 18" />),
  chip: () =>
    svg(
      <>
        <rect x="7" y="7" width="10" height="10" rx="2" />
        <path d="M10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4" />
      </>,
    ),
  layers: () => svg(<path d="m12 3 9 5-9 5-9-5zM3 13l9 5 9-5" />),
  ruler: () => svg(<path d="M4 16 16 4l4 4L8 20zM8 12l2 2M11 9l2 2M14 6l2 2" />),
  hash: () => svg(<path d="M5 9h15M4 15h15M10 3 8 21M16 3l-2 18" />),
  scissors: () =>
    svg(
      <>
        <circle cx="6" cy="6" r="2.5" />
        <circle cx="6" cy="18" r="2.5" />
        <path d="M8 7.5 20 17M8 16.5 20 7" />
      </>,
    ),
  archive: () => svg(<path d="M4 8v11a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1V8M3 4h18v4H3zM10 12h4" />),
  qr: () => svg(<path d="M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2h-2zM18 14h2M20 18v2h-2M14 20h.01" />, 16),
  pulse: () => svg(<path d="M3 12h4l3-8 4 16 3-8h4" />),
  chart: () => svg(<path d="M5 20v-8M10 20V5M15 20v-6M20 20V9" />),
  list: () => svg(<path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01" />),
  link: () => svg(<path d="M10 14a4 4 0 0 0 6 .4l3-3a4 4 0 0 0-5.7-5.7l-1.4 1.4M14 10a4 4 0 0 0-6-.4l-3 3a4 4 0 0 0 5.7 5.7l1.4-1.4" />),
  down: () => svg(<path d="M12 4v15M6 13l6 6 6-6" />, 14),
  split: (size?: number) => svg(<path d="M4 12h6l4-6h6M14 18h6M10 12l4 6M17 3l3 3-3 3M17 15l3 3-3 3" />, size),
  alert: () => svg(<path d="M12 4 2.5 20h19zM12 10v4.5M12 17.5h.01" />, 12),
  unlink: (size = 12) => svg(<path d="M9.5 6.5 11 5a4 4 0 0 1 5.7 5.7l-1.5 1.5M14.5 17.5 13 19a4 4 0 0 1-5.7-5.7l1.5-1.5M4 4l3 3M20 20l-3-3M4 12h2M12 20v-2" />, size),
  info: () =>
    svg(
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M12 11v5M12 7.5h.01" />
      </>,
    ),
  chevron: () => svg(<path d="m9 6 6 6-6 6" />, 16),
  chevronUp: () => svg(<path d="m6 15 6-6 6 6" />, 16),
  back: () => svg(<path d="M19 12H5M11 6l-6 6 6 6" />),
  minimize: () => svg(<path d="M6 12h12" />, 14),
  /** Down into the tray: the window leaves the taskbar but Phi2ray keeps running. */
  toTray: () =>
    svg(
      <>
        <path d="M4 12V6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-6" />
        <rect x="4" y="15" width="5" height="5" rx="1" />
        <path d="M16 8l-4.5 4.5M11.5 8.5v4h4" />
      </>,
      16,
    ),
  windowClose: () => svg(<path d="M7 7l10 10M17 7 7 17" />, 14),
  up: () => svg(<path d="M12 20V5M6 11l6-6 6 6" />, 14),
  server: () =>
    svg(
      <>
        <rect x="3" y="4" width="18" height="7" rx="2" />
        <rect x="3" y="13" width="18" height="7" rx="2" />
        <path d="M7 7.5h.01M7 16.5h.01" />
      </>,
      28,
    ),
};

/** How long a closing page or dialog stays on screen; matches the exit animations in styles.css. */
const EXIT_MS = 240;

const Closing = createContext(false);

/** Keeps its children on screen while they animate out. */
export function Presence({ show, children }: { show: boolean; children: ReactNode }) {
  const [mounted, setMounted] = useState(show);
  useEffect(() => {
    if (show) return setMounted(true);
    const timer = setTimeout(() => setMounted(false), EXIT_MS);
    return () => clearTimeout(timer);
  }, [show]);
  if (!show && !mounted) return null;
  return <Closing.Provider value={!show}>{children}</Closing.Provider>;
}

/** A full page sliding over the stage, or (`dialog`) a small card for one quick decision. */
export function Sheet(props: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  actions?: ReactNode;
  dialog?: boolean;
  returnFocusTo?: HTMLElement | null;
  /** Another page lies on top of this one, so Escape belongs to that one. */
  covered?: boolean;
  /** Stays under the header, for page-wide navigation. */
  subhead?: ReactNode;
}) {
  const t = useT();
  const closing = useContext(Closing);
  const panel = useRef<HTMLDivElement>(null);
  const opener = useRef(props.returnFocusTo ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null));
  const onClose = useRef(props.onClose);
  onClose.current = props.onClose;
  useLayoutEffect(() => {
    const node = panel.current;
    if (!node || props.covered || closing) return;
    const controls = () => Array.from(node.querySelectorAll<HTMLElement>(
      'button, input, select, textarea, summary, a[href], [tabindex]',
    )).filter((el) => !el.matches(':disabled, [tabindex="-1"]') && !el.closest('[inert]') && el.getClientRects().length > 0);
    const focusFirst = () => (controls()[0] ?? node).focus();
    if (!node.contains(document.activeElement)) focusFirst();
    const keepFocus = (event: FocusEvent) => {
      if (!node.contains(event.target as Node)) focusFirst();
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        onClose.current();
      } else if (event.key === "Tab") {
        const items = controls();
        const edge = event.shiftKey ? items[0] : items[items.length - 1];
        if (!items.length || document.activeElement === edge || !items.includes(document.activeElement as HTMLElement)) {
          event.preventDefault();
          (event.shiftKey ? items[items.length - 1] ?? node : items[0] ?? node).focus();
        }
      }
    };
    document.addEventListener("focusin", keepFocus);
    document.addEventListener("keydown", onKey, true);
    return () => {
      document.removeEventListener("focusin", keepFocus);
      document.removeEventListener("keydown", onKey, true);
    };
  }, [props.covered, closing]);
  useLayoutEffect(() => {
    if (closing && opener.current?.isConnected && !opener.current.closest("[inert]")) opener.current.focus();
  }, [closing]);

  const state = closing ? "closing" : "open";
  if (props.dialog) {
    return (
      <div className="scrim" data-state={state} {...(closing ? { inert: "" } : {})} onClick={props.onClose}>
        <div ref={panel} tabIndex={-1} className="dialog" role="dialog" aria-modal="true" aria-label={props.title} onClick={(e) => e.stopPropagation()}>
          <div className="dialog-head">
            <h2>{props.title}</h2>
            {props.actions}
            <button className="icon-btn" onClick={props.onClose} aria-label={t("cancel")}>
              {Icon.close()}
            </button>
          </div>
          <div className="dialog-body">{props.children}</div>
        </div>
      </div>
    );
  }
  return (
    <div ref={panel} tabIndex={-1} className={`page ${props.covered ? "covered" : ""}`} data-state={state} role="dialog" aria-modal="true" aria-label={props.title} {...(props.covered || closing ? { inert: "" } : {})}>
      <div className="page-head">
        <button className="icon-btn flip" onClick={props.onClose} aria-label={t("back")} title={t("back")}>
          {Icon.back()}
        </button>
        <h2>{props.title}</h2>
        {props.actions}
      </div>
      {props.subhead}
      <div className="page-body">{props.children}</div>
    </div>
  );
}

export function Switch(props: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      role="switch"
      aria-checked={props.checked}
      aria-label={props.label}
      className={`switch ${props.checked ? "on" : ""}`}
      disabled={props.disabled}
      onClick={() => props.onChange(!props.checked)}
    >
      <span />
    </button>
  );
}

/** A compact segmented control; the thumb slides to the chosen option. */
export function Segmented<V extends string>(props: {
  value: V;
  options: { value: V; label: string; title?: string }[];
  onChange: (v: V) => void;
  disabled?: boolean;
  label: string;
  className?: string;
}) {
  const index = props.options.findIndex((o) => o.value === props.value);
  const vars = { "--n": props.options.length, "--i": Math.max(0, index) } as React.CSSProperties;
  return (
    <div className={`segmented ${props.className ?? ""}`} role="radiogroup" aria-label={props.label} style={vars}>
      <span className="segmented-thumb" aria-hidden="true" />
      {props.options.map((o) => (
        <button
          key={o.value}
          role="radio"
          aria-checked={props.value === o.value}
          className={props.value === o.value ? "active" : ""}
          onClick={() => props.onChange(o.value)}
          disabled={props.disabled}
          title={o.title}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** Scrolls a strip sideways to an item, without moving anything around it. */
export function revealInStrip(strip: HTMLElement | null, item: Element | null | undefined) {
  if (!strip || !(item instanceof HTMLElement)) return;
  strip.scrollTo({ left: item.offsetLeft - (strip.clientWidth - item.offsetWidth) / 2,
    behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}

/** Keeps a sliding marker under the active child of a scrolling strip. */
export function useSlidingMarker(active: string, deps: unknown[], stripRef?: React.RefObject<HTMLDivElement>) {
  const ownStrip = useRef<HTMLDivElement>(null);
  const strip = stripRef ?? ownStrip;
  const marker = useRef<HTMLSpanElement>(null);
  useLayoutEffect(() => {
    const place = () => {
      const el = strip.current?.querySelector<HTMLElement>(`[data-key="${CSS.escape(active)}"]`);
      if (!el || !marker.current) return;
      marker.current.style.width = `${el.offsetWidth}px`;
      marker.current.style.transform = `translateX(${el.offsetLeft}px)`;
    };
    place();
    const resize = new ResizeObserver(place);
    if (strip.current) resize.observe(strip.current);
    document.fonts?.ready.then(place);
    return () => resize.disconnect();
  }, [active, ...deps]);
  return { strip, marker };
}

export function Latency({ value }: { value: Delay }) {
  const t = useT();
  if (value === undefined) return null;
  if (value === "testing") {
    return (
      <span className="latency testing" aria-label={t("testing")}>
        <i />
        <i />
        <i />
      </span>
    );
  }
  if (value === null) return <span className="latency bad">{t("failed")}</span>;
  const level = value < 400 ? "good" : value < 1000 ? "mid" : "slow";
  const bars = value < 400 ? 3 : value < 1000 ? 2 : 1;
  return (
    <span className={`latency ${level}`}>
      <span className="bars" aria-hidden="true">
        {[1, 2, 3].map((b) => (
          <i key={b} className={b <= bars ? "lit" : ""} />
        ))}
      </span>
      <span className="ltr">{value} ms</span>
    </span>
  );
}

/** The last readings of a value, as a small line. */
export function Spark({ value, active }: { value: number; active: boolean }) {
  const [points, setPoints] = useState<number[]>([]);
  useEffect(() => {
    if (!active) return setPoints([]);
    setPoints((p) => [...p.slice(-31), value]);
  }, [value, active]);
  if (points.length < 2) return <svg className="spark" viewBox="0 0 100 24" preserveAspectRatio="none" aria-hidden="true" />;
  const peak = Math.max(...points, 1);
  const line = points.map((v, i) => `${100 - (points.length - 1 - i) * (100 / 31)},${22 - (v / peak) * 20}`).join(" ");
  return (
    <svg className="spark" viewBox="0 0 100 24" preserveAspectRatio="none" aria-hidden="true">
      <polyline points={line} vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

const PROTOCOL_LABEL: Record<Profile["protocol"], string> = {
  vless: "VL",
  vmess: "VM",
  trojan: "TR",
  shadowsocks: "SS",
  http: "HTTP",
  socks: "SOCKS",
  wireguard: "WG",
  openvpn: "OVPN",
  hysteria: "HY2",
  singbox: "SB",
  masque: "MQ",
};

const SINGBOX_BADGE: Record<string, [string, string]> = {
  tuic: ["TUIC", "TUIC v5"],
  anytls: ["ATLS", "AnyTLS"],
  hysteria: ["HY1", "Hysteria"],
  hysteria2: ["HY2", "Hysteria 2"],
  naive: ["NP", "NaïveProxy"],
  ssh: ["SSH", "SSH"],
  snell: ["SN", "Snell"],
  shadowsocks: ["SS", "Shadowsocks"],
  socks: ["SOCKS", "SOCKS5"],
  http: ["HTTP", "HTTP proxy"],
  trojan: ["TR", "Trojan"],
  vmess: ["VM", "VMess"],
  vless: ["VL", "VLESS"],
  openconnect: ["OC", "OpenConnect"],
  chain: ["CHAIN", "sing-box proxy chain"],
};

export function ProtocolBadge({ protocol, network }: { protocol: Profile["protocol"]; network: string }) {
  const titles: Partial<Record<Profile["protocol"], string>> = { wireguard: "WireGuard", openvpn: "OpenVPN", hysteria: "Hysteria 2", masque: "MASQUE" };
  const [label, title] = (protocol === "singbox" && SINGBOX_BADGE[network]) || [PROTOCOL_LABEL[protocol], titles[protocol]];
  return <span className={`proto proto-${protocol}`} title={title}>{label}</span>;
}

export function formatBytes(bytes: number) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value < 10 && unit > 0 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

export const formatSpeed = (bytesPerSecond: number) => `${formatBytes(bytesPerSecond)}/s`;

export function timeAgo(ms: number, t: T) {
  const minutes = Math.round((Date.now() - ms) / 60_000);
  if (minutes < 1) return t("justNow");
  if (minutes < 60) return `${minutes} ${t("minAgo")}`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} ${t("hAgo")}`;
  return `${Math.round(hours / 24)} ${t("dAgo")}`;
}

const regionNames: Record<string, Intl.DisplayNames | null> = {};

export function countryName(code: string, lang: string) {
  try {
    regionNames[lang] ??= new Intl.DisplayNames([lang], { type: "region" });
    return regionNames[lang]?.of(code.toUpperCase()) ?? code;
  } catch {
    return code;
  }
}

/**
 * How often the connection dropped and came back by itself since it was connected by hand. The
 * times show on hover or keyboard focus, newest first.
 */
export function DropBadge({ outages, count, lang }: { outages: Outage[]; count: number; lang: string }) {
  const t = useT();
  const locale = lang === "fa" ? "fa-IR" : "en-GB";
  const clock = (ms: number) => new Date(ms).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const length = (o: Outage) => {
    if (o.endedAt === null) return t("dropOngoing");
    const seconds = Math.max(1, Math.round((o.endedAt - o.startedAt) / 1000));
    return seconds < 60 ? t("dropSeconds", { n: seconds }) : formatDuration(o.endedAt - o.startedAt);
  };
  const label = t(count === 1 ? "dropsOne" : "dropsMany", { n: count });
  const older = count - outages.length;
  return (
    <span className="drops" tabIndex={0} aria-label={label} data-open={outages[outages.length - 1]?.endedAt === null || undefined}>
      {Icon.unlink(11)}
      <span className="drops-count ltr">{count > 99 ? "99+" : count}</span>
      <span className="drops-tip" role="tooltip">
        <strong>{label}</strong>
        <ol>
          {[...outages].reverse().map((o) => (
            <li key={o.startedAt}>
              <span className="ltr">{clock(o.startedAt)}</span>
              <span>{length(o)}</span>
            </li>
          ))}
        </ol>
        {older > 0 && <small>{t("dropsOlder", { n: older })}</small>}
      </span>
    </span>
  );
}

export function formatDuration(ms: number) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(Math.floor(s / 3600))}:${pad(Math.floor((s % 3600) / 60))}:${pad(s % 60)}`;
}
