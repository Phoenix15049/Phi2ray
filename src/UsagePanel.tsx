import { useEffect, useMemo, useState } from "react";
import { api, Profile, Session, UsageRecord } from "./api";
import { useT } from "./i18n";
import { formatBytes, Icon, Segmented } from "./ui";

const DAY = 86_400_000;

/** Midnight (local time) of the day `ms` falls on. */
function dayStart(ms: number) {
  const d = new Date(ms);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

type ServerUsage = { id: string; name: string; down: number; up: number; ms: number; connections: number; gone: boolean };

/**
 * How much went through each server over the last 7 or 30 days. The log holds one entry per
 * finished connection (written when it ends, never while traffic flows); the connection running
 * now is added from the status the window already polls.
 */
export function UsagePanel(props: { session: Session | null; profiles: Profile[]; language: string }) {
  const t = useT();
  const [records, setRecords] = useState<UsageRecord[] | null>(null);
  const [days, setDays] = useState<"7" | "30">("30");
  const [showAll, setShowAll] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Reload when a connection starts or ends, so the one that just finished shows up.
  const sessionKey = props.session ? `${props.session.profileId}:${props.session.startedAt}` : "";
  useEffect(() => {
    let current = true;
    api.getUsage()
      .then((list) => current && setRecords(list))
      .catch((e) => current && setError(String(e)));
    return () => { current = false; };
  }, [sessionKey]);

  const session = props.session;
  const now = Date.now();
  const all = useMemo(() => {
    const list = records ?? [];
    if (!session || session.traffic.upTotal + session.traffic.downTotal === 0) return list;
    const name = props.profiles.find((p) => p.id === session.profileId)?.name ?? "—";
    return [...list, { profileId: session.profileId, name, startedAt: session.connectedAt, endedAt: now, up: session.traffic.upTotal, down: session.traffic.downTotal }];
  }, [records, session, props.profiles, now]);

  const span = Number(days);
  const firstDay = dayStart(now) - (span - 1) * DAY;
  const inRange = all.filter((r) => r.endedAt >= firstDay);

  const totals = inRange.reduce((sum, r) => ({
    down: sum.down + r.down,
    up: sum.up + r.up,
    ms: sum.ms + Math.max(0, r.endedAt - r.startedAt),
  }), { down: 0, up: 0, ms: 0 });

  // One bar per local day, oldest first.
  const perDay = Array.from({ length: span }, (_, i) => ({ start: firstDay + i * DAY, bytes: 0 }));
  for (const r of inRange) {
    const index = Math.round((dayStart(r.endedAt) - firstDay) / DAY);
    if (perDay[index]) perDay[index].bytes += r.down + r.up;
  }
  const busiest = Math.max(1, ...perDay.map((d) => d.bytes));

  const servers = useMemo(() => {
    const byId = new Map<string, ServerUsage>();
    for (const r of inRange) {
      const profile = props.profiles.find((p) => p.id === r.profileId);
      const entry = byId.get(r.profileId) ?? { id: r.profileId, name: profile?.name ?? r.name, down: 0, up: 0, ms: 0, connections: 0, gone: !profile };
      entry.down += r.down;
      entry.up += r.up;
      entry.ms += Math.max(0, r.endedAt - r.startedAt);
      entry.connections += 1;
      byId.set(r.profileId, entry);
    }
    return [...byId.values()].sort((a, b) => b.down + b.up - (a.down + a.up));
  }, [inRange, props.profiles]);
  const top = Math.max(1, ...servers.map((s) => s.down + s.up));
  const shown = showAll ? servers : servers.slice(0, 6);

  const dateLabel = useMemo(() => new Intl.DateTimeFormat(props.language === "fa" ? "fa-IR" : "en-GB", { month: "short", day: "numeric" }), [props.language]);
  const duration = (ms: number) => {
    const minutes = Math.round(ms / 60_000);
    return minutes < 60 ? t("usageMinutes", { m: minutes }) : t("usageHours", { h: Math.floor(minutes / 60), m: minutes % 60 });
  };

  const clear = () => {
    setConfirmClear(false);
    api.clearUsage().then(() => setRecords([])).catch((e) => setError(String(e)));
  };

  if (records === null) {
    return <p className="hint">{error ? <bdi>{error}</bdi> : t("usageLoading")}</p>;
  }

  return (
    <div className="ulog">
      <Segmented
        label={t("usagePeriod")}
        value={days}
        options={[
          { value: "7", label: t("usageDays", { n: 7 }) },
          { value: "30", label: t("usageDays", { n: 30 }) },
        ]}
        onChange={setDays}
      />

      <div className="ulog-summary">
        <div className="ulog-total">
          <span>{t("usageTotal")}</span>
          <strong className="ltr">{formatBytes(totals.down + totals.up)}</strong>
        </div>
        <div>
          <span>{Icon.down()} {t("download")}</span>
          <strong className="ltr">{formatBytes(totals.down)}</strong>
        </div>
        <div>
          <span>{Icon.up()} {t("upload")}</span>
          <strong className="ltr">{formatBytes(totals.up)}</strong>
        </div>
        <p className="ulog-time">
          {t("usageConnected", { time: duration(totals.ms), n: inRange.length })}
        </p>
      </div>

      {inRange.length === 0 ? (
        <p className="hint ulog-empty">{t("usageEmpty")}</p>
      ) : (
        <>
          <div className="ulog-chart" role="img" aria-label={t("usagePerDay")}>
            {perDay.map((d) => (
              <span key={d.start} className={d.start === dayStart(now) ? "today" : ""}
                title={`${dateLabel.format(d.start)} · ${formatBytes(d.bytes)}`}>
                <i style={{ height: `${d.bytes ? Math.max(4, (d.bytes / busiest) * 100) : 0}%` }} />
              </span>
            ))}
          </div>
          <div className="ulog-axis">
            <span>{dateLabel.format(firstDay)}</span>
            <span>{t("usageToday")}</span>
          </div>

          <div className="group ulog-servers">
            {shown.map((s) => (
              <div key={s.id} className="ulog-server">
                <div className="ulog-server-head">
                  <span className="ulog-server-name" dir="auto">{s.name}</span>
                  <strong className="ltr">{formatBytes(s.down + s.up)}</strong>
                </div>
                <span className="ulog-bar" aria-hidden="true"><i style={{ width: `${((s.down + s.up) / top) * 100}%` }} /></span>
                <span className="ulog-server-meta">
                  <bdi className="ltr">↓ {formatBytes(s.down)} · ↑ {formatBytes(s.up)}</bdi>
                  {" · "}{t("usageConnections", { n: s.connections })}{" · "}{duration(s.ms)}
                  {s.gone && <>{" · "}{t("usageRemoved")}</>}
                </span>
              </div>
            ))}
            {servers.length > 6 && (
              <button className="ulog-more" onClick={() => setShowAll(!showAll)}>
                {showAll ? t("usageShowLess") : t("usageShowAll", { n: servers.length })}
              </button>
            )}
          </div>
        </>
      )}

      <div className="ulog-foot">
        <span className="hint">{error ? <bdi>{error}</bdi> : t("usageHint")}</span>
        {confirmClear ? (
          <span className="ulog-clear">
            <button className="btn small" onClick={() => setConfirmClear(false)}>{t("cancel")}</button>
            <button className="btn small danger" onClick={clear}>{t("usageClearConfirm")}</button>
          </span>
        ) : (
          <button className="btn small" onClick={() => setConfirmClear(true)} disabled={!(records.length || inRange.length)}>{t("usageClear")}</button>
        )}
      </div>
    </div>
  );
}
