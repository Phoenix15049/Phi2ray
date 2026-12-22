import { useCallback, useEffect, useState } from "react";
import { api, LineReport } from "./api";
import { StringKey, useT } from "./i18n";
import { countryName, Icon, Sheet } from "./ui";

type Verdict = "good" | "fair" | "poor" | "none";

/** Rough limits: "good" suits calls and games, "poor" is felt while browsing. */
function judge({ latency, jitter, loss }: LineReport): Verdict {
  if (latency === null || jitter === null || loss === null) return "none";
  if (loss >= 8 || latency >= 350 || jitter >= 80) return "poor";
  return loss < 3 && latency < 150 && jitter < 30 ? "good" : "fair";
}

const TONE: Record<Verdict, string> = { good: "ok", fair: "warn", poor: "bad", none: "bad" };

/** How one number looks on its own, with the same limits as `judge`. */
const tone = (value: number | null, fair: number, poor: number) => (value === null ? "" : value >= poor ? "bad" : value >= fair ? "warn" : "ok");

/** Connection info while disconnected: the PC's own address, and how good its line is. */
export function LineSheet(props: { blocked: boolean; language: string; onClose: () => void; onCopy: (text: string) => void }) {
  const t = useT();
  const [line, setLine] = useState<LineReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Only when opened or refreshed, like the lookup through the server.
  const load = useCallback(() => {
    if (props.blocked) return;
    setLoading(true);
    setError(null);
    api
      .checkLine()
      .then(setLine)
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, [props.blocked]);
  useEffect(load, [load]);

  const body = () => {
    if (props.blocked) return <p className="lead">{t("lineBlocked")}</p>;
    if (!line) {
      return error ? <div className="alert danger">{error}</div> : <p className="lead info-loading">{t("lineLooking")}</p>;
    }
    const verdict = judge(line);
    const place = [line.city, line.region !== line.city ? line.region : null].filter(Boolean).join(", ");
    const metrics: [StringKey, number | null, string, string][] = [
      ["lineLatency", line.latency, "ms", tone(line.latency, 150, 350)],
      ["lineJitter", line.jitter, "ms", tone(line.jitter, 30, 80)],
      ["lineLoss", line.loss, "%", tone(line.loss, 3, 8)],
    ];
    return (
      <>
        {error && <div className="alert warn" role="status">{error}</div>}
        <div className="info-hero">
          <span className="info-kicker">{t("lineNow")}</span>
          <div className="info-hero-top">
            <strong className="info-country">{line.country ? countryName(line.country, props.language) : t("unknown")}</strong>
            {line.country && <span className="info-code ltr">{line.country}</span>}
          </div>
          <div className="info-ip-row">
            <span className="info-ip ltr selectable">{line.ip ?? "—"}</span>
            {line.ip && <button className="btn small" onClick={() => props.onCopy(line.ip!)}>{t("copy")}</button>}
          </div>
          <div className="info-meta">
            {place && <span>{place}</span>}
            {(line.asn || line.org) && <span className="ltr">{[line.asn, line.org].filter(Boolean).join(" · ")}</span>}
          </div>
        </div>

        <h3>{t("lineQuality")}</h3>
        <div className="quality">
          <div className="quality-metrics line-metrics">
            {metrics.map(([label, value, unit, tone]) => (
              <div className="quality-metric" data-tone={tone} key={label}>
                <span>{t(label)}</span>
                <strong className="ltr">{value === null ? "—" : <>{value}<small> {unit}</small></>}</strong>
              </div>
            ))}
          </div>
          <div className="quality-threat" data-tone={TONE[verdict]}>
            <span>{t("lineOverall")}</span>
            <strong>{t(`line_${verdict}`)}</strong>
            <span className="quality-evidence">{t(`lineText_${verdict}`)}</span>
          </div>
          <dl className="quality-signals">
            {line.targets.map((target) => (
              <div key={target.name}>
                <dt>{target.name}</dt>
                <dd>
                  {target.latency === null ? t("lineNoAnswer") : (
                    <><bdi className="ltr">{target.latency} ms</bdi> · {t(target.lost ? "lineLost" : "lineNoneLost", { n: target.lost, m: target.sent })}</>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </div>
        <p className="hint">{t("lineHint")}</p>
      </>
    );
  };

  return (
    <Sheet
      title={t("connectionInfo")}
      onClose={props.onClose}
      actions={
        !props.blocked && (
          <div className="head-actions">
            <button className={`icon-btn ${loading ? "spinning" : ""}`} onClick={load} disabled={loading} aria-label={t("checkAgain")} title={t("checkAgain")}>
              {Icon.refresh()}
            </button>
          </div>
        )
      }
    >
      {body()}
    </Sheet>
  );
}
