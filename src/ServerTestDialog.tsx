import { useEffect, useMemo, useRef, useState } from "react";
import { api, onEvent, Profile, ServerTest, SPEED_SIZES } from "./api";
import { useT } from "./i18n";
import { formatSpeed, Icon, Segmented, Sheet } from "./ui";

type Phase = "ready" | "running" | "stopping" | "finished";

/** Detailed tests of one server or a whole group. Closing it stops the test. */
export function ServerTestDialog(props: {
  name: string;
  servers: Profile[];
  live: boolean;
  opener: HTMLElement;
  onError: (message: string) => void;
  onClose: () => void;
}) {
  const t = useT();
  // The list as it was opened: a subscription refresh must not move rows under a running test.
  const [servers] = useState(props.servers);
  const [size, setSize] = useState("0");
  const [phase, setPhase] = useState<Phase>("ready");
  const [results, setResults] = useState<Record<string, ServerTest>>({});
  const running = useRef(false);
  const mounted = useRef(true);
  const megabytes = Number(size);
  const active = phase === "running" || phase === "stopping";

  useEffect(() => {
    mounted.current = true;
    const off = onEvent<ServerTest>("server-test", (r) => { if (running.current) setResults((all) => ({ ...all, [r.id]: r })); });
    return () => {
      mounted.current = false;
      off.then((f) => f());
      if (running.current) api.stopServerTest().catch(() => {});
    };
  }, []);

  const start = async () => {
    running.current = true;
    setPhase("running");
    setResults({});
    try {
      await api.testServers(servers.map((p) => p.id), megabytes);
    } catch (e) {
      props.onError(String(e));
    } finally {
      running.current = false;
      if (mounted.current) setPhase("finished");
    }
  };
  const stop = () => {
    setPhase("stopping");
    api.stopServerTest().catch((e) => props.onError(String(e)));
  };

  const done = servers.filter((p) => results[p.id]?.stage === "done").length;
  // Rows only move once everything is in: the best first, the ones that didn't answer last.
  const rows = useMemo(() => {
    if (phase !== "finished") return servers;
    const rank = (p: Profile) => {
      const q = results[p.id]?.quality;
      return !q?.answered ? Infinity : (q.latency ?? q.first ?? 1e6) + (q.sent - q.answered) * 1000;
    };
    return [...servers].sort((a, b) => {
      const [x, y] = [rank(a), rank(b)];
      return x === y ? 0 : x - y;
    });
  }, [phase, servers, results]);

  return (
    <Sheet dialog title={t("serverTest")} returnFocusTo={props.opener} onClose={props.onClose}>
      <p className="library-dialog-name" dir="auto">{props.name}{servers.length > 1 && <span className="test-count"> · {t("testCount", { n: servers.length })}</span>}</p>
      <div className="test-size">
        <span>{t("testDownload")}</span>
        <Segmented label={t("testDownload")} value={size} disabled={active} onChange={setSize}
          options={[{ value: "0", label: t("testDownloadOff") }, ...SPEED_SIZES.map((n) => ({ value: String(n), label: `${n} MB` }))]} />
      </div>
      <p className="hint">{megabytes ? t(servers.length > 1 ? "testVolumeAll" : "testVolumeOne", { n: megabytes * servers.length, each: megabytes }) : t("testNoDownload")}</p>
      {props.live && <p className="hint">{t("testWhileConnected")}</p>}

      <ul className="test-list" aria-live="off">
        {rows.map((p) => <TestRow key={p.id} profile={p} result={results[p.id]} active={active} speed={megabytes > 0} />)}
      </ul>
      {active && (
        <div className="update-progress" role="status">
          <progress value={done} max={servers.length} aria-label={t("serverTest")} />
          <span>{t("testProgress", { done, n: servers.length })}</span>
        </div>
      )}

      <div className="sheet-actions">
        <button className="btn" onClick={props.onClose}>{t("close")}</button>
        {active
          ? <button className="btn" onClick={stop} disabled={phase === "stopping"}>{t("testStop")}</button>
          : <button className="btn primary" onClick={() => void start()}>{Icon.bolt()}{t(phase === "finished" ? "testAgain" : "testStart")}</button>}
      </div>
    </Sheet>
  );
}

function TestRow({ profile, result, active, speed }: { profile: Profile; result?: ServerTest; active: boolean; speed: boolean }) {
  const t = useT();
  const q = result?.quality;
  const percent = q && q.sent ? Math.round((q.answered / q.sent) * 100) : 0;
  const waiting = active && result?.stage !== "done";
  const note = !result ? (active ? t("testWaiting") : null)
    : !active && result.stage === "measuring" ? t("testStopped")
    : result.stage === "measuring" ? t("testing")
    : q && !q.answered ? t("testNoAnswer") : null;
  const tone = (bad: boolean, fair: boolean) => (bad ? "bad" : fair ? "warn" : "ok");
  return (
    <li className="test-row" data-busy={waiting && result ? true : undefined}>
      <div className="test-row-head">
        <span className="test-name" dir="auto">{profile.name}</span>
        {note && <span className={`test-note ${q && !q.answered ? "bad" : ""}`}>{note}</span>}
      </div>
      {q && q.answered > 0 && (
        <dl className="test-values">
          <div><dt>{t("testFirst")}</dt><dd className="ltr">{q.first === null ? "—" : `${q.first} ms`}</dd></div>
          <div><dt>{t("latency")}</dt><dd className="ltr" data-tone={q.latency === null ? undefined : tone(q.latency >= 800, q.latency >= 300)}>{q.latency === null ? "—" : `${q.latency} ms`}</dd></div>
          <div><dt>{t("testJitter")}</dt><dd className="ltr">{q.jitter === null ? "—" : `${q.jitter} ms`}</dd></div>
          <div><dt>{t("testSuccess")}</dt><dd className="ltr" data-tone={tone(percent < 80, percent < 100)}>{percent}%</dd></div>
          {speed && <div><dt>{t("testSpeed")}</dt><dd className="ltr">{result?.stage === "downloading" && active ? "···" : result?.speed ? formatSpeed(result.speed) : result?.stage === "done" ? t("failed") : "—"}</dd></div>}
        </dl>
      )}
    </li>
  );
}
