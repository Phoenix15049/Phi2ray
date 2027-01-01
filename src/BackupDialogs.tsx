import { useRef, useState } from "react";
import { api, BackupSummary, SavedBackup } from "./api";
import { Lang, useT } from "./i18n";
import { Icon, Sheet } from "./ui";

const MIN_PASSWORD = 8;
const MAX_FILE = 64 * 1024 * 1024;

/** Local date and time for the file name, like 2026-01-31-1405. */
function stamp() {
  const now = new Date();
  const two = (n: number) => String(n).padStart(2, "0");
  return `${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}-${two(now.getHours())}${two(now.getMinutes())}`;
}

export function BackupDialog(props: { onCopy: (text: string) => void; onClose: () => void }) {
  const t = useT();
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<SavedBackup | null>(null);
  const short = password.length > 0 && password.length < MIN_PASSWORD;
  const different = again.length > 0 && again !== password;
  const ready = password.length >= MIN_PASSWORD && again === password && !working;

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!ready) return;
    setWorking(true);
    setError(null);
    try {
      setSaved(await api.createBackup(password, stamp()));
      setPassword("");
      setAgain("");
    } catch (e) {
      setError(String(e));
    } finally {
      setWorking(false);
    }
  };

  if (saved) {
    return (
      <Sheet dialog title={t("backupDone")} onClose={props.onClose}>
        <p className="lead">{t("backupContents", { n: saved.servers, g: saved.groups })}</p>
        <p className="backup-path ltr">{saved.path}</p>
        <div className="sheet-actions">
          <button className="btn" onClick={() => props.onCopy(saved.path)}>{Icon.copy()}{t("copyPath")}</button>
          <button className="btn primary" onClick={props.onClose}>{t("introDone")}</button>
        </div>
      </Sheet>
    );
  }
  return (
    <Sheet dialog title={t("backupCreate")} onClose={() => { if (!working) props.onClose(); }}>
      <form onSubmit={submit}>
        <p className="lead backup-lead">{t("backupText")}</p>
        <label className="stack-field">
          <span>{t("backupPassword")}</span>
          <input autoFocus type="password" autoComplete="new-password" className="input full ltr-input" value={password}
            onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label className="stack-field">
          <span>{t("backupPasswordAgain")}</span>
          <input type="password" autoComplete="new-password" className="input full ltr-input" value={again}
            onChange={(e) => setAgain(e.target.value)} />
        </label>
        <p className={short || different ? "hint field-error" : "hint"} aria-live="polite">
          {short ? t("backupPasswordShort", { n: MIN_PASSWORD }) : different ? t("backupPasswordDifferent") : t("backupPasswordHint")}
        </p>
        {error && <div className="alert danger update-failed" role="alert"><span dir="auto">{error}</span></div>}
        <div className="sheet-actions">
          <button type="button" className="btn" disabled={working} onClick={props.onClose}>{t("cancel")}</button>
          <button type="submit" className="btn primary" disabled={!ready}>{t(working ? "backupSaving" : "backupSave")}</button>
        </div>
      </form>
    </Sheet>
  );
}

export function RestoreDialog(props: {
  language: Lang;
  /** Why nothing can be restored right now, already translated. */
  unavailable: string | null;
  onRestored: () => Promise<void>;
  onClose: () => void;
}) {
  const t = useT();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<{ name: string; text: string } | null>(null);
  const [password, setPassword] = useState("");
  const [summary, setSummary] = useState<BackupSummary | null>(null);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (action: () => Promise<void>) => {
    setWorking(true);
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(String(e));
    } finally {
      setWorking(false);
    }
  };
  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!file || !password || working || props.unavailable) return;
    void run(async () => {
      if (!summary) return setSummary(await api.readBackup(file.text, password));
      await api.restoreBackup(file.text, password);
      await props.onRestored();
    });
  };
  const made = summary && new Date(summary.createdAt).toLocaleString(props.language === "fa" ? "fa-IR" : "en-GB", { dateStyle: "medium", timeStyle: "short" });

  return (
    <Sheet dialog title={t("backupRestore")} onClose={() => { if (!working) props.onClose(); }}>
      <form onSubmit={submit}>
        {props.unavailable ? <div className="alert warn"><span>{props.unavailable}</span></div> : summary ? (
          <>
            <p className="lead">{t("backupContents", { n: summary.servers, g: summary.groups })}</p>
            <p className="hint">{t("backupMade", { date: made ?? "", v: summary.appVersion })}</p>
            <div className="alert warn update-failed"><span>{t("backupReplaceWarning")}</span></div>
          </>
        ) : (
          <>
            <p className="lead backup-lead">{t("backupRestoreText")}</p>
            <button type="button" className="btn backup-file" disabled={working} onClick={() => input.current?.click()}>
              {Icon.archive()}<span className={file ? "ltr" : ""}>{file?.name ?? t("backupChoose")}</span>
            </button>
            <input type="file" hidden ref={input} accept=".phi2ray" onChange={(event) => {
              const chosen = event.target.files?.[0];
              event.target.value = "";
              if (!chosen) return;
              void run(async () => {
                if (chosen.size > MAX_FILE) throw t("backupTooLarge");
                setFile({ name: chosen.name, text: await chosen.text() });
              });
            }} />
            <label className="stack-field">
              <span>{t("backupPassword")}</span>
              <input type="password" autoComplete="off" className="input full ltr-input" value={password}
                onChange={(e) => setPassword(e.target.value)} />
            </label>
          </>
        )}
        {error && <div className="alert danger update-failed" role="alert"><span dir="auto">{error}</span></div>}
        <div className="sheet-actions">
          <button type="button" className="btn" disabled={working} onClick={props.onClose}>{t(props.unavailable ? "close" : "cancel")}</button>
          {!props.unavailable && (
            <button type="submit" className={summary ? "btn danger" : "btn primary"} disabled={!file || !password || working}>
              {t(working ? "backupWorking" : summary ? "backupReplace" : "backupOpen")}
            </button>
          )}
        </div>
      </form>
    </Sheet>
  );
}
