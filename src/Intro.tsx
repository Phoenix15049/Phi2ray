import { ReactNode, useState } from "react";
import logo from "./assets/logo.svg";
import type { Settings } from "./api";
import { StringKey, useT } from "./i18n";
import { Iris } from "./Rays";
import { Icon, Segmented, Sheet } from "./ui";

/** What each page shows above its text. */
const PAGES: { title: StringKey; text: StringKey; more: StringKey; art: ReactNode }[] = [
  { title: "introWelcome", text: "introWelcomeText", more: "introWelcomeMore", art: <img src={logo} alt="" /> },
  {
    title: "introAdd",
    text: "introAddText",
    more: "introAddMore",
    art: (
      <ul className="intro-links ltr">
        <li>{Icon.link()} vless://…</li>
        <li>{Icon.refresh()} https://…/sub</li>
        <li>{Icon.layers()} config.json</li>
      </ul>
    ),
  },
  { title: "introConnect", text: "introConnectText", more: "introConnectMore", art: <Iris phase="connected" /> },
  { title: "introSafe", text: "introSafeText", more: "introSafeMore", art: <span className="intro-shield">{Icon.shield(72)}</span> },
];

/** A few short pages on what Phi2ray is and how to start; shown once, and again from Settings. */
export function Intro(props: {
  language: Settings["language"];
  hasServers: boolean;
  onLanguage: (language: Settings["language"]) => void;
  onAdd: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const [at, setAt] = useState(0);
  const page = PAGES[at];
  const last = at === PAGES.length - 1;
  return (
    <Sheet
      title={t("introTitle")}
      onClose={() => (at ? setAt(at - 1) : props.onClose())}
      actions={!last && <button className="btn small" onClick={props.onClose}>{t("introSkip")}</button>}
    >
      <div className="intro">
        <div className="intro-page" key={at} aria-live="polite">
          <div className="intro-art" data-phase="connected" aria-hidden="true">{page.art}</div>
          <h3>{t(page.title)}</h3>
          <p>{t(page.text)}</p>
          <p className="intro-more">{t(page.more)}</p>
          {at === 0 && (
            <Segmented
              label={t("language")}
              value={props.language}
              options={[{ value: "en", label: "English" }, { value: "fa", label: "فارسی" }]}
              onChange={props.onLanguage}
            />
          )}
        </div>
        <div className="intro-foot">
          <div className="intro-dots" role="img" aria-label={`${at + 1} / ${PAGES.length}`}>
            {PAGES.map((p, i) => <span key={p.title} className={i === at ? "on" : ""} />)}
          </div>
          {!last ? (
            <button className="btn primary" onClick={() => setAt(at + 1)}>{t("introNext")}</button>
          ) : props.hasServers ? (
            <button className="btn primary" onClick={props.onClose}>{t("introDone")}</button>
          ) : (
            <>
              <button className="btn" onClick={props.onClose}>{t("introLater")}</button>
              <button className="btn primary" onClick={props.onAdd}>{t("introAddNow")}</button>
            </>
          )}
        </div>
      </div>
    </Sheet>
  );
}
