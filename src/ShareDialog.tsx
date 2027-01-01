import { useEffect, useState } from "react";
import { api, ShareLink } from "./api";
import { useT } from "./i18n";
import { Icon, Sheet } from "./ui";

/** A server's share link and its QR code. Both let anyone use the server, so they are only made here, on request. */
export function ShareDialog(props: { id: string; name: string; opener: HTMLElement; onCopy: (text: string) => void; onClose: () => void }) {
  const t = useT();
  const [share, setShare] = useState<ShareLink | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let active = true;
    api.shareProfile(props.id).then((s) => active && setShare(s), (e) => active && setError(String(e)));
    return () => { active = false; };
  }, [props.id]);

  return (
    <Sheet dialog title={t("shareServer")} returnFocusTo={props.opener} onClose={props.onClose}>
      <p className="library-dialog-name" dir="auto">{props.name}</p>
      {error && <div className="alert warn share-problem" role="alert"><span dir="auto">{error}</span></div>}
      {share?.qr && (
        <svg className="share-qr" viewBox={`0 0 ${share.qr.size} ${share.qr.size}`} shapeRendering="crispEdges" role="img" aria-label={t("qrCode")}>
          <rect width="100%" height="100%" fill="#fff" />
          <path d={share.qr.path} fill="#000" />
        </svg>
      )}
      {share && !share.qr && <p className="hint">{t("qrTooLong")}</p>}
      {share && <p className="hint">{t("shareCredentials")}</p>}
      <div className="sheet-actions">
        <button className="btn" onClick={props.onClose}>{t("close")}</button>
        <button className="btn primary" disabled={!share} onClick={() => share && props.onCopy(share.link)}>
          {Icon.copy()}{t("copyLink")}
        </button>
      </div>
    </Sheet>
  );
}
