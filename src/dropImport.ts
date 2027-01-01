import { api } from "./api";
import { isPicture, readQrPicture } from "./qrPicture";

const MAX_IMPORT_BYTES = 8 * 1024 * 1024;
const MAX_FILES = 128;
const MAX_WARNINGS = 8;

const nativeFileMessages = {
  dark: "darkTunnelFile",
  hc: "httpCustomFile",
  ehi: "httpInjectorFile",
  sks: "socksHttpFile",
  nm: "netModFile",
  npv: "unreadableNpvFile",
  ovpn: "openVpnFile",
} as const;

export function importFileError(error: unknown) {
  if (error instanceof Error) {
    if (Object.prototype.hasOwnProperty.call(nativeFileMessages, error.message)) {
      return nativeFileMessages[error.message as keyof typeof nativeFileMessages];
    }
    switch (error.message) {
      case "large": return "dropTooLarge";
      case "many": return "dropTooManyFiles";
      case "archive": return "dropInvalidArchive";
      case "qr": return "qrNotFound";
      case "npv": return "unreadableNpvFile";
      case "npvs": return "protectedNpvFile";
      case "npvs-passphrase": return "npvPassphraseFile";
      case "npvs-app-key": return "npvAppKeyFile";
      case "npvs-recipient": return "npvRecipientFile";
    }
  }
  return "dropUnreadable";
}

type TranslateError = (key: ReturnType<typeof importFileError>) => string;
type ConfigInput = { text: string; warnings: string[] };

/** A Clash or Mihomo document: a top-level `proxies:` list. */
export function looksLikeClash(text: string): boolean {
  return /^proxies:/m.test(text);
}

export function looksLikeOpenvpn(text: string): boolean {
  return /^[ \t]*(?:(?:tls-)?client\b|dev[ \t]+tun\d*\b)/m.test(text) && /^[ \t]*remote[ \t]+\S+/m.test(text);
}

export function looksLikeOpenNpv(text: string): boolean {
  return /^NPVO1\r?\n/.test(text.trimStart());
}

function isStandardConfig(text: string): boolean {
  return /^\s*(?:vless|vmess|trojan|ss|socks5?|hysteria2?|hy2|https?-proxy|tuic5?|anytls|ssh|naive\+(?:https|quic)):\/\//im.test(text)
    || looksLikeOpenNpv(text)
    || /^\s*\[Interface\]/im.test(text)
    || /^\s*\[/.test(text)
    || /^\s*\{/.test(text) && /"(?:outbounds|endpoints|type|protocol|format|servers)"\s*:/.test(text)
    || looksLikeOpenvpn(text)
    || looksLikeClash(text);
}

function standardFile(text: string): string | undefined {
  if (isStandardConfig(text)) return text;
  const base64 = text.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) return;
  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)));
    if (isStandardConfig(decoded)) return decoded;
  } catch {
    // An opaque vendor export may be base64 text without a standard configuration inside.
  }
}

function archiveBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function protectedNpvFile(bytes: Uint8Array): string | undefined {
  if (bytes.length < 5 || bytes[0] !== 78 || bytes[1] !== 80 ||
      bytes[2] !== 86 || bytes[3] !== 83 || bytes[4] >= 32) return;
  // NPVS v5 stores the compact header length in big-endian order.
  if (bytes[4] === 5 && bytes.length >= 62 && bytes[9] === 1) {
    const headerLength = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(5);
    if (headerLength >= 53 && headerLength <= bytes.length - 9) {
      switch (bytes[59]) {
        case 0: return "npvs-recipient";
        case 1: return "npvs-passphrase";
        case 2: return "npvs-app-key";
      }
    }
  }
  return "npvs";
}

export function canDropImport(data: DataTransfer | null): boolean {
  return !!data && (data.types.includes("Files") || data.types.includes("text/plain") || data.types.includes("text/uri-list"));
}

export async function readDroppedImport(data: DataTransfer, translate: TranslateError): Promise<ConfigInput> {
  const files = Array.from(data.files);
  if (files.length) return readImportFiles(files, translate);
  const text = data.getData("text/plain") || data.getData("text/uri-list").split(/\r?\n/).filter((x) => !x.startsWith("#")).join("\n");
  if (new TextEncoder().encode(text).length > MAX_IMPORT_BYTES) throw new Error("large");
  return { text: text.trim(), warnings: [] };
}

export async function readImportFiles(files: File[], translate: TranslateError): Promise<ConfigInput> {
  if (files.length > MAX_FILES) throw new Error("many");
  if (files.reduce((total, file) => total + file.size + 1, 0) > MAX_IMPORT_BYTES) throw new Error("large");
  const parts: string[] = [];
  const warnings = new Set<string>();
  const encoder = new TextEncoder();
  let outputBytes = 0;
  const warn = (message: string) => {
    if (warnings.size < MAX_WARNINGS) warnings.add(message);
  };
  const append = (part: string) => {
    const size = encoder.encode(part).length + 1;
    if (outputBytes + size > MAX_IMPORT_BYTES) {
      warn(translate("dropTooLarge"));
      return;
    }
    parts.push(part);
    outputBytes += size;
  };
  for (const file of files) {
    const extension = file.name.split(".").pop()?.toLowerCase() ?? "";
    const nativeFormat = extension === "npvs" || extension === "npvo" ? "npv" : extension;
    const knownNative = Object.prototype.hasOwnProperty.call(nativeFileMessages, nativeFormat);
    try {
      if (isPicture(file)) {
        const codes = await readQrPicture(file).catch(() => []);
        if (!codes.length) throw new Error("qr");
        append(codes.join("\n"));
        continue;
      }
      const bytes = new Uint8Array(await file.arrayBuffer());
      const zip = bytes[0] === 0x50 && bytes[1] === 0x4b &&
        ((bytes[2] === 3 && bytes[3] === 4) || (bytes[2] === 5 && bytes[3] === 6));
      if (extension === "zip" || zip) {
        try {
          const archive = await api.readConfigArchive(archiveBase64(bytes));
          if (archive.text) append(archive.text);
          archive.errors.forEach(warn);
        } catch (error) {
          if (typeof error === "string") warn(error);
          else throw new Error("archive");
        }
        continue;
      }
      const protectedFormat = protectedNpvFile(bytes);
      if (protectedFormat) throw new Error(protectedFormat);
      const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" :
        bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : "utf-8";
      let content: string;
      try {
        content = new TextDecoder(encoding, { fatal: true }).decode(bytes).trim();
        if (content.includes("\0")) throw new Error("binary");
      } catch {
        throw new Error(knownNative ? nativeFormat : "binary");
      }
      if (!content) continue;
      const standard = knownNative || files.length > 1 ? standardFile(content) : undefined;
      if (knownNative && !standard) throw new Error(nativeFormat);
      content = standard ?? content;
      // Keep a multiline OpenVPN profile intact when it shares a batch with share links or JSON.
      if (looksLikeOpenvpn(content)) content = JSON.stringify({ format: "openvpn", config: content });
      // A Clash file is a whole document; wrapped, it can share a batch with other files.
      else if (looksLikeClash(content) && files.length > 1) content = JSON.stringify({ format: "clash", config: content });
      append(content);
    } catch (error) {
      warn(translate(importFileError(error)));
    }
  }
  return { text: parts.join("\n").trim(), warnings: [...warnings] };
}
