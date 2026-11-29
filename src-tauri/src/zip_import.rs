//! Read ordinary text configurations from a ZIP, without extracting files.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use std::borrow::Cow;
use std::io::{Cursor, Read};
use zip::read::Config;
use zip::unstable::read::ZipIterable;
use zip::{CompressionMethod, ZipReadOptions};

const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 128;
const MAX_ERRORS: usize = 20;

#[derive(Serialize)]
pub(crate) struct Preview {
    text: String,
    errors: Vec<String>,
}

pub(crate) fn read_base64(encoded: &str) -> Result<Preview, String> {
    if encoded.len() > MAX_BYTES.div_ceil(3) * 4 {
        return Err("ZIP exceeds 8 MB.".into());
    }
    let bytes = STANDARD.decode(encoded).map_err(|_| "Invalid ZIP data.")?;
    read(&bytes)
}

fn read(bytes: &[u8]) -> Result<Preview, String> {
    if bytes.len() > MAX_BYTES {
        return Err("ZIP exceeds 8 MB.".into());
    }
    const INVALID: &str = "Invalid or unreadable ZIP archive.";
    if !bytes.starts_with(b"PK\x03\x04") && !bytes.starts_with(b"PK\x05\x06") {
        return Err(INVALID.into());
    }
    let mut archive = ZipIterable::try_new(Cursor::new(bytes), Config::default()).map_err(|_| INVALID)?;
    if archive.len() > MAX_ENTRIES {
        return Err(format!("ZIP exceeds {MAX_ENTRIES} entries."));
    }
    let mut preview = Preview { text: String::new(), errors: Vec::new() };
    let mut remaining = MAX_BYTES;
    let mut total_profiles = 0;
    let mut reader = Cursor::new(bytes);
    let options = ZipReadOptions::new().enforce_header_consistency(true);

    for (index, entry) in archive.files().map_err(|_| INVALID)?.enumerate() {
        let entry = entry.map_err(|_| INVALID)?;
        if entry.is_dir() {
            continue;
        }
        let number = index + 1;
        if !entry.is_file() || entry.enclosed_name().is_none() || entry.encrypted() {
            preview.warn(number, "only regular, unencrypted configuration files are supported.");
            continue;
        }
        let name = entry.name().map_err(|_| INVALID)?;
        let file = name.rsplit(['/', '\\']).next().unwrap_or_default();
        let extension = file.rsplit_once('.').map_or("", |(_, ext)| ext).to_ascii_lowercase();
        if let Some(format) = protected_format(&extension) {
            preview.warn(number, &format!("{format} container. Ask for a standard profile or subscription export."));
            continue;
        }
        if !matches!(extension.as_str(), "" | "conf" | "json" | "links" | "npv" | "npvo" | "npvs" | "ovpn" | "txt" | "url" | "wg" | "yaml" | "yml") {
            preview.warn(number, "this file format is unsupported inside ZIP.");
            continue;
        }
        if !matches!(entry.compression(), CompressionMethod::Stored | CompressionMethod::Deflated) {
            preview.warn(number, "ZIP entry must use Stored or Deflate compression.");
            continue;
        }
        if entry.size() > remaining as u64 {
            preview.warn(number, "uncompressed ZIP input exceeds the remaining 8 MB budget.");
            continue;
        }
        let declared = entry.size() as usize;
        let Ok(member) = entry.with_reader(&mut reader, options.clone()) else {
            preview.warn(number, "ZIP entry could not be opened.");
            continue;
        };
        let mut data = Vec::new();
        let result = member.take(remaining as u64 + 1).read_to_end(&mut data);
        remaining = remaining.checked_sub(data.len()).ok_or("Uncompressed ZIP input exceeds 8 MB.")?;
        if result.is_err() || data.len() != declared {
            preview.warn(number, "ZIP entry did not pass integrity checks.");
            continue;
        }
        if let Some(error) = crate::parser::protected_npvs_error(&data) {
            preview.warn(number, &error);
            continue;
        }
        let Some(text) = config_text(&data) else {
            preview.warn(number, "ZIP entry must be UTF-8 or UTF-16 text.");
            continue;
        };
        if text.chars().any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t')) {
            preview.warn(number, "binary or nested archive entry skipped.");
            continue;
        }
        if matches!(extension.as_str(), "npv" | "npvo" | "npvs")
            && crate::parser::npvo::payload(text.trim_start_matches('\u{feff}').trim_start()).is_none()
        {
            // NPV files must carry their format marker, regardless of extension.
            preview.warn(number, "Npv Tunnel container. Ask for an open NPV export or standard profile.");
            continue;
        }

        let parsed = crate::parser::parse_many(&text);
        if let Some(reason) = parsed.errors.first() {
            // Parser diagnostics are sanitized deliberately. Archive entry names stay private.
            preview.warn(number, reason);
        } else if parsed.profiles.is_empty() {
            preview.warn(number, "no supported profiles found.");
        }
        for profile in parsed.profiles {
            if total_profiles == crate::parser::MAX_PROFILES {
                return Err(format!("ZIP exceeds {} supported profiles.", crate::parser::MAX_PROFILES));
            }
            let exported = crate::config::for_export(&profile).to_string();
            if preview.text.len() + exported.len() + 1 > MAX_BYTES {
                return Err("ZIP preview exceeds 8 MB of configuration text.".into());
            }
            preview.text.push_str(&exported);
            preview.text.push('\n');
            total_profiles += 1;
        }
    }
    if preview.text.is_empty() && preview.errors.is_empty() {
        preview.errors.push("No configuration files found in ZIP.".into());
    }
    Ok(preview)
}

fn config_text(data: &[u8]) -> Option<Cow<'_, str>> {
    match data {
        [a, b, rest @ ..] if [*a, *b] == [0xff, 0xfe] || [*a, *b] == [0xfe, 0xff] => {
            if !rest.len().is_multiple_of(2) { return None; }
            let words = rest.chunks_exact(2).map(|bytes| {
                let pair = [bytes[0], bytes[1]];
                if *a == 0xff { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) }
            });
            char::decode_utf16(words).collect::<Result<String, _>>().ok().map(Cow::Owned)
        }
        _ => std::str::from_utf8(data).ok().map(Cow::Borrowed),
    }
}

impl Preview {
    fn warn(&mut self, number: usize, reason: &str) {
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(format!("ZIP entry {number}: {reason}"));
        }
    }
}

fn protected_format(ext: &str) -> Option<&'static str> {
    match ext {
        "dark" => Some("DarkTunnel"),
        "hc" => Some("HTTP Custom"),
        "ehi" => Some("HTTP Injector"),
        "sks" => Some("SocksHTTP"),
        "nm" => Some("NetMod"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn archive<'a, N: AsRef<str>>(entries: impl IntoIterator<Item = (N, &'a [u8])>) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, body) in entries {
            zip.start_file(name.as_ref(), SimpleFileOptions::default().compression_method(CompressionMethod::Deflated)).unwrap();
            zip.write_all(body).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn mixed_archives_keep_supported_profiles_without_echoing_names() {
        let bytes = archive([
            ("dir/plain.txt", &b"trojan://test@vpn.example.test:443"[..]),
            ("private-name.npvs", &b"opaque-content"[..]),
            ("nested.zip", &b"not opened"[..]),
            ("binary.conf", &b"\0binary"[..]),
        ]);
        let preview = read_base64(&STANDARD.encode(&bytes)).unwrap();
        assert_eq!(crate::parser::parse_many(&preview.text).profiles.len(), 1);
        assert_eq!(preview.errors.len(), 3);
        assert!(preview.errors[0].contains("Npv Tunnel"));
        assert!(!preview.errors.join("\n").contains("private-name"));
    }

    #[test]
    fn archive_and_entry_count_limits_are_enforced() {
        assert!(read(&vec![0; MAX_BYTES + 1]).is_err());
        let bytes = archive((0..=MAX_ENTRIES).map(|i| (format!("empty{i}.txt"), &b""[..])));
        assert!(read(&bytes).is_err());
    }

    #[test]
    fn imports_an_open_npvs_member_by_its_marker() {
        let body = crate::parser::npvo::tests::open_example();
        let bytes = archive([("open.npvs", body.as_bytes())]);
        let preview = read(&bytes).unwrap();
        assert!(preview.errors.is_empty(), "{:?}", preview.errors);
        assert_eq!(crate::parser::parse_many(&preview.text).profiles.len(), 1);
    }
}
