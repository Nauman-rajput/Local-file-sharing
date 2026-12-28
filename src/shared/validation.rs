use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use std::path::Path;

pub(crate) const CATEGORY_FOLDERS: &[&str] = &[
    "Images",
    "Videos",
    "Audio",
    "Documents",
    "Archives",
    "Apps",
    "Code",
    "Others",
];

pub(crate) fn sanitize_segment(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(
                c,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\0'..='\x1f'
            ) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.') {
        "file".to_string()
    } else {
        trimmed.chars().take(200).collect()
    }
}

pub(crate) fn sanitize_rel_upload_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .split('/')
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "." && *p != "..")
        .map(sanitize_segment)
        .collect::<Vec<_>>()
        .join("/")
}

pub(crate) fn category_to_folder(cat: &str) -> &'static str {
    match cat {
        "image" => "Images",
        "video" => "Videos",
        "audio" => "Audio",
        "document" => "Documents",
        "archive" => "Archives",
        "app" => "Apps",
        "code" => "Code",
        _ => "Others",
    }
}

pub(crate) fn is_protected_category_dir(api_rel: &str) -> bool {
    let parts: Vec<&str> = api_rel
        .split('/')
        .map(|s| s.trim_end_matches(['.', ' ']))
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        ["Received"] | ["Shared"] | ["Personal"] => true,
        ["Received", cat] | ["Shared", cat] | ["Personal", cat] => {
            CATEGORY_FOLDERS.iter().any(|c| c.eq_ignore_ascii_case(cat))
        }
        ["Devices"] | ["Devices", _] => true,
        ["Devices", _, sec]
            if sec.eq_ignore_ascii_case("Received")
                || sec.eq_ignore_ascii_case("Shared")
                || sec.eq_ignore_ascii_case("Personal") =>
        {
            true
        }
        ["Devices", _, sec, cat]
            if sec.eq_ignore_ascii_case("Received")
                || sec.eq_ignore_ascii_case("Shared")
                || sec.eq_ignore_ascii_case("Personal") =>
        {
            CATEGORY_FOLDERS.iter().any(|c| c.eq_ignore_ascii_case(cat))
        }
        _ => false,
    }
}

pub(crate) fn get_category(name: &str) -> &'static str {
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "avif" | "bmp" | "svg" | "heic" | "ico" => {
            "image"
        }
        "mp4" | "webm" | "mov" | "mkv" | "avi" | "m4v" | "3gp" | "wmv" | "flv" => "video",
        "mp3" | "wav" | "ogg" | "m4a" | "flac" | "aac" | "wma" | "opus" => "audio",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv" | "rtf"
        | "odt" => "document",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "iso" => "archive",
        "apk" | "aab" | "exe" | "msi" | "dmg" | "deb" | "pkg" | "appimage" => "app",
        "js" | "ts" | "rs" | "py" | "java" | "c" | "cpp" | "h" | "html" | "css" | "json"
        | "xml" | "yml" | "yaml" | "sh" | "bat" | "ps1" | "sql" | "toml" => "code",
        _ => "other",
    }
}

pub(crate) fn get_mime(path: &Path) -> String {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "apk" => "application/vnd.android.package-archive".into(),
        "mkv" => "video/x-matroska".into(),
        "ts" | "rs" | "toml" | "md" | "log" | "yaml" | "yml" | "ps1" | "bat" => {
            "text/plain; charset=utf-8".into()
        }
        _ => mime_guess::from_path(path)
            .first_or_octet_stream()
            .essence_str()
            .to_string(),
    }
}

pub(crate) fn encode_content_disposition(filename: &str, inline: bool) -> String {
    let ascii: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let utf8 = utf8_percent_encode(filename, NON_ALPHANUMERIC).to_string();
    let kind = if inline { "inline" } else { "attachment" };
    format!(
        "{}; filename=\"{}\"; filename*=UTF-8''{}",
        kind, ascii, utf8
    )
}
