//! Atomic JSON/JSONL persistence primitives and repository trait contracts.
//! Future SQLite backends can implement these traits without touching domain services.

use crate::infrastructure::security::manager::generate_token;
use std::io::Write;
use std::path::Path;

/// Marker repository traits establishing the seam for a future SQLite adapter.
#[allow(dead_code)]
pub trait DeviceRepository: Send + Sync {}
#[allow(dead_code)]
pub trait ExchangeRepository: Send + Sync {}
#[allow(dead_code)]
pub trait MessagingRepository: Send + Sync {}
#[allow(dead_code)]
pub trait NoteRepository: Send + Sync {}

/// and atomically replaces `path` WITHOUT deleting the old file first.
pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "state".to_string());
    let tmp = parent.join(format!(
        "{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        generate_token(6)
    ));

    {
        let mut f = std::fs::File::create(&tmp).inspect_err(|e| {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"atomic_write_create\",\"path\":{:?},\"error\":{:?}}}",
                path.display().to_string(),
                e.to_string()
            );
        })?;
        if let Err(e) = f.write_all(data).and_then(|()| f.sync_all()) {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"atomic_write_sync\",\"path\":{:?},\"error\":{:?}}}",
                path.display().to_string(),
                e.to_string()
            );
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }

    let replace_res = replace_file_atomic(&tmp, path);
    if let Err(ref e) = replace_res {
        eprintln!(
            "{{\"level\":\"error\",\"event\":\"atomic_write_replace\",\"path\":{:?},\"error\":{:?}}}",
            path.display().to_string(),
            e.to_string()
        );
        let _ = std::fs::remove_file(&tmp);
    }
    replace_res
}

#[cfg(unix)]
fn replace_file_atomic(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::rename(tmp, dst)
}

#[cfg(windows)]
fn replace_file_atomic(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;
    }

    let tmp_w: Vec<u16> = tmp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let ok = unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
