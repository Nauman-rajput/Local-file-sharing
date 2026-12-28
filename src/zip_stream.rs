use bytes::Bytes;
use chrono::{DateTime, Datelike, Local, Timelike};
use crc32fast::Hasher;
use std::io;
use std::path::PathBuf;
use std::time::SystemTime;
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

pub const MAX_ZIP32_BYTES: u64 = 4_000_000_000;
pub const MAX_ZIP32_ENTRIES: usize = 65_000;
pub const MAX_ZIP32_FILENAME_BYTES: usize = u16::MAX as usize;
pub const MAX_ZIP32_OFFSET: u64 = u32::MAX as u64;
const LOCAL_FILE_HEADER_BASE: u64 = 30;
const DATA_DESCRIPTOR_BYTES: u64 = 16;
const CENTRAL_DIR_HEADER_BASE: u64 = 46;
const END_OF_CENTRAL_DIR_BYTES: u64 = 22;

#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub abs_path: PathBuf,
    pub zip_name: String,
    pub mtime: SystemTime,
    pub size: u64,
}

/// Validates ZIP32 archive limits before streaming so oversized archives fail fast with HTTP 413.
/// Checks entry count, filename UTF-8 byte lengths, individual file size, running local header
/// offsets, central directory size, and total archive byte count including all ZIP32 framing overhead.
pub fn validate_zip32_limits(entries: &[ZipEntry]) -> Result<u64, String> {
    if entries.len() > MAX_ZIP32_ENTRIES {
        return Err(format!(
            "Archive exceeds ZIP32 limit of {} entries (found {}). Download fewer items at once.",
            MAX_ZIP32_ENTRIES,
            entries.len()
        ));
    }
    let mut payload_total: u64 = 0;
    let mut running_offset: u64 = 0;
    let mut cd_size: u64 = 0;

    for entry in entries {
        let normalized_name = entry.zip_name.replace('\\', "/");
        let name_bytes_len = normalized_name.len();
        if name_bytes_len == 0 {
            return Err("Archive entry has an empty filename.".to_string());
        }
        if name_bytes_len > MAX_ZIP32_FILENAME_BYTES {
            return Err(format!(
                "Filename exceeds ZIP32 limit of {} UTF-8 bytes.",
                MAX_ZIP32_FILENAME_BYTES
            ));
        }
        if entry.size > MAX_ZIP32_OFFSET || entry.size > MAX_ZIP32_BYTES {
            return Err(format!(
                "File '{}' exceeds the 4 GB ZIP32 archive limit. Download it directly instead.",
                entry.zip_name
            ));
        }
        if running_offset > MAX_ZIP32_OFFSET {
            return Err(
                "Selected files exceed the 4 GB ZIP32 offset limit. Download smaller batches or individual files."
                    .to_string(),
            );
        }

        payload_total = payload_total
            .checked_add(entry.size)
            .ok_or_else(|| "Selected files exceed the 4 GB ZIP32 archive limit.".to_string())?;

        let entry_frame = LOCAL_FILE_HEADER_BASE
            .checked_add(name_bytes_len as u64)
            .and_then(|v| v.checked_add(entry.size))
            .and_then(|v| v.checked_add(DATA_DESCRIPTOR_BYTES))
            .ok_or_else(|| "Selected files exceed the 4 GB ZIP32 archive limit.".to_string())?;

        running_offset = running_offset
            .checked_add(entry_frame)
            .ok_or_else(|| "Selected files exceed the 4 GB ZIP32 archive limit.".to_string())?;

        if running_offset > MAX_ZIP32_OFFSET {
            return Err(
                "Selected files (including ZIP32 headers) exceed the 4 GB ZIP32 limit. Download smaller batches."
                    .to_string(),
            );
        }

        let cd_rec = CENTRAL_DIR_HEADER_BASE
            .checked_add(name_bytes_len as u64)
            .ok_or_else(|| "Archive central directory exceeds ZIP32 limit.".to_string())?;
        cd_size = cd_size
            .checked_add(cd_rec)
            .ok_or_else(|| "Archive central directory exceeds ZIP32 limit.".to_string())?;
    }

    if running_offset > MAX_ZIP32_OFFSET || cd_size > MAX_ZIP32_OFFSET {
        return Err(
            "Archive central directory exceeds ZIP32 32-bit limits. Download smaller batches."
                .to_string(),
        );
    }

    let total_archive_bytes = running_offset
        .checked_add(cd_size)
        .and_then(|v| v.checked_add(END_OF_CENTRAL_DIR_BYTES))
        .ok_or_else(|| "Selected files exceed the 4 GB ZIP32 archive limit.".to_string())?;

    if total_archive_bytes > MAX_ZIP32_BYTES || total_archive_bytes > MAX_ZIP32_OFFSET {
        return Err(
            "Selected files (including ZIP32 headers and central directory) exceed the 4 GB ZIP32 archive limit. Download smaller batches or individual files."
                .to_string(),
        );
    }

    Ok(payload_total)
}

fn dos_datetime(mtime: SystemTime) -> (u16, u16) {
    let dt: DateTime<Local> = mtime.into();
    let year = dt.year().max(1980) as u16;
    let dos_time = (((dt.hour() as u16) & 0x1f) << 11)
        | (((dt.minute() as u16) & 0x3f) << 5)
        | (((dt.second() as u16) >> 1) & 0x1f);
    let dos_date = (((year - 1980) & 0x7f) << 9)
        | (((dt.month() as u16) & 0x0f) << 5)
        | ((dt.day() as u16) & 0x1f);
    (dos_time, dos_date)
}

/// Streams a valid STORE-method ZIP archive (with UTF-8 filenames and CRC32 data descriptors)
/// over an async bounded channel without buffering full files in RAM.
pub fn spawn_zip_stream(
    entries: Vec<ZipEntry>,
) -> mpsc::Receiver<Result<Bytes, io::Error>> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(8);

    tokio::spawn(async move {
        if let Err(err) = write_zip_entries(entries, &tx).await {
            let _ = tx.send(Err(err)).await;
        }
    });

    rx
}

async fn send_bytes(
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
    data: Vec<u8>,
) -> Result<(), io::Error> {
    tx.send(Ok(Bytes::from(data)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected"))
}

async fn write_zip_entries(
    entries: Vec<ZipEntry>,
    tx: &mpsc::Sender<Result<Bytes, io::Error>>,
) -> Result<(), io::Error> {
    let mut central_records: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
    let mut offset: u64 = 0;

    for entry in entries {
        let name_str = entry.zip_name.replace('\\', "/");
        let name_bytes = name_str.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > MAX_ZIP32_FILENAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ZIP32 filename byte length out of bounds",
            ));
        }
        if offset > MAX_ZIP32_OFFSET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZIP32 local header offset overflow",
            ));
        }
        let (dos_time, dos_date) = dos_datetime(entry.mtime);
        let local_header_offset = offset;

        // Data descriptor (bit 3) + UTF-8 (bit 11)
        let flags: u16 = 0x0808;

        // Local file header (30 bytes + filename)
        let mut lh = Vec::with_capacity(30 + name_bytes.len());
        lh.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        lh.extend_from_slice(&20u16.to_le_bytes()); // version needed
        lh.extend_from_slice(&flags.to_le_bytes());
        lh.extend_from_slice(&0u16.to_le_bytes()); // compression: STORE
        lh.extend_from_slice(&dos_time.to_le_bytes());
        lh.extend_from_slice(&dos_date.to_le_bytes());
        lh.extend_from_slice(&0u32.to_le_bytes()); // crc32 in descriptor
        lh.extend_from_slice(&0u32.to_le_bytes()); // compressed size
        lh.extend_from_slice(&0u32.to_le_bytes()); // uncompressed size
        lh.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        lh.extend_from_slice(&0u16.to_le_bytes()); // extra len
        lh.extend_from_slice(name_bytes);

        offset = offset
            .checked_add(lh.len() as u64)
            .filter(|&v| v <= MAX_ZIP32_OFFSET)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ZIP32 offset overflow"))?;
        send_bytes(tx, lh).await?;

        // Stream file data in 512 KB chunks while computing CRC32
        let mut file = File::open(&entry.abs_path).await?;
        let mut hasher = Hasher::new();
        let mut file_size: u64 = 0;
        let mut buf = vec![0u8; 512 * 1024];

        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            file_size = file_size
                .checked_add(n as u64)
                .filter(|&v| v <= MAX_ZIP32_BYTES)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "File grew beyond ZIP32 4 GB limit during streaming",
                    )
                })?;
            offset = offset
                .checked_add(n as u64)
                .filter(|&v| v <= MAX_ZIP32_BYTES)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Archive grew beyond ZIP32 4 GB limit during streaming",
                    )
                })?;
            send_bytes(tx, buf[..n].to_vec()).await?;
        }

        let crc = hasher.finalize();

        // Data descriptor (16 bytes)
        let mut dd = Vec::with_capacity(16);
        dd.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
        dd.extend_from_slice(&crc.to_le_bytes());
        dd.extend_from_slice(&(file_size as u32).to_le_bytes());
        dd.extend_from_slice(&(file_size as u32).to_le_bytes());
        offset = offset
            .checked_add(DATA_DESCRIPTOR_BYTES)
            .filter(|&v| v <= MAX_ZIP32_OFFSET)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ZIP32 offset overflow"))?;
        send_bytes(tx, dd).await?;

        // Central Directory record (46 bytes + filename)
        let mut cd = Vec::with_capacity(46 + name_bytes.len());
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // STORE
        cd.extend_from_slice(&dos_time.to_le_bytes());
        cd.extend_from_slice(&dos_date.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(file_size as u32).to_le_bytes());
        cd.extend_from_slice(&(file_size as u32).to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&(local_header_offset as u32).to_le_bytes());
        cd.extend_from_slice(name_bytes);
        central_records.push(cd);
    }

    let cd_start = offset;
    let mut cd_size: u64 = 0;
    let total_entries = central_records.len() as u16;
    for rec in central_records {
        cd_size += rec.len() as u64;
        send_bytes(tx, rec).await?;
    }

    // End of Central Directory (22 bytes)
    let mut eocd = Vec::with_capacity(22);
    eocd.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    eocd.extend_from_slice(&total_entries.to_le_bytes());
    eocd.extend_from_slice(&total_entries.to_le_bytes());
    eocd.extend_from_slice(&(cd_size as u32).to_le_bytes());
    eocd.extend_from_slice(&(cd_start as u32).to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    send_bytes(tx, eocd).await?;

    Ok(())
}
