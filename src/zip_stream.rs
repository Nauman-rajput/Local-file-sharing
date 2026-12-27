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

#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub abs_path: PathBuf,
    pub zip_name: String,
    pub mtime: SystemTime,
    pub size: u64,
}

/// Validates ZIP32 archive limits before streaming so oversized archives fail fast with HTTP 413.
pub fn validate_zip32_limits(entries: &[ZipEntry]) -> Result<u64, String> {
    if entries.len() > MAX_ZIP32_ENTRIES {
        return Err(format!(
            "Archive exceeds ZIP32 limit of {} entries (found {}). Download fewer items at once.",
            MAX_ZIP32_ENTRIES,
            entries.len()
        ));
    }
    let mut total: u64 = 0;
    for entry in entries {
        if entry.size > MAX_ZIP32_BYTES {
            return Err(format!(
                "File '{}' exceeds the 4 GB ZIP32 archive limit. Download it directly instead.",
                entry.zip_name
            ));
        }
        total = total.saturating_add(entry.size);
        if total > MAX_ZIP32_BYTES {
            return Err(
                "Selected files exceed the 4 GB ZIP32 archive limit. Download smaller batches or individual files."
                    .to_string(),
            );
        }
    }
    Ok(total)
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

        offset += lh.len() as u64;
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
            file_size += n as u64;
            offset += n as u64;
            send_bytes(tx, buf[..n].to_vec()).await?;
        }

        let crc = hasher.finalize();

        // Data descriptor (16 bytes)
        let mut dd = Vec::with_capacity(16);
        dd.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
        dd.extend_from_slice(&crc.to_le_bytes());
        dd.extend_from_slice(&(file_size as u32).to_le_bytes());
        dd.extend_from_slice(&(file_size as u32).to_le_bytes());
        offset += 16;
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
