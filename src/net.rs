use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize)]
pub struct LanInterface {
    pub name: String,
    pub ip: String,
    pub url: String,
    #[serde(skip)]
    pub score: i32,
}

/// Detects active LAN IPv4 interfaces, prioritizing Ethernet / Wi-Fi over virtual adapters.
pub fn get_lan_interfaces(port: u16) -> Vec<LanInterface> {
    let mut candidates = Vec::new();

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            let ip = match iface.ip() {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => continue,
            };
            let ip_str = ip.to_string();
            if ip_str.starts_with("169.254.") || ip_str.starts_with("127.") {
                continue;
            }

            let lower = iface.name.to_lowercase();
            let mut score = 50;
            if lower.contains("wi-fi") || lower.contains("wifi") || lower.contains("wlan") {
                score += 40;
            } else if lower.contains("ethernet") || lower.contains("eth") || lower.contains("lan") {
                score += 38;
            }
            if lower.contains("vethernet")
                || lower.contains("virtual")
                || lower.contains("vmware")
                || lower.contains("vbox")
                || lower.contains("docker")
                || lower.contains("wsl")
                || lower.contains("tailscale")
                || lower.contains("zerotier")
                || lower.contains("loopback")
            {
                score -= 45;
            }
            if ip_str.starts_with("192.168.") {
                score += 15;
            } else if ip_str.starts_with("10.") {
                score += 10;
            } else if ip_str.starts_with("172.") {
                score += 5;
            }

            candidates.push(LanInterface {
                name: iface.name,
                url: format!("http://{}:{}", ip_str, port),
                ip: ip_str,
                score,
            });
        }
    }

    candidates.sort_by_key(|a| std::cmp::Reverse(a.score));
    candidates
}

pub fn get_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "LocalDrop-Host".to_string())
}

#[cfg(windows)]
pub fn get_disk_free_bytes(path: &std::path::Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lpDirectoryName: *const u16,
            lpFreeBytesAvailableToCaller: *mut u64,
            lpTotalNumberOfBytes: *mut u64,
            lpTotalNumberOfFreeBytes: *mut u64,
        ) -> i32;
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;

    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            &mut total,
            &mut total_free,
        )
    };
    if ok != 0 {
        Some(free_avail)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn get_disk_free_bytes(_path: &std::path::Path) -> Option<u64> {
    None
}
