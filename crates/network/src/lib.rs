use sysinfo::Networks;

pub fn sample(networks: &Networks) -> impl Iterator<Item = (&str, [(&'static str, u64); 4])> {
    networks.iter().map(|(name, data)| {
        (
            name.as_str(),
            [
                ("rx_bytes_s", data.total_received()),
                ("tx_bytes_s", data.total_transmitted()),
                ("rx_packets_s", data.total_packets_received()),
                ("tx_packets_s", data.total_packets_transmitted()),
            ],
        )
    })
}

/// TCP sockets visible in the monitor's network namespace. Never exports endpoints.
#[derive(Default)]
pub struct TcpTable {
    #[cfg(target_os = "linux")]
    sockets: std::collections::HashMap<u64, bool>,
}

impl TcpTable {
    #[cfg(target_os = "linux")]
    pub fn read() -> Option<Self> {
        let mut table = Self::default();
        let mut readable = false;
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            readable = true;
            for row in text.lines().skip(1) {
                let mut fields = row.split_whitespace();
                let listening = match fields.nth(3) {
                    Some("01") => false,
                    Some("0A") => true,
                    _ => continue,
                };
                if let Some(inode) = fields
                    .nth(5)
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|&v| v != 0)
                {
                    table.sockets.insert(inode, listening);
                }
            }
        }
        readable.then_some(table)
    }

    #[cfg(target_os = "linux")]
    pub fn counts(&self, pid: u32) -> Option<(usize, usize)> {
        let mut seen = std::collections::HashSet::new();
        let mut listening = 0;
        for fd in std::fs::read_dir(format!("/proc/{pid}/fd")).ok()? {
            let path = match std::fs::read_link(fd.ok()?.path()) {
                Ok(path) => path,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            let Some(inode) = path
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if let Some(&listener) = self.sockets.get(&inode)
                && seen.insert(inode)
            {
                listening += usize::from(listener);
            }
        }
        Some((seen.len() - listening, listening))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn read() -> Option<Self> {
        None
    }
    #[cfg(not(target_os = "linux"))]
    pub fn counts(&self, _: u32) -> Option<(usize, usize)> {
        None
    }
}

#[cfg(target_os = "linux")]
#[test]
fn local_tcp_is_attributed_to_owner() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _server = listener.accept().unwrap();
    let (active, listeners) = TcpTable::read()
        .unwrap()
        .counts(std::process::id())
        .unwrap();
    assert!(active >= 2 && listeners >= 1);
}
