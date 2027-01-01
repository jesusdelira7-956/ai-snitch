use ai_snitch_platform_abi::ProcessInspector;
use ai_snitch_protocol::{ProcessNode, Protocol};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::sync::Mutex;
use std::time::SystemTime;

pub struct ProcfsInspector {
    hash_cache: Mutex<HashMap<(String, Option<SystemTime>), String>>,
}

impl Default for ProcfsInspector {
    fn default() -> Self {
        Self {
            hash_cache: Mutex::new(HashMap::new()),
        }
    }
}

impl ProcfsInspector {
    pub fn new() -> Self {
        Self::default()
    }

    fn sha256_cached(&self, exe_path: &str) -> Option<String> {
        let meta = fs::metadata(exe_path).ok()?;
        let mtime = meta.modified().ok();
        let key = (exe_path.to_string(), mtime);
        if let Ok(cache) = self.hash_cache.lock() {
            if let Some(h) = cache.get(&key) {
                return Some(h.clone());
            }
        }
        let mut file = fs::File::open(exe_path).ok()?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hex::encode(hasher.finalize());
        if let Ok(mut cache) = self.hash_cache.lock() {
            cache.insert(key, digest.clone());
        }
        Some(digest)
    }
}

impl ProcessInspector for ProcfsInspector {
    fn inspect_pid(&self, pid: u32) -> Option<ProcessNode> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = stat.rfind(')')?;
        let rest: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
        let ppid: u32 = rest.get(1)?.parse().ok()?;
        let start_time_ticks: u64 = rest.get(19)?.parse().ok()?;

        let exe_path = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| {
                fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| format!("pid:{pid}"))
            });
        let exe_sha256 = if exe_path.starts_with('/') {
            self.sha256_cached(&exe_path)
        } else {
            None
        };

        let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
            .map(|bytes| {
                bytes
                    .split(|b| *b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();

        let uid = fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|u| u.parse::<u32>().ok())
            })
            .unwrap_or(0);

        Some(ProcessNode {
            pid,
            ppid,
            start_time_ticks,
            exe_path,
            exe_sha256,
            cmdline,
            uid,
        })
    }

    fn find_pid_by_socket(
        &self,
        protocol: Protocol,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
    ) -> Option<u32> {
        #[cfg(target_os = "linux")]
        let mut target_inode: Option<String> =
            crate::sock_diag::find_socket_inode(protocol, src_port, dst_ip, dst_port);
        #[cfg(not(target_os = "linux"))]
        let mut target_inode: Option<String> = None;

        if target_inode.is_none() {
            let paths: &[&str] = match protocol {
                Protocol::Tcp => &["/proc/net/tcp", "/proc/net/tcp6"],
                Protocol::Udp => &["/proc/net/udp", "/proc/net/udp6"],
                _ => return None,
            };
            for path in paths {
                if let Ok(table) = fs::read_to_string(path) {
                    if let Some(inode) =
                        find_inode_in_proc_net(&table, protocol, src_port, dst_port)
                    {
                        target_inode = Some(inode);
                        break;
                    }
                }
            }
        }
        let inode = target_inode?;
        for entry in fs::read_dir("/proc").ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let pid: u32 = match name.to_string_lossy().parse() {
                Ok(p) => p,
                Err(_) => continue,
            };
            let fd_dir = entry.path().join("fd");
            if let Ok(fds) = fs::read_dir(fd_dir) {
                for fd in fds.flatten() {
                    if let Ok(link) = fs::read_link(fd.path()) {
                        if link.to_string_lossy() == inode {
                            return Some(pid);
                        }
                    }
                }
            }
        }
        None
    }
}

pub fn find_inode_in_proc_net(
    table: &str,
    protocol: Protocol,
    src_port: u16,
    dst_port: u16,
) -> Option<String> {
    let mut udp_fallback: Option<String> = None;
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let l_port = cols[1]
            .split(':')
            .nth(1)
            .and_then(|p| u16::from_str_radix(p, 16).ok());
        let r_port = cols[2]
            .split(':')
            .nth(1)
            .and_then(|p| u16::from_str_radix(p, 16).ok());
        if l_port == Some(src_port) && r_port == Some(dst_port) {
            return Some(format!("socket:[{}]", cols[9]));
        }
        if protocol == Protocol::Udp && l_port == Some(src_port) && r_port == Some(0) {
            udp_fallback = Some(format!("socket:[{}]", cols[9]));
        }
    }
    udp_fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ipv6_tcp_and_unconnected_udp_sockets() {
        let tcp6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                       0: 00000000000000000000FFFF0A000002:C822 00000000000000000000FFFF5DB8D822:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 0000000000000000 20 4 30 10 -1\n";
        assert_eq!(
            find_inode_in_proc_net(tcp6, Protocol::Tcp, 0xC822, 443),
            Some("socket:[98765]".into())
        );

        let udp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
                      0: 00000000:D431 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 54321 2 0000000000000000 0\n";
        assert_eq!(
            find_inode_in_proc_net(udp, Protocol::Udp, 0xD431, 53),
            Some("socket:[54321]".into())
        );
    }
}
