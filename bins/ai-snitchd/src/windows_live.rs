use crate::coordinator::Coordinator;
use ai_snitch_protocol::{
    ConnectionEvent, DecisionAction, ProcessChain, ProcessNode, Protocol, RiskAssessment,
    RiskLevel,
};
use chrono::Utc;
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use uuid::Uuid;

const AF_INET: u32 = 2;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MIB_TCP_STATE_SYN_SENT: u32 = 3;
const MIB_TCP_STATE_ESTAB: u32 = 5;
const MIB_TCP_STATE_FIN_WAIT1: u32 = 6;
const MIB_TCP_STATE_CLOSE_WAIT: u32 = 8;
const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const INVALID_HANDLE_VALUE: isize = -1;

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
struct MibTcpRow {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut c_void,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
    fn SetTcpEntry(p_tcp_row: *mut MibTcpRow) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
    fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
    fn QueryFullProcessImageNameW(
        h_process: isize,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn CloseHandle(h_object: isize) -> i32;
}

pub fn spawn_windows_live_loop(
    coord: Arc<Coordinator>,
    prompt_timeout: Duration,
    stop: Arc<AtomicBool>,
    handle: tokio::runtime::Handle,
) {
    std::thread::spawn(move || {
        info!("Windows 11 live TCP connection monitor active (iphlpapi + Toolhelp32)");
        let self_pid = std::process::id();
        let hash_cache = ai_snitch_os_windows::hash_cache::ExeHashCache::new();
        let mut seen_flows: HashMap<(u32, u16, u32, u16), Instant> = HashMap::new();
        let mut is_initial_snapshot = true;

        while !stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            seen_flows.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(60));

            let rows = snapshot_tcp_rows();
            let proc_map = snapshot_process_map();

            for row in rows {
                if !matches!(
                    row.dw_state,
                    MIB_TCP_STATE_SYN_SENT
                        | MIB_TCP_STATE_ESTAB
                        | MIB_TCP_STATE_FIN_WAIT1
                        | MIB_TCP_STATE_CLOSE_WAIT
                ) {
                    continue;
                }
                if row.dw_owning_pid == 0 || row.dw_owning_pid == self_pid {
                    continue;
                }
                let dst_ip = Ipv4Addr::from(row.dw_remote_addr.to_ne_bytes());
                let dst_port = u16::from_be((row.dw_remote_port & 0xFFFF) as u16);
                if row.dw_remote_addr == 0 || dst_port == 0 || dst_ip.is_loopback() {
                    continue;
                }

                let src_ip = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes());
                let src_port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                let flow_key = (row.dw_owning_pid, src_port, row.dw_remote_addr, dst_port);

                if seen_flows.contains_key(&flow_key) {
                    continue;
                }
                seen_flows.insert(flow_key, now);

                let chain = build_chain(&coord, &proc_map, &hash_cache, row.dw_owning_pid);
                let event = ConnectionEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now().to_rfc3339(),
                    chain,
                    protocol: Protocol::Tcp,
                    src_ip: src_ip.to_string(),
                    src_port,
                    dst_ip: dst_ip.to_string(),
                    dst_port,
                    dst_domain: None,
                    bytes_sent_30s: 0,
                    taint_tags: vec![],
                    risk: RiskAssessment {
                        level: RiskLevel::Safe,
                        score: 0,
                        reasons: vec![],
                        if_denied: String::new(),
                        requires_challenge: false,
                        challenge_reason: None,
                    },
                    dns_finding: None,
                    blocklist_hit: None,
                    verdict: None,
                    rule_id: None,
                };

                if is_initial_snapshot {
                    let _ = coord.process_event(event);
                } else {
                    let c = coord.clone();
                    handle.spawn(async move {
                        let action = c.process_event_async(event, prompt_timeout).await;
                        if action == DecisionAction::Deny {
                            kill_tcp_connection(row);
                        }
                    });
                }
            }

            is_initial_snapshot = false;
            std::thread::sleep(Duration::from_millis(500));
        }
    });
}

fn snapshot_tcp_rows() -> Vec<MibTcpRowOwnerPid> {
    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
        return Vec::new();
    }
    if size < 4 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != 0 {
        return Vec::new();
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let max_rows = (buf.len().saturating_sub(4)) / row_size;
    let n = count.min(max_rows);
    let mut out = Vec::with_capacity(n);
    let base = unsafe { buf.as_ptr().add(4) as *const MibTcpRowOwnerPid };
    for i in 0..n {
        out.push(unsafe { *base.add(i) });
    }
    out
}

fn snapshot_process_map() -> HashMap<u32, (u32, String)> {
    let mut map = HashMap::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return map;
    }
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let len = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
            map.insert(entry.th32_process_id, (entry.th32_parent_process_id, name));
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe {
        CloseHandle(snap);
    }
    map
}

fn query_process_image_path(pid: u32) -> Option<String> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = vec![0u16; 512];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    unsafe {
        CloseHandle(handle);
    }
    if ok != 0 && len > 0 {
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    } else {
        None
    }
}

fn build_chain(
    coord: &Coordinator,
    proc_map: &HashMap<u32, (u32, String)>,
    hash_cache: &ai_snitch_os_windows::hash_cache::ExeHashCache,
    leaf_pid: u32,
) -> ProcessChain {
    let mut tree = coord.process_tree.lock().unwrap();
    let mut pid = leaf_pid;
    let mut depth = 0;

    while pid > 4 && depth < 10 {
        if let Some((ppid, name)) = proc_map.get(&pid) {
            let exe_path = query_process_image_path(pid).unwrap_or_else(|| name.clone());
            let exe_sha256 = hash_cache.sha256_cached(&exe_path);
            tree.upsert(ProcessNode {
                pid,
                ppid: *ppid,
                start_time_ticks: 0,
                exe_path,
                exe_sha256,
                cmdline: name.clone(),
                uid: 0,
            });
            if *ppid == pid {
                break;
            }
            pid = *ppid;
            depth += 1;
        } else {
            break;
        }
    }

    if let Some(chain) = tree.build_chain(leaf_pid, 0) {
        return chain;
    }

    ProcessChain {
        leaf: ProcessNode {
            pid: leaf_pid,
            ppid: 0,
            start_time_ticks: 0,
            exe_path: format!("pid:{leaf_pid}"),
            exe_sha256: None,
            cmdline: String::new(),
            uid: 0,
        },
        ancestors: vec![],
        via_label: format!("pid:{leaf_pid}"),
    }
}

fn kill_tcp_connection(row: MibTcpRowOwnerPid) {
    let mut tcp_row = MibTcpRow {
        dw_state: MIB_TCP_STATE_DELETE_TCB,
        dw_local_addr: row.dw_local_addr,
        dw_local_port: row.dw_local_port,
        dw_remote_addr: row.dw_remote_addr,
        dw_remote_port: row.dw_remote_port,
    };
    let rc = unsafe { SetTcpEntry(&mut tcp_row) };
    if rc != 0 {
        warn!("SetTcpEntry(DELETE_TCB) returned error code {rc}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_windows_tcp_and_processes_without_panicking() {
        let rows = snapshot_tcp_rows();
        let procs = snapshot_process_map();
        assert!(!procs.is_empty());
        let _ = rows.len();
    }
}
