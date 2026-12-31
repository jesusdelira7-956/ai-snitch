use crate::coordinator::Coordinator;
use ai_snitch_os_linux::inotify_taint::SensitiveInotifyWatcher;
use ai_snitch_os_linux::nfqueue::NfqueueInterceptor;
use ai_snitch_os_linux::procfs::ProcfsInspector;
use ai_snitch_platform_abi::{PacketInterceptor, PacketVerdict, ProcessInspector};
use ai_snitch_protocol::{
    ConnectionEvent, DecisionAction, ProcessChain, ProcessNode, RiskAssessment, RiskLevel,
};
use chrono::Utc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};
use uuid::Uuid;

pub fn spawn_nfqueue_loop(
    queue_num: u16,
    coord: Arc<Coordinator>,
    prompt_timeout: Duration,
    stop: Arc<AtomicBool>,
    handle: tokio::runtime::Handle,
) {
    std::thread::spawn(move || {
        let mut interceptor = match NfqueueInterceptor::bind(queue_num) {
            Ok(i) => i,
            Err(e) => {
                error!("Failed to bind NFQUEUE {queue_num}: {e}");
                return;
            }
        };
        let inspector = ProcfsInspector::new();
        let sender = interceptor.verdict_sender();
        info!("Live NFQUEUE enforcement active on queue {queue_num}");

        while !stop.load(Ordering::Relaxed) {
            let meta = match interceptor.recv_packet() {
                Ok(Some(m)) => m,
                Ok(None) => continue,
                Err(e) => {
                    if !stop.load(Ordering::Relaxed) {
                        warn!("NFQUEUE recv error: {e}");
                    }
                    continue;
                }
            };

            let packet_id = meta.packet_id;
            let chain = build_chain_for_packet(&inspector, &coord, &meta);
            let now = Instant::now();
            let taint_tags = coord
                .taint_tracker
                .lock()
                .unwrap()
                .check_chain_taint(&chain, now);
            let (bytes_sent_30s, _) = coord.upload_tracker.lock().unwrap().record_bytes(
                &chain.via_label,
                meta.payload_len as u64,
                now,
            );

            let event = ConnectionEvent {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now().to_rfc3339(),
                chain,
                protocol: meta.protocol,
                src_ip: meta.src_ip,
                src_port: meta.src_port,
                dst_ip: meta.dst_ip,
                dst_port: meta.dst_port,
                dst_domain: None,
                bytes_sent_30s,
                taint_tags,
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

            let c = coord.clone();
            let s = sender.clone();
            handle.spawn(async move {
                let action = c.process_event_async(event, prompt_timeout).await;
                let verdict = match action {
                    DecisionAction::Allow => PacketVerdict::Accept,
                    DecisionAction::Deny => PacketVerdict::Drop,
                };
                if let Err(e) = s.send_verdict(packet_id, verdict) {
                    warn!("NFQUEUE verdict send error: {e}");
                }
            });
        }
    });
}

fn build_chain_for_packet(
    inspector: &ProcfsInspector,
    coord: &Coordinator,
    meta: &ai_snitch_platform_abi::RawPacketMeta,
) -> ProcessChain {
    if let Some(pid) =
        inspector.find_pid_by_socket(meta.protocol, meta.src_port, &meta.dst_ip, meta.dst_port)
    {
        if let Some(leaf) = inspector.inspect_pid(pid) {
            let mut tree = coord.process_tree.lock().unwrap();
            let leaf_pid = leaf.pid;
            let leaf_ticks = leaf.start_time_ticks;
            let mut ppid = leaf.ppid;
            tree.upsert(leaf);

            let mut depth = 0;
            while ppid > 1 && depth < 12 {
                if let Some(parent) = inspector.inspect_pid(ppid) {
                    ppid = parent.ppid;
                    tree.upsert(parent);
                    depth += 1;
                } else {
                    break;
                }
            }
            if let Some(chain) = tree.build_chain(leaf_pid, leaf_ticks) {
                return chain;
            }
        }
    }

    let fallback_label = match meta.protocol {
        ai_snitch_protocol::Protocol::Other(2) => "kernel (igmp)",
        ai_snitch_protocol::Protocol::Icmp => "kernel (icmp)",
        _ if meta.dst_ip.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_multicast()) => {
            "kernel (multicast)"
        }
        _ => "unknown",
    };

    ProcessChain {
        leaf: ProcessNode {
            pid: 0,
            ppid: 0,
            start_time_ticks: 0,
            exe_path: fallback_label.into(),
            exe_sha256: None,
            cmdline: String::new(),
            uid: 0,
        },
        ancestors: vec![],
        via_label: fallback_label.into(),
    }
}

pub fn spawn_inotify_loop(coord: Arc<Coordinator>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let watcher = match SensitiveInotifyWatcher::new() {
            Ok(w) => w,
            Err(e) => {
                warn!("Sensitive file inotify watcher unavailable: {e}");
                return;
            }
        };
        info!(
            "Sensitive file inotify watcher active on {} paths",
            watcher.watched_paths.len()
        );
        let mut buf = [0u8; 4096];
        let mut last_alert = Instant::now() - Duration::from_secs(30);
        while !stop.load(Ordering::Relaxed) {
            let n = unsafe {
                libc::read(
                    watcher.raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n > 0 && last_alert.elapsed() >= Duration::from_secs(10) {
                last_alert = Instant::now();
                let alert = ai_snitch_protocol::AlertEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now().to_rfc3339(),
                    severity: ai_snitch_protocol::AlertSeverity::Warning,
                    category: "sensitive_file_access".into(),
                    title: "Sensitive credential directory accessed".into(),
                    detail: "inotify observed open/access/modify on ~/.ssh, ~/.gnupg, ~/.aws, or ~/.kube".into(),
                    via_label: "filesystem".into(),
                    dst_target: "local".into(),
                };
                let _ = coord.store.lock().unwrap().insert_alert(&alert);
                let _ = coord.events_tx.send(ai_snitch_protocol::IpcEvent::AlertRaised(alert));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        drop(watcher);
    });
}
