use ai_snitch_engine::{FileTaintTracker, ProcessTree};
use ai_snitch_protocol::{
    ConnectionEvent, ProcessNode, Protocol, RiskAssessment, RiskLevel,
};
use chrono::Utc;
use std::time::Instant;
use uuid::Uuid;

pub const KERNEL_PROCESS_GUID: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
pub const KERNEL_FILE_GUID: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
pub const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
pub const DNS_CLIENT_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";

#[derive(Debug, Clone)]
pub enum EtwEventRecord {
    ProcessStart {
        pid: u32,
        ppid: u32,
        start_time_ticks: u64,
        image_path: String,
        cmdline: String,
    },
    FileAccess {
        pid: u32,
        start_time_ticks: u64,
        path: String,
    },
    NetworkConnect {
        pid: u32,
        start_time_ticks: u64,
        protocol: Protocol,
        src_ip: String,
        src_port: u16,
        dst_ip: String,
        dst_port: u16,
        dst_domain: Option<String>,
    },
}

#[derive(Default)]
pub struct EtwCorrelator {
    pub tree: ProcessTree,
    pub taint: FileTaintTracker,
}

impl EtwCorrelator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ingest(&mut self, ev: EtwEventRecord, now: Instant) -> Option<ConnectionEvent> {
        match ev {
            EtwEventRecord::ProcessStart {
                pid,
                ppid,
                start_time_ticks,
                image_path,
                cmdline,
            } => {
                self.tree.upsert(ProcessNode {
                    pid,
                    ppid,
                    start_time_ticks,
                    exe_path: image_path,
                    exe_sha256: None,
                    cmdline,
                    uid: 0,
                });
                None
            }
            EtwEventRecord::FileAccess {
                pid,
                start_time_ticks,
                path,
            } => {
                self.taint.record_access((pid, start_time_ticks), &path, now);
                None
            }
            EtwEventRecord::NetworkConnect {
                pid,
                start_time_ticks,
                protocol,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                dst_domain,
            } => {
                let chain = self.tree.build_chain(pid, start_time_ticks)?;
                let taint_tags = self.taint.check_chain_taint(&chain, now);
                Some(ConnectionEvent {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now().to_rfc3339(),
                    chain,
                    protocol,
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    dst_domain,
                    bytes_sent_30s: 0,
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
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_windows_process_chain_and_credential_taint() {
        let mut corr = EtwCorrelator::new();
        let t0 = Instant::now();

        corr.ingest(
            EtwEventRecord::ProcessStart {
                pid: 1000,
                ppid: 4,
                start_time_ticks: 10,
                image_path: r"C:\Program Files\nodejs\node.exe".into(),
                cmdline: "node.exe agent.js".into(),
            },
            t0,
        );
        corr.ingest(
            EtwEventRecord::ProcessStart {
                pid: 1001,
                ppid: 1000,
                start_time_ticks: 20,
                image_path: r"C:\Windows\System32\cmd.exe".into(),
                cmdline: "cmd.exe /c powershell.exe".into(),
            },
            t0,
        );
        corr.ingest(
            EtwEventRecord::ProcessStart {
                pid: 1002,
                ppid: 1001,
                start_time_ticks: 30,
                image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
                cmdline: "powershell.exe -NoProfile".into(),
            },
            t0,
        );
        corr.ingest(
            EtwEventRecord::FileAccess {
                pid: 1000,
                start_time_ticks: 10,
                path: r"C:\Users\user\AppData\Roaming\Microsoft\Credentials\vault".into(),
            },
            t0,
        );

        let ev = corr
            .ingest(
                EtwEventRecord::NetworkConnect {
                    pid: 1002,
                    start_time_ticks: 30,
                    protocol: Protocol::Tcp,
                    src_ip: "192.168.1.50".into(),
                    src_port: 55000,
                    dst_ip: "198.51.100.44".into(),
                    dst_port: 8443,
                    dst_domain: None,
                },
                t0,
            )
            .unwrap();

        assert_eq!(ev.chain.via_label, "node.exe via powershell.exe");
        assert_eq!(ev.taint_tags.len(), 1);
        assert_eq!(ev.taint_tags[0].category, "windows_creds");
    }
}
