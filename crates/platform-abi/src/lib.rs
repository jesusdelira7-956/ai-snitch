use ai_snitch_protocol::{ProcessNode, Protocol};
use anyhow::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketVerdict {
    Accept,
    Drop,
}

#[derive(Debug, Clone)]
pub struct RawPacketMeta {
    pub packet_id: u32,
    pub protocol: Protocol,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub payload_len: usize,
}

pub trait PacketInterceptor: Send {
    fn recv_packet(&mut self) -> Result<Option<RawPacketMeta>>;
    fn send_verdict(&mut self, packet_id: u32, verdict: PacketVerdict) -> Result<()>;
}

pub trait ProcessInspector: Send + Sync {
    fn inspect_pid(&self, pid: u32) -> Option<ProcessNode>;
    fn find_pid_by_socket(&self, protocol: Protocol, src_port: u16, dst_ip: &str, dst_port: u16)
        -> Option<u32>;
}

pub trait AutostartManager: Send + Sync {
    fn is_enabled(&self) -> Result<bool>;
    fn set_enabled(&self, enabled: bool, exec_path: &str) -> Result<()>;
}
