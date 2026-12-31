use ai_snitch_platform_abi::{PacketInterceptor, PacketVerdict, RawPacketMeta};
use ai_snitch_protocol::Protocol;
use anyhow::{bail, Result};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;

const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;

const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_CMD_BIND: u8 = 1;
const NFQNL_COPY_PACKET: u8 = 2;

const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

pub struct NfqueueInterceptor {
    fd: RawFd,
    queue_num: u16,
    seq: Arc<AtomicU32>,
}

#[derive(Clone)]
pub struct NfqueueVerdictSender {
    fd: RawFd,
    queue_num: u16,
    seq: Arc<AtomicU32>,
}

impl NfqueueVerdictSender {
    pub fn send_verdict(&self, packet_id: u32, verdict: PacketVerdict) -> Result<()> {
        let mut msg = Vec::with_capacity(40);
        let total_len: u32 = 16 + 4 + 12;
        let nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        msg.extend_from_slice(&total_len.to_ne_bytes());
        msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
        msg.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());

        msg.push(0);
        msg.push(0);
        msg.extend_from_slice(&self.queue_num.to_be_bytes());

        let v_code = match verdict {
            PacketVerdict::Accept => NF_ACCEPT,
            PacketVerdict::Drop => NF_DROP,
        };
        msg.extend_from_slice(&12u16.to_ne_bytes());
        msg.extend_from_slice(&NFQA_VERDICT_HDR.to_ne_bytes());
        msg.extend_from_slice(&v_code.to_be_bytes());
        msg.extend_from_slice(&packet_id.to_be_bytes());

        let n = unsafe { libc::send(self.fd, msg.as_ptr().cast(), msg.len(), 0) };
        if n < 0 {
            bail!("netlink send failed: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }
}

impl NfqueueInterceptor {
    pub fn bind(queue_num: u16) -> Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
        if fd < 0 {
            bail!("failed to open AF_NETLINK socket: {}", std::io::Error::last_os_error());
        }

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        let rc = unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if rc < 0 {
            unsafe { libc::close(fd) };
            bail!("failed to bind netlink socket: {}", std::io::Error::last_os_error());
        }

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 500_000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut interceptor = Self {
            fd,
            queue_num,
            seq: Arc::new(AtomicU32::new(1)),
        };
        interceptor.send_config_bind()?;
        interceptor.send_config_params()?;
        Ok(interceptor)
    }

    pub fn verdict_sender(&self) -> NfqueueVerdictSender {
        NfqueueVerdictSender {
            fd: self.fd,
            queue_num: self.queue_num,
            seq: self.seq.clone(),
        }
    }

    fn send_config_bind(&mut self) -> Result<()> {
        let mut msg = Vec::with_capacity(64);
        // nlmsghdr (16) + nfgenmsg (4) + nlattr cmd (8)
        let total_len: u32 = 16 + 4 + 8;
        let nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
        msg.extend_from_slice(&total_len.to_ne_bytes());
        msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
        msg.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        msg.extend_from_slice(&self.next_seq().to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes()); // pid

        // nfgenmsg: family=AF_UNSPEC(0), version=0, res_id=queue_num (be)
        msg.push(0);
        msg.push(0);
        msg.extend_from_slice(&self.queue_num.to_be_bytes());

        // nlattr NFQA_CFG_CMD: len=8, type=1, cmd=BIND(1), pad(1), pf=AF_INET(2)
        msg.extend_from_slice(&8u16.to_ne_bytes());
        msg.extend_from_slice(&NFQA_CFG_CMD.to_ne_bytes());
        msg.push(NFQA_CFG_CMD_BIND);
        msg.push(0);
        msg.extend_from_slice(&(libc::AF_INET as u16).to_be_bytes());

        self.send_raw(&msg)
    }

    fn send_config_params(&mut self) -> Result<()> {
        let mut msg = Vec::with_capacity(64);
        // nlmsghdr (16) + nfgenmsg (4) + nlattr params (12)
        let total_len: u32 = 16 + 4 + 12;
        let nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
        msg.extend_from_slice(&total_len.to_ne_bytes());
        msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
        msg.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        msg.extend_from_slice(&self.next_seq().to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());

        msg.push(0);
        msg.push(0);
        msg.extend_from_slice(&self.queue_num.to_be_bytes());

        // nlattr NFQA_CFG_PARAMS: len=9 (padded to 12), type=2, copy_range(4 be), copy_mode(1)
        msg.extend_from_slice(&9u16.to_ne_bytes());
        msg.extend_from_slice(&NFQA_CFG_PARAMS.to_ne_bytes());
        msg.extend_from_slice(&128u32.to_be_bytes());
        msg.push(NFQNL_COPY_PACKET);
        msg.extend_from_slice(&[0u8; 3]); // align to 4 bytes

        self.send_raw(&msg)
    }

    fn next_seq(&mut self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    fn send_raw(&self, buf: &[u8]) -> Result<()> {
        let n = unsafe { libc::send(self.fd, buf.as_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            bail!("netlink send failed: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for NfqueueInterceptor {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl PacketInterceptor for NfqueueInterceptor {
    fn recv_packet(&mut self) -> Result<Option<RawPacketMeta>> {
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            return Ok(None);
        }
        let data = &buf[..n as usize];
        if data.len() < 20 {
            return Ok(None);
        }

        let nlmsg_type = u16::from_ne_bytes([data[4], data[5]]);
        if nlmsg_type != ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) {
            return Ok(None);
        }

        let mut offset = 20; // skip nlmsghdr (16) + nfgenmsg (4)
        let mut packet_id = None;
        let mut payload: Option<&[u8]> = None;

        while offset + 4 <= data.len() {
            let attr_len = u16::from_ne_bytes([data[offset], data[offset + 1]]) as usize;
            let attr_type = u16::from_ne_bytes([data[offset + 2], data[offset + 3]]) & 0x7fff;
            if attr_len < 4 || offset + attr_len > data.len() {
                break;
            }
            let val = &data[offset + 4..offset + attr_len];
            if attr_type == NFQA_PACKET_HDR && val.len() >= 4 {
                packet_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            } else if attr_type == NFQA_PAYLOAD {
                payload = Some(val);
            }
            let aligned = (attr_len + 3) & !3;
            offset += aligned;
        }

        let (Some(id), Some(pkt)) = (packet_id, payload) else {
            return Ok(None);
        };
        Ok(parse_ip_packet(id, pkt))
    }

    fn send_verdict(&mut self, packet_id: u32, verdict: PacketVerdict) -> Result<()> {
        let mut msg = Vec::with_capacity(40);
        let total_len: u32 = 16 + 4 + 12;
        let nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
        msg.extend_from_slice(&total_len.to_ne_bytes());
        msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
        msg.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        msg.extend_from_slice(&self.next_seq().to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());

        msg.push(0);
        msg.push(0);
        msg.extend_from_slice(&self.queue_num.to_be_bytes());

        let v_code = match verdict {
            PacketVerdict::Accept => NF_ACCEPT,
            PacketVerdict::Drop => NF_DROP,
        };
        // NFQA_VERDICT_HDR: len=12, type=2, verdict(4 be), id(4 be)
        msg.extend_from_slice(&12u16.to_ne_bytes());
        msg.extend_from_slice(&NFQA_VERDICT_HDR.to_ne_bytes());
        msg.extend_from_slice(&v_code.to_be_bytes());
        msg.extend_from_slice(&packet_id.to_be_bytes());

        self.send_raw(&msg)
    }
}

pub fn parse_ip_packet(packet_id: u32, pkt: &[u8]) -> Option<RawPacketMeta> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    match version {
        4 if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let proto_num = pkt[9];
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]).to_string();
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]).to_string();
            let (protocol, src_port, dst_port) = parse_transport(proto_num, &pkt[ihl..]);
            Some(RawPacketMeta {
                packet_id,
                protocol,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                payload_len: pkt.len(),
            })
        }
        6 if pkt.len() >= 40 => {
            let proto_num = pkt[6];
            let src_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?).to_string();
            let dst_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?).to_string();
            let (protocol, src_port, dst_port) = parse_transport(proto_num, &pkt[40..]);
            Some(RawPacketMeta {
                packet_id,
                protocol,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                payload_len: pkt.len(),
            })
        }
        _ => None,
    }
}

fn parse_transport(proto_num: u8, l4: &[u8]) -> (Protocol, u16, u16) {
    let protocol = match proto_num {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        1 | 58 => Protocol::Icmp,
        other => Protocol::Other(other),
    };
    if matches!(protocol, Protocol::Tcp | Protocol::Udp) && l4.len() >= 4 {
        let src = u16::from_be_bytes([l4[0], l4[1]]);
        let dst = u16::from_be_bytes([l4[2], l4[3]]);
        (protocol, src, dst)
    } else {
        (protocol, 0, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_tcp_packet() {
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());

        let meta = parse_ip_packet(99, &pkt).unwrap();
        assert_eq!(meta.packet_id, 99);
        assert_eq!(meta.protocol, Protocol::Tcp);
        assert_eq!(meta.src_ip, "10.0.0.2");
        assert_eq!(meta.dst_ip, "93.184.216.34");
        assert_eq!(meta.src_port, 51234);
        assert_eq!(meta.dst_port, 443);
    }

    #[test]
    fn parses_ipv6_udp_packet() {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x60; // IPv6
        pkt[6] = 17; // UDP
        pkt[23] = 1; // ::1
        pkt[39] = 1; // ::1
        pkt[40..42].copy_from_slice(&40000u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&53u16.to_be_bytes());

        let meta = parse_ip_packet(7, &pkt).unwrap();
        assert_eq!(meta.protocol, Protocol::Udp);
        assert_eq!(meta.src_ip, "::1");
        assert_eq!(meta.dst_port, 53);
    }
}
