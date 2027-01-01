use ai_snitch_protocol::Protocol;
use std::mem::{size_of, zeroed};

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP: u16 = 0x0300;
const NLMSG_DONE: u16 = 0x0003;
const NLMSG_ERROR: u16 = 0x0002;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InetDiagSockId {
    pub idiag_sport: u16,
    pub idiag_dport: u16,
    pub idiag_src: [u32; 4],
    pub idiag_dst: [u32; 4],
    pub idiag_if: u32,
    pub idiag_cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InetDiagReqV2 {
    pub sdiag_family: u8,
    pub sdiag_protocol: u8,
    pub idiag_ext: u8,
    pub pad: u8,
    pub idiag_states: u32,
    pub id: InetDiagSockId,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InetDiagMsg {
    pub idiag_family: u8,
    pub idiag_state: u8,
    pub idiag_timer: u8,
    pub idiag_retrans: u8,
    pub id: InetDiagSockId,
    pub idiag_expires: u32,
    pub idiag_rqueue: u32,
    pub idiag_wqueue: u32,
    pub idiag_uid: u32,
    pub idiag_inode: u32,
}

pub fn build_diag_dump_request(family: u8, proto: u8, seq: u32) -> Vec<u8> {
    let total_len = (size_of::<NlMsgHdr>() + size_of::<InetDiagReqV2>()) as u32;
    let hdr = NlMsgHdr {
        nlmsg_len: total_len,
        nlmsg_type: SOCK_DIAG_BY_FAMILY,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
        nlmsg_seq: seq,
        nlmsg_pid: 0,
    };
    let mut req: InetDiagReqV2 = unsafe { zeroed() };
    req.sdiag_family = family;
    req.sdiag_protocol = proto;
    req.idiag_states = u32::MAX;

    let mut buf = Vec::with_capacity(total_len as usize);
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts((&hdr as *const NlMsgHdr).cast::<u8>(), size_of::<NlMsgHdr>())
    };
    let req_bytes = unsafe {
        std::slice::from_raw_parts(
            (&req as *const InetDiagReqV2).cast::<u8>(),
            size_of::<InetDiagReqV2>(),
        )
    };
    buf.extend_from_slice(hdr_bytes);
    buf.extend_from_slice(req_bytes);
    buf
}

fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

pub fn parse_diag_reply(
    buf: &[u8],
    protocol: Protocol,
    src_port: u16,
    dst_port: u16,
) -> (Option<String>, Option<String>, bool) {
    let mut offset = 0usize;
    let mut exact: Option<String> = None;
    let mut udp_fallback: Option<String> = None;
    let mut done = false;

    while offset + size_of::<NlMsgHdr>() <= buf.len() {
        let hdr = unsafe { std::ptr::read_unaligned(buf[offset..].as_ptr().cast::<NlMsgHdr>()) };
        let msg_len = hdr.nlmsg_len as usize;
        if msg_len < size_of::<NlMsgHdr>() || offset + msg_len > buf.len() {
            break;
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            done = true;
            break;
        }
        if hdr.nlmsg_type == SOCK_DIAG_BY_FAMILY
            && msg_len >= size_of::<NlMsgHdr>() + size_of::<InetDiagMsg>()
        {
            let msg_ptr = unsafe { buf[offset + size_of::<NlMsgHdr>()..].as_ptr().cast::<InetDiagMsg>() };
            let msg = unsafe { std::ptr::read_unaligned(msg_ptr) };
            let sport = u16::from_be(msg.id.idiag_sport);
            let dport = u16::from_be(msg.id.idiag_dport);
            if sport == src_port && dport == dst_port && msg.idiag_inode != 0 {
                exact = Some(format!("socket:[{}]", msg.idiag_inode));
                break;
            }
            if protocol == Protocol::Udp
                && sport == src_port
                && dport == 0
                && msg.idiag_inode != 0
                && udp_fallback.is_none()
            {
                udp_fallback = Some(format!("socket:[{}]", msg.idiag_inode));
            }
        }
        offset += nlmsg_align(msg_len);
    }

    (exact, udp_fallback, done)
}

/// Fast-path socket inode lookup via `NETLINK_SOCK_DIAG` before falling back to `/proc/net/*`.
pub fn find_socket_inode(
    protocol: Protocol,
    src_port: u16,
    _dst_ip: &str,
    dst_port: u16,
) -> Option<String> {
    let proto_num = match protocol {
        Protocol::Tcp => libc::IPPROTO_TCP as u8,
        Protocol::Udp => libc::IPPROTO_UDP as u8,
        _ => return None,
    };

    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return None;
    }

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 150_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    if unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } < 0
    {
        unsafe { libc::close(fd) };
        return None;
    }

    let mut udp_fallback: Option<String> = None;
    for (idx, family) in [libc::AF_INET as u8, libc::AF_INET6 as u8].into_iter().enumerate() {
        let req = build_diag_dump_request(family, proto_num, (idx + 1) as u32);
        let sent = unsafe { libc::send(fd, req.as_ptr().cast(), req.len(), 0) };
        if sent < 0 {
            continue;
        }
        let mut buf = vec![0u8; 32768];
        loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                break;
            }
            let (exact, fb, done) = parse_diag_reply(&buf[..n as usize], protocol, src_port, dst_port);
            if let Some(inode) = exact {
                unsafe { libc::close(fd) };
                return Some(inode);
            }
            if udp_fallback.is_none() {
                udp_fallback = fb;
            }
            if done {
                break;
            }
        }
    }

    unsafe { libc::close(fd) };
    udp_fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_struct_sizes_match_linux_kernel() {
        assert_eq!(size_of::<NlMsgHdr>(), 16);
        assert_eq!(size_of::<InetDiagSockId>(), 48);
        assert_eq!(size_of::<InetDiagReqV2>(), 56);
        assert_eq!(size_of::<InetDiagMsg>(), 72);
    }

    #[test]
    fn builds_dump_request_and_parses_udp_fallback_and_exact_match() {
        let req = build_diag_dump_request(libc::AF_INET as u8, libc::IPPROTO_UDP as u8, 1);
        assert_eq!(req.len(), 72);

        let mut msg: InetDiagMsg = unsafe { zeroed() };
        msg.idiag_family = libc::AF_INET as u8;
        msg.id.idiag_sport = 54321u16.to_be();
        msg.id.idiag_dport = 0u16.to_be();
        msg.idiag_inode = 77777;

        let hdr = NlMsgHdr {
            nlmsg_len: (size_of::<NlMsgHdr>() + size_of::<InetDiagMsg>()) as u32,
            nlmsg_type: SOCK_DIAG_BY_FAMILY,
            nlmsg_flags: 0,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        };

        let mut packet = Vec::new();
        packet.extend_from_slice(unsafe {
            std::slice::from_raw_parts((&hdr as *const NlMsgHdr).cast::<u8>(), size_of::<NlMsgHdr>())
        });
        packet.extend_from_slice(unsafe {
            std::slice::from_raw_parts(
                (&msg as *const InetDiagMsg).cast::<u8>(),
                size_of::<InetDiagMsg>(),
            )
        });

        let (exact, fb, done) = parse_diag_reply(&packet, Protocol::Udp, 54321, 443);
        assert_eq!(exact, None);
        assert_eq!(fb, Some("socket:[77777]".into()));
        assert!(!done);
    }
}