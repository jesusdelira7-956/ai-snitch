#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{cgroup_sock_addr, kprobe, tracepoint},
    programs::{ProbeContext, SockAddrContext, TracePointContext},
};

#[repr(C)]
pub struct EbpfConnEvent {
    pub pid: u32,
    pub uid: u32,
    pub dst_port: u16,
    pub family: u16,
    pub dst_ip4: u32,
}

#[cgroup_sock_addr(connect4)]
pub fn ai_snitch_connect4(ctx: SockAddrContext) -> i32 {
    let _ = ctx;
    1 // allow; telemetry emitted via ringbuf in Phase 2
}

#[cgroup_sock_addr(connect6)]
pub fn ai_snitch_connect6(ctx: SockAddrContext) -> i32 {
    let _ = ctx;
    1
}

#[tracepoint]
pub fn sys_enter_openat(_ctx: TracePointContext) -> u32 {
    0
}

#[tracepoint]
pub fn sys_enter_openat2(_ctx: TracePointContext) -> u32 {
    0
}

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    0
}

#[kprobe]
pub fn tcp_sendmsg(_ctx: ProbeContext) -> u32 {
    0
}

#[kprobe]
pub fn udp_sendmsg(_ctx: ProbeContext) -> u32 {
    0
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
