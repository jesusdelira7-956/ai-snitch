mod coordinator;
mod ipc;
#[cfg(target_os = "linux")]
mod linux_live;
#[cfg(target_os = "windows")]
mod windows_live;

#[cfg(target_os = "linux")]
use ai_snitch_os_linux::nftables;
use ai_snitch_policy::PolicyStore;
use clap::Parser;
use coordinator::Coordinator;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(unix)]
use tokio::net::UnixListener;
use tracing::{error, info};

#[derive(Parser, Debug, Clone)]
#[command(name = "ai-snitchd", about = "AI-Snitch local-first application firewall daemon")]
struct Args {
    #[arg(long, default_value = ".tmp/ai-snitch.sock")]
    socket: PathBuf,
    #[arg(long)]
    pipe: Option<String>,
    #[arg(long, default_value = ".tmp/ai-snitch.db")]
    db: PathBuf,
    #[arg(long)]
    simulate: bool,
    #[arg(long)]
    windows_service: bool,
    #[arg(long, default_value_t = 42)]
    queue_num: u16,
    #[arg(long, default_value_t = 60)]
    prompt_timeout_secs: u64,
}

fn resolve_db_path(requested: &PathBuf) -> PathBuf {
    if let Some(parent) = requested.parent() {
        if !parent.as_os_str().is_empty() {
            if std::fs::create_dir_all(parent).is_ok() {
                return requested.clone();
            }
        } else {
            return requested.clone();
        }
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("ProgramData"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join("AI-Snitch");
        let _ = std::fs::create_dir_all(&dir);
        return dir.join("ai-snitch.db");
    }
    #[cfg(not(windows))]
    requested.clone()
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();

    #[cfg(windows)]
    if args.windows_service {
        return win_service::run_as_service(args);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_daemon(args, None))
}

async fn run_daemon(
    args: Args,
    shutdown_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        if let Some(parent) = args.socket.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        if args.socket.exists() {
            std::fs::remove_file(&args.socket)?;
        }
    }

    let db_path = resolve_db_path(&args.db);
    let store = PolicyStore::open(&db_path)?;
    let coord = Coordinator::new(store, args.simulate);

    let stop = Arc::new(AtomicBool::new(false));
    if !args.simulate {
        #[cfg(target_os = "linux")]
        {
            info!("Applying nftables inet ai_snitch (queue {} bypass)", args.queue_num);
            if let Err(e) = nftables::apply_ruleset(
                args.queue_num,
                ai_snitch_protocol::NetworkProfile::HomeDev,
                false,
            ) {
                error!("Failed to apply nftables ruleset (run as root or use --simulate): {e}");
            } else {
                linux_live::spawn_nfqueue_loop(
                    args.queue_num,
                    coord.clone(),
                    Duration::from_secs(args.prompt_timeout_secs),
                    stop.clone(),
                    tokio::runtime::Handle::current(),
                );
                linux_live::spawn_inotify_loop(coord.clone(), stop.clone());
            }
        }
        #[cfg(target_os = "windows")]
        {
            info!("Starting Windows 11 Tier 1 live TCP monitor + WFP/ETW enforcement");
            let _ = ai_snitch_os_windows::wfp::native::WfpSession::open();
            windows_live::spawn_windows_live_loop(
                coord.clone(),
                std::time::Duration::from_secs(args.prompt_timeout_secs),
                stop.clone(),
                tokio::runtime::Handle::current(),
            );
        }
    } else {
        info!("Running in --simulate mode (no root/nftables required)");
    }

    #[cfg(unix)]
    {
        let listener = UnixListener::bind(&args.socket)?;
        info!("ai-snitchd listening on {}", args.socket.display());

        let sock_path = args.socket.clone();
        let sim = args.simulate;

        loop {
            tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, _)) => {
                            let c = coord.clone();
                            tokio::spawn(async move {
                                ipc::handle_client(stream, c).await;
                            });
                        }
                        Err(e) => error!("IPC accept error: {e}"),
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    info!("Shutting down ai-snitchd...");
                    stop.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }

        #[cfg(target_os = "linux")]
        if !sim {
            let _ = nftables::cleanup_table();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = sim;
        if sock_path.exists() {
            let _ = std::fs::remove_file(&sock_path);
        }
    }

    #[cfg(windows)]
    {
        let pipe_name = args
            .pipe
            .clone()
            .unwrap_or_else(ai_snitch_os_windows::pipe_ipc::resolve_pipe_name);
        info!("ai-snitchd listening on {pipe_name}");
        let mut server = create_pipe_server(&pipe_name, true)?;
        let mut rx = shutdown_rx;
        loop {
            tokio::select! {
                res = server.connect() => {
                    if let Err(e) = res {
                        error!("Named pipe accept error: {e}");
                        continue;
                    }
                    let client = server;
                    server = create_pipe_server(&pipe_name, false)?;
                    let c = coord.clone();
                    tokio::spawn(async move {
                        ipc::handle_client(client, c).await;
                    });
                }
                _ = tokio::signal::ctrl_c() => {
                    info!("Shutting down ai-snitchd...");
                    stop.store(true, Ordering::Relaxed);
                    break;
                }
                _ = async {
                    if let Some(ref mut r) = rx {
                        let _ = r.changed().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    info!("Windows Service stop requested, shutting down ai-snitchd...");
                    stop.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn create_pipe_server(
    pipe_name: &str,
    first: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::ServerOptions;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    let sddl = ai_snitch_os_windows::pipe_ipc::build_pipe_sddl(Some("IU"));
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd_ptr: *mut c_void = std::ptr::null_mut();

    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1,
            &mut sd_ptr,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd_ptr,
        b_inherit_handle: 0,
    };

    let res = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                pipe_name,
                &mut sa as *mut SecurityAttributes as *mut c_void,
            )
    };

    unsafe {
        LocalFree(sd_ptr);
    }

    res
}

#[cfg(windows)]
mod win_service {
    use super::{run_daemon, Args};
    use std::ffi::c_void;
    use std::sync::{Mutex, OnceLock};
    use tokio::sync::watch;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;

    #[repr(C)]
    struct ServiceTableEntryW {
        lp_service_name: *const u16,
        lp_service_proc: Option<extern "system" fn(u32, *mut *mut u16)>,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    type HandlerEx = extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            lp_service_name: *const u16,
            lp_handler_proc: HandlerEx,
            lp_context: *mut c_void,
        ) -> isize;
        fn SetServiceStatus(h_service_status: isize, lp_service_status: *const ServiceStatus) -> i32;
    }

    static SERVICE_ARGS: OnceLock<Args> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<isize> = OnceLock::new();
    static SHUTDOWN_TX: OnceLock<Mutex<Option<watch::Sender<bool>>>> = OnceLock::new();

    fn set_state(state: u32, accepted: u32, exit_code: u32) {
        if let Some(&handle) = STATUS_HANDLE.get() {
            if handle != 0 {
                let status = ServiceStatus {
                    dw_service_type: SERVICE_WIN32_OWN_PROCESS,
                    dw_current_state: state,
                    dw_controls_accepted: accepted,
                    dw_win32_exit_code: exit_code,
                    dw_service_specific_exit_code: 0,
                    dw_check_point: 0,
                    dw_wait_hint: 0,
                };
                unsafe {
                    SetServiceStatus(handle, &status);
                }
            }
        }
    }

    extern "system" fn control_handler(
        dw_control: u32,
        _dw_event_type: u32,
        _lp_event_data: *mut c_void,
        _lp_context: *mut c_void,
    ) -> u32 {
        match dw_control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                set_state(SERVICE_STOP_PENDING, 0, 0);
                if let Some(lock) = SHUTDOWN_TX.get() {
                    if let Ok(guard) = lock.lock() {
                        if let Some(ref tx) = *guard {
                            let _ = tx.send(true);
                        }
                    }
                }
                0
            }
            _ => 0,
        }
    }

    extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name: Vec<u16> = "AISnitchDaemon\0".encode_utf16().collect();
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(name.as_ptr(), control_handler, std::ptr::null_mut())
        };
        let _ = STATUS_HANDLE.set(handle);
        set_state(SERVICE_START_PENDING, 0, 0);

        let (tx, rx) = watch::channel(false);
        let _ = SHUTDOWN_TX.set(Mutex::new(Some(tx)));

        set_state(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        );

        let args = SERVICE_ARGS.get().expect("service args initialized").clone();
        let res = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(anyhow::Error::from)
            .and_then(|rt| rt.block_on(run_daemon(args, Some(rx))));

        let exit_code = if res.is_ok() { 0 } else { 1 };
        set_state(SERVICE_STOPPED, 0, exit_code);
    }

    pub fn run_as_service(args: Args) -> anyhow::Result<()> {
        let _ = SERVICE_ARGS.set(args);
        let name: Vec<u16> = "AISnitchDaemon\0".encode_utf16().collect();
        let table = [
            ServiceTableEntryW {
                lp_service_name: name.as_ptr(),
                lp_service_proc: Some(service_main),
            },
            ServiceTableEntryW {
                lp_service_name: std::ptr::null(),
                lp_service_proc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            anyhow::bail!(
                "StartServiceCtrlDispatcherW failed (error {})",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }
}
