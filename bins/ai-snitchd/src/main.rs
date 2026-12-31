mod coordinator;
mod ipc;
#[cfg(target_os = "linux")]
mod linux_live;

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

#[derive(Parser, Debug)]
#[command(name = "ai-snitchd", about = "AI-Snitch local-first application firewall daemon")]
struct Args {
    #[arg(long, default_value = ".tmp/ai-snitch.sock")]
    socket: PathBuf,
    #[arg(long, default_value = ".tmp/ai-snitch.db")]
    db: PathBuf,
    #[arg(long)]
    simulate: bool,
    #[arg(long, default_value_t = 42)]
    queue_num: u16,
    #[arg(long, default_value_t = 20)]
    prompt_timeout_secs: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    if let Some(parent) = args.socket.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if args.socket.exists() {
        std::fs::remove_file(&args.socket)?;
    }

    let store = PolicyStore::open(&args.db)?;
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
            info!("Starting Windows 11 Tier 1 WFP/ETW enforcement");
            let _ = ai_snitch_os_windows::wfp::native::WfpSession::open();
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
        use tokio::net::windows::named_pipe::ServerOptions;
        let pipe_name = ai_snitch_os_windows::pipe_ipc::DEFAULT_PIPE_NAME;
        info!("ai-snitchd listening on {pipe_name}");
        let mut server = ServerOptions::new().first_pipe_instance(true).create(pipe_name)?;
        loop {
            tokio::select! {
                res = server.connect() => {
                    if let Err(e) = res {
                        error!("Named pipe accept error: {e}");
                        continue;
                    }
                    let client = server;
                    server = ServerOptions::new().create(pipe_name)?;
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
            }
        }
    }
    Ok(())
}
