use ai_snitch_protocol::{IpcEvent, IpcRequest, IpcResponse};
use anyhow::Result;
#[cfg(unix)]
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

#[cfg(unix)]
pub fn resolve_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("AI_SNITCH_SOCKET") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(runtime).join("ai-snitch.sock");
        if p.exists() {
            return p;
        }
    }
    let system_sock = PathBuf::from("/run/ai-snitch/daemon.sock");
    if system_sock.exists() {
        return system_sock;
    }
    PathBuf::from(".tmp/ai-snitch.sock")
}

#[cfg(windows)]
async fn open_named_pipe() -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let pipe_name = ai_snitch_os_windows::pipe_ipc::resolve_pipe_name();
    let mut attempts = 0;
    loop {
        match ClientOptions::new().open(&pipe_name) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(231) && attempts < 40 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

pub async fn send_request(req: IpcRequest) -> Result<IpcResponse> {
    #[cfg(unix)]
    let stream = UnixStream::connect(&resolve_socket_path()).await?;
    #[cfg(windows)]
    let stream = open_named_pipe().await?;

    let (reader, mut writer) = tokio::io::split(stream);
    let mut line = serde_json::to_string(&req)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;

    let mut lines = BufReader::new(reader).lines();
    if let Some(resp_line) = lines.next_line().await? {
        let resp: IpcResponse = serde_json::from_str(&resp_line)?;
        return Ok(resp);
    }
    anyhow::bail!("daemon closed connection")
}

pub async fn subscribe_loop<F>(mut on_event: F)
where
    F: FnMut(IpcEvent) + Send + 'static,
{
    loop {
        #[cfg(unix)]
        let conn = UnixStream::connect(&resolve_socket_path()).await;
        #[cfg(windows)]
        let conn = open_named_pipe().await;

        if let Ok(stream) = conn {
            let (reader, mut writer) = tokio::io::split(stream);
            if let Ok(mut line) = serde_json::to_string(&IpcRequest::SubscribeEvents) {
                line.push('\n');
                if writer.write_all(line.as_bytes()).await.is_ok() {
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(l)) = lines.next_line().await {
                        if let Ok(ev) = serde_json::from_str::<IpcEvent>(&l) {
                            on_event(ev);
                        }
                    }
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}
