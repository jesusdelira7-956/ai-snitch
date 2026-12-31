mod landlock;

use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;

#[derive(Parser, Debug)]
#[command(name = "ai-snitch-run", about = "Sandboxed AI harness launcher (bubblewrap + Landlock)")]
struct Args {
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    #[arg(long)]
    allow_env: Vec<String>,
    #[arg(long)]
    airgap: bool,
    #[arg(long)]
    landlock: bool,
    #[arg(long)]
    dry_run: bool,
    #[arg(long, default_value = "linux")]
    target: String,
    #[arg(required = true, trailing_var_arg = true)]
    command: Vec<String>,
}

#[derive(Serialize)]
struct DryRunPlan {
    bwrap_args: Vec<String>,
    landlock_requested: bool,
    landlock_abi: Option<i32>,
}

pub fn build_bwrap_args(
    workspace: &str,
    allow_env: &[String],
    airgap: bool,
    command: &[String],
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--clearenv".into(),
        "--unshare-pid".into(),
        "--die-with-parent".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
        "--ro-bind".into(),
        "/etc".into(),
        "/etc".into(),
        "--ro-bind-try".into(),
        "/bin".into(),
        "/bin".into(),
        "--ro-bind-try".into(),
        "/lib".into(),
        "/lib".into(),
        "--ro-bind-try".into(),
        "/lib64".into(),
        "/lib64".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--bind".into(),
        workspace.into(),
        workspace.into(),
        "--chdir".into(),
        workspace.into(),
        "--setenv".into(),
        "PATH".into(),
        "/usr/local/bin:/usr/bin:/bin".into(),
    ];

    if airgap {
        args.push("--unshare-net".into());
    }

    for key in allow_env {
        if let Ok(val) = std::env::var(key) {
            args.push("--setenv".into());
            args.push(key.clone());
            args.push(val);
        }
    }

    args.push("--".into());
    args.extend(command.iter().cloned());
    args
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.target == "windows" {
        let ws = args.workspace.to_string_lossy().to_string();
        let plan = ai_snitch_os_windows::sandbox::build_appcontainer_plan(
            &ws,
            &args.allow_env,
            args.airgap,
            &args.command,
        );
        if args.dry_run {
            println!("{}", serde_json::to_string_pretty(&plan)?);
            return Ok(());
        }
        bail!("Windows AppContainer execution requires running on Windows 11");
    }

    let ws = std::fs::canonicalize(&args.workspace)
        .unwrap_or_else(|_| args.workspace.clone())
        .to_string_lossy()
        .to_string();
    let bwrap_args = build_bwrap_args(&ws, &args.allow_env, args.airgap, &args.command);
    let abi = if args.landlock {
        landlock::landlock_abi_version()
    } else {
        None
    };

    if args.dry_run {
        let plan = DryRunPlan {
            bwrap_args,
            landlock_requested: args.landlock,
            landlock_abi: abi,
        };
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }

    let status = Command::new("bwrap")
        .args(&bwrap_args)
        .status()
        .context("failed to execute bwrap (bubblewrap)")?;
    if !status.success() {
        bail!("sandboxed command exited with {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_clearenv_and_airgap_bwrap_args() {
        let args = build_bwrap_args(
            "/tmp/ws",
            &[],
            true,
            &["echo".into(), "hello".into()],
        );
        assert!(args.contains(&"--clearenv".to_string()));
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"/tmp/ws".to_string()));
    }
}
