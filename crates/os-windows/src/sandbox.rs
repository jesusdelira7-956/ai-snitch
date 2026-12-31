use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowsSandboxPlan {
    pub container_name: String,
    pub workspace_path: String,
    pub job_kill_on_close: bool,
    pub clear_env: bool,
    pub allowed_env: Vec<String>,
    pub capabilities: Vec<String>,
    pub airgap: bool,
    pub command: Vec<String>,
}

pub fn build_appcontainer_plan(
    workspace: &str,
    allow_env: &[String],
    airgap: bool,
    command: &[String],
) -> WindowsSandboxPlan {
    let mut hasher = Sha256::new();
    hasher.update(workspace.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let container_name = format!("AI-Snitch.Harness.{}", &digest[..12]);

    let capabilities = if airgap {
        vec![]
    } else {
        vec!["internetClient".to_string()]
    };

    WindowsSandboxPlan {
        container_name,
        workspace_path: workspace.to_string(),
        job_kill_on_close: true,
        clear_env: true,
        allowed_env: allow_env.to_vec(),
        capabilities,
        airgap,
        command: command.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn airgap_strips_internet_client_capability() {
        let plan = build_appcontainer_plan(
            r"C:\dev\app",
            &["OPENAI_API_KEY".into()],
            true,
            &["powershell.exe".into()],
        );
        assert!(plan.job_kill_on_close);
        assert!(plan.clear_env);
        assert!(plan.capabilities.is_empty());
        assert!(plan.container_name.starts_with("AI-Snitch.Harness."));
    }
}
