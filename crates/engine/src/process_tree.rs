use ai_snitch_protocol::{ProcessChain, ProcessNode};
use std::collections::HashMap;

pub type ProcessKey = (u32, u64); // (pid, start_time_ticks)

const AI_HARNESSES: &[&str] = &[
    "cursor",
    "code",
    "claude",
    "windsurf",
    "antigravity",
    "aider",
    "ollama",
    "node",
    "python",
    "python3",
];

const SHELL_INTERMEDIARIES: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "fish",
    "dash",
    "cmd.exe",
    "powershell.exe",
    "pwsh",
];

#[derive(Debug, Default)]
pub struct ProcessTree {
    nodes: HashMap<ProcessKey, ProcessNode>,
    pid_index: HashMap<u32, ProcessKey>,
}

impl ProcessTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&mut self, node: ProcessNode) {
        let key = (node.pid, node.start_time_ticks);
        self.pid_index.insert(node.pid, key);
        self.nodes.insert(key, node);
    }

    pub fn remove(&mut self, pid: u32, start_time_ticks: u64) {
        let key = (pid, start_time_ticks);
        self.nodes.remove(&key);
        if self.pid_index.get(&pid) == Some(&key) {
            self.pid_index.remove(&pid);
        }
    }

    pub fn build_chain(&self, pid: u32, start_time_ticks: u64) -> Option<ProcessChain> {
        let leaf = self.nodes.get(&(pid, start_time_ticks))?.clone();
        let mut ancestors = Vec::new();
        let mut curr_ppid = leaf.ppid;
        let mut depth = 0;

        while curr_ppid > 1 && depth < 16 {
            if let Some(parent_key) = self.pid_index.get(&curr_ppid) {
                if let Some(parent) = self.nodes.get(parent_key) {
                    if parent.pid == leaf.pid {
                        break;
                    }
                    ancestors.push(parent.clone());
                    curr_ppid = parent.ppid;
                    depth += 1;
                    continue;
                }
            }
            break;
        }

        let via_label = compute_via_label(&leaf, &ancestors);
        Some(ProcessChain {
            leaf,
            ancestors,
            via_label,
        })
    }
}

pub fn basename(exe_path: &str) -> &str {
    exe_path
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(exe_path)
}

pub fn compute_via_label(leaf: &ProcessNode, ancestors: &[ProcessNode]) -> String {
    let leaf_name = basename(&leaf.exe_path);
    if ancestors.is_empty() {
        return leaf_name.to_string();
    }

    // Prefer the nearest AI harness ancestor; otherwise nearest non-shell ancestor.
    let harness = ancestors.iter().find(|a| {
        let name = basename(&a.exe_path).to_ascii_lowercase();
        AI_HARNESSES.iter().any(|h| name == *h || name.starts_with(h))
    });

    if let Some(h) = harness {
        let h_name = basename(&h.exe_path);
        if h_name != leaf_name {
            return format!("{h_name} via {leaf_name}");
        }
    }

    let non_shell = ancestors.iter().find(|a| {
        let name = basename(&a.exe_path).to_ascii_lowercase();
        !SHELL_INTERMEDIARIES.contains(&name.as_str())
    });

    if let Some(p) = non_shell {
        let p_name = basename(&p.exe_path);
        if p_name != leaf_name {
            return format!("{p_name} via {leaf_name}");
        }
    }

    leaf_name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(pid: u32, ppid: u32, exe: &str) -> ProcessNode {
        ProcessNode {
            pid,
            ppid,
            start_time_ticks: pid as u64 * 100,
            exe_path: exe.into(),
            exe_sha256: None,
            cmdline: exe.into(),
            uid: 1000,
        }
    }

    #[test]
    fn collapses_shell_intermediary_to_parent_via_child() {
        let mut tree = ProcessTree::new();
        tree.upsert(node(100, 1, "/opt/cursor/cursor"));
        tree.upsert(node(101, 100, "/bin/bash"));
        tree.upsert(node(102, 101, "/usr/bin/curl"));

        let chain = tree.build_chain(102, 10200).unwrap();
        assert_eq!(chain.via_label, "cursor via curl");
        assert_eq!(chain.ancestors.len(), 2);
    }
}
