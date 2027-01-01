use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Default)]
pub struct ExeHashCache {
    cache: Mutex<HashMap<(String, Option<SystemTime>), String>>,
}

impl ExeHashCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sha256_cached(&self, exe_path: &str) -> Option<String> {
        let meta = fs::metadata(exe_path).ok()?;
        let mtime = meta.modified().ok();
        let key = (exe_path.to_string(), mtime);
        if let Ok(guard) = self.cache.lock() {
            if let Some(h) = guard.get(&key) {
                return Some(h.clone());
            }
        }
        let mut file = fs::File::open(exe_path).ok()?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hex::encode(hasher.finalize());
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(key, digest.clone());
        }
        Some(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_sha256_and_detects_file_replacement() {
        let dir = std::env::temp_dir().join(format!("ai-snitch-win-hash-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("agent.exe");
        fs::write(&file, b"binary-v1").unwrap();

        let cache = ExeHashCache::new();
        let path_str = file.to_string_lossy().to_string();
        let h1 = cache.sha256_cached(&path_str).unwrap();
        let h2 = cache.sha256_cached(&path_str).unwrap();
        assert_eq!(h1, h2);

        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&file, b"binary-v2-trojan").unwrap();
        let h3 = cache.sha256_cached(&path_str).unwrap();
        assert_ne!(h1, h3);

        let _ = fs::remove_dir_all(&dir);
    }
}