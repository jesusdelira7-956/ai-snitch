use std::ffi::CString;
use std::os::fd::RawFd;
use std::path::PathBuf;

pub struct SensitiveInotifyWatcher {
    fd: RawFd,
    pub watched_paths: Vec<PathBuf>,
}

impl SensitiveInotifyWatcher {
    pub fn new() -> std::io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut watched_paths = Vec::new();
        if let Some(home) = dirs::home_dir() {
            for rel in [".ssh", ".gnupg", ".aws", ".kube"] {
                let p = home.join(rel);
                if p.exists() {
                    if let Ok(cstr) = CString::new(p.to_string_lossy().as_bytes()) {
                        let wd = unsafe {
                            libc::inotify_add_watch(
                                fd,
                                cstr.as_ptr(),
                                libc::IN_ACCESS | libc::IN_OPEN | libc::IN_MODIFY,
                            )
                        };
                        if wd >= 0 {
                            watched_paths.push(p);
                        }
                    }
                }
            }
        }
        Ok(Self { fd, watched_paths })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for SensitiveInotifyWatcher {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}
