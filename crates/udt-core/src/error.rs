use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error on {path}: {source}")]
    Io { path: String, source: io::Error },
    #[error("device not found: {0}")]
    NotFound(String),
    #[error("refusing to touch {device}: {reason}")]
    Unsafe { device: String, reason: String },
    #[error("operation cancelled")]
    Cancelled,
    #[error("permission denied opening {0} (run as root, or add your user to the 'disk' group)")]
    Permission(String),
    #[error("{0} is busy (mounted or in use); unmount it first")]
    Busy(String),
    #[error("external tool `{tool}` failed: {msg}")]
    Tool { tool: String, msg: String },
    #[error("not supported on this platform yet: {0}")]
    Unsupported(&'static str),
    #[error("{0}")]
    NoSmart(&'static str),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn io(path: impl Into<String>, source: io::Error) -> Self {
        let path = path.into();
        match source.raw_os_error() {
            Some(libc::EACCES) | Some(libc::EPERM) => Error::Permission(path),
            Some(libc::EBUSY) => Error::Busy(path),
            _ => Error::Io { path, source },
        }
    }
}
