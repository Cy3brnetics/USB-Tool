//! Progress reporting and cancellation shared by every long-running operation.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::{Error, Result};

/// Implemented by front-ends (progress bar, GUI, JSON event stream).
pub trait Progress: Send + Sync {
    /// A new phase begins ("Writing", "Verifying", ...). `total` is in bytes (0 = unknown).
    fn phase(&self, name: &str, total: u64);
    /// Absolute position within the current phase.
    fn position(&self, done: u64);
    /// Free-form note (warnings, findings as they happen).
    fn note(&self, msg: &str);
}

/// Progress sink that discards everything (tests, scripting).
pub struct Silent;
impl Progress for Silent {
    fn phase(&self, _: &str, _: u64) {}
    fn position(&self, _: u64) {}
    fn note(&self, _: &str) {}
}

#[derive(Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst)
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// Context handed to every operation.
pub struct Ctx<'a> {
    pub progress: &'a dyn Progress,
    pub cancel: Cancel,
}

impl<'a> Ctx<'a> {
    pub fn new(progress: &'a dyn Progress, cancel: Cancel) -> Self {
        Self { progress, cancel }
    }
}
