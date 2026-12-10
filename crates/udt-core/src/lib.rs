//! udt-core: the engine behind udt (USB / SD / flash drive toolkit).
//!
//! Everything a front-end (CLI, TUI, GUI) needs lives here: device discovery,
//! safety policy, a direct-I/O block engine, and the operations themselves.

pub mod device;
pub mod error;
pub mod history;
pub mod io;
pub mod ops;
pub mod pattern;
pub mod progress;
pub mod report;
pub mod safety;
pub mod units;

pub use error::{Error, Result};
