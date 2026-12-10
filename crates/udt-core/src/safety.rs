//! The guard rails. Every destructive operation must pass through
//! [`check_destructive`] first; front-ends cannot opt out of the system-disk rule.

use std::process::Command;

use crate::device::{Device, Transport};
use crate::{Error, Result};

#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Permit internal (non-USB, non-SD, non-removable) disks.
    pub allow_internal: bool,
    /// Caller will unmount before proceeding (see [`unmount_all`]).
    pub unmount: bool,
}

/// Returns Ok(warnings) if the operation may proceed.
pub fn check_destructive(d: &Device, policy: &Policy) -> Result<Vec<String>> {
    let unsafe_ = |reason: String| {
        Err(Error::Unsafe {
            device: d.path.clone(),
            reason,
        })
    };
    if let Some(why) = &d.system {
        return unsafe_(format!(
            "it is a system disk ({why}); udt never writes to the running OS"
        ));
    }
    if d.read_only {
        return unsafe_("the device is write-protected (check the lock switch on SD cards)".into());
    }
    if d.is_internal() && !policy.allow_internal {
        return unsafe_(format!(
            "it is an internal {:?} disk; pass --allow-internal if you really mean it",
            d.transport
        ));
    }
    if d.is_mounted() && !policy.unmount && d.transport != Transport::File {
        return unsafe_("it has mounted filesystems; pass --unmount or eject them first".into());
    }
    let mut w = Vec::new();
    if d.is_internal() {
        w.push(format!("{} is an INTERNAL disk", d.path));
    }
    if d.is_mounted() {
        w.push("mounted filesystems will be unmounted".into());
    }
    Ok(w)
}

/// Unmount every filesystem on the device and close LUKS mappings.
/// Prefers udisks (works without root for desktop-mounted media).
pub fn unmount_all(d: &Device) -> Result<()> {
    for p in &d.partitions {
        if !p.mountpoints.is_empty() || !p.holders.is_empty() {
            for mp in p.mountpoints.iter().filter(|m| !m.starts_with('[')) {
                let ok = run_ok(
                    "udisksctl",
                    &["unmount", "-b", &p.path, "--no-user-interaction"],
                ) || run_ok("umount", &[mp]);
                if !ok {
                    return Err(Error::Busy(format!("{} ({mp})", p.path)));
                }
            }
            if !p.holders.is_empty() {
                let _ = run_ok(
                    "udisksctl",
                    &["lock", "-b", &p.path, "--no-user-interaction"],
                );
            }
        }
    }
    for mp in d.mountpoints.iter().filter(|m| !m.starts_with('[')) {
        if !(run_ok(
            "udisksctl",
            &["unmount", "-b", &d.path, "--no-user-interaction"],
        ) || run_ok("umount", &[mp]))
        {
            return Err(Error::Busy(d.path.clone()));
        }
    }
    Ok(())
}

fn run_ok(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
