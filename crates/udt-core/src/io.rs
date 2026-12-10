//! Direct block I/O engine.
//!
//! Every benchmark and verification must bypass the OS page cache, otherwise
//! we measure RAM instead of flash and "verify" data that never left memory.
//! `Target` opens a block device (or a plain file, for tests and filesystem
//! mode) with `O_DIRECT` where possible and exposes positioned I/O on
//! sector-aligned buffers.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{FileExt, FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::{Error, Result};

pub const ALIGN: usize = 4096;

/// A heap buffer aligned for O_DIRECT.
pub struct AlignedBuf {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for AlignedBuf {}
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    pub fn new(len: usize) -> Self {
        let len = len.max(ALIGN).next_multiple_of(ALIGN);
        let layout = Layout::from_size_align(len, ALIGN).expect("layout");
        // SAFETY: non-zero size, valid alignment.
        let ptr = unsafe { alloc_zeroed(layout) };
        assert!(!ptr.is_null(), "allocation failed");
        Self { ptr, len }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with the same layout.
        unsafe { dealloc(self.ptr, Layout::from_size_align_unchecked(self.len, ALIGN)) }
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: ptr valid for len bytes for the lifetime of self.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl DerefMut for AlignedBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and we hold &mut self.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    /// Write access. On block devices this also takes an exclusive open
    /// (`O_EXCL`), so the kernel refuses if anything has it mounted.
    Write,
}

pub struct Target {
    file: File,
    path: PathBuf,
    size: u64,
    sector: u32,
    direct: bool,
    block_device: bool,
}

impl Target {
    pub fn open(path: impl AsRef<Path>, access: Access) -> Result<Self> {
        Self::open_opts(path, access, true)
    }

    pub fn open_opts(path: impl AsRef<Path>, access: Access, want_direct: bool) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let p = path.display().to_string();
        let meta = std::fs::metadata(&path).map_err(|e| Error::io(&p, e))?;
        let block_device = meta.file_type().is_block_device();

        let build = |direct: bool| {
            let mut o = OpenOptions::new();
            o.read(true);
            let mut flags = 0;
            if access == Access::Write {
                o.write(true);
                if block_device {
                    flags |= libc::O_EXCL;
                }
            }
            if direct {
                flags |= libc::O_DIRECT;
            }
            o.custom_flags(flags);
            o.open(&path)
        };

        let (file, direct) = match (want_direct, build(want_direct)) {
            (_, Ok(f)) => (f, want_direct),
            // tmpfs and some FUSE filesystems reject O_DIRECT; fall back for files only.
            (true, Err(e)) if e.raw_os_error() == Some(libc::EINVAL) && !block_device => {
                (build(false).map_err(|e| Error::io(&p, e))?, false)
            }
            (_, Err(e)) => return Err(Error::io(&p, e)),
        };

        let mut t = Self {
            file,
            path,
            size: 0,
            sector: 512,
            direct,
            block_device,
        };
        t.size = t.query_size()?;
        t.sector = t.query_sector();
        Ok(t)
    }

    fn query_size(&mut self) -> Result<u64> {
        let p = self.path.display().to_string();
        self.file
            .seek(SeekFrom::End(0))
            .map_err(|e| Error::io(&p, e))
    }

    fn query_sector(&self) -> u32 {
        #[cfg(target_os = "linux")]
        if self.block_device {
            use std::os::fd::AsRawFd;
            let mut ssz: libc::c_int = 0;
            // BLKSSZGET = _IO(0x12, 104)
            let r = unsafe { libc::ioctl(self.file.as_raw_fd(), 0x1268, &mut ssz) };
            if r == 0 && ssz > 0 {
                return ssz as u32;
            }
        }
        512
    }

    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sector(&self) -> u32 {
        self.sector
    }
    pub fn is_direct(&self) -> bool {
        self.direct
    }
    pub fn is_block_device(&self) -> bool {
        self.block_device
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn file(&self) -> &File {
        &self.file
    }

    fn err(&self, e: std::io::Error) -> Error {
        Error::io(self.path.display().to_string(), e)
    }

    /// Read exactly `buf.len()` bytes at `off` (short reads at end-of-device are an error).
    pub fn read_at(&self, buf: &mut [u8], off: u64) -> Result<()> {
        self.file.read_exact_at(buf, off).map_err(|e| self.err(e))
    }

    pub fn write_at(&self, buf: &[u8], off: u64) -> Result<()> {
        self.file.write_all_at(buf, off).map_err(|e| self.err(e))
    }

    /// Raw positioned read returning the OS error untouched (for bad-block mapping).
    pub fn try_read_at(&self, buf: &mut [u8], off: u64) -> std::io::Result<()> {
        self.file.read_exact_at(buf, off)
    }

    pub fn try_write_at(&self, buf: &[u8], off: u64) -> std::io::Result<()> {
        self.file.write_all_at(buf, off)
    }

    pub fn sync(&self) -> Result<()> {
        self.file.sync_all().map_err(|e| self.err(e))?;
        self.drop_caches();
        Ok(())
    }

    /// Ask the kernel to forget cached pages for this target (matters when not O_DIRECT).
    pub fn drop_caches(&self) {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let fd = self.file.as_raw_fd();
            unsafe {
                libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_DONTNEED);
                if self.block_device {
                    // BLKFLSBUF = _IO(0x12, 97)
                    libc::ioctl(fd, 0x1261, 0);
                }
            }
        }
    }

    /// TRIM / discard a byte range. `secure` requests BLKSECDISCARD (not all devices support it).
    pub fn discard(&self, off: u64, len: u64, secure: bool) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            if !self.block_device {
                return Err(Error::Invalid("discard needs a block device".into()));
            }
            let range: [u64; 2] = [off, len];
            // BLKDISCARD = _IO(0x12,119), BLKSECDISCARD = _IO(0x12,125)
            let req = if secure { 0x127d } else { 0x1277 };
            let r = unsafe { libc::ioctl(self.file.as_raw_fd(), req, range.as_ptr()) };
            if r != 0 {
                return Err(self.err(std::io::Error::last_os_error()));
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (off, len, secure);
            Err(Error::Unsupported("discard"))
        }
    }

    /// Ask the kernel to re-read the partition table (after format / flash).
    pub fn reread_partitions(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        if self.block_device {
            use std::os::fd::AsRawFd;
            // BLKRRPART = _IO(0x12, 95)
            let r = unsafe { libc::ioctl(self.file.as_raw_fd(), 0x125f) };
            if r != 0 {
                return Err(self.err(std::io::Error::last_os_error()));
            }
        }
        Ok(())
    }
}

/// Chunk iterator: yields (offset, len) pairs covering [start, end) in `chunk`-sized steps.
pub fn chunks(start: u64, end: u64, chunk: u64) -> impl Iterator<Item = (u64, usize)> {
    let mut off = start;
    std::iter::from_fn(move || {
        if off >= end {
            return None;
        }
        let len = chunk.min(end - off);
        let r = (off, len as usize);
        off += len;
        Some(r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned() {
        let b = AlignedBuf::new(100);
        assert_eq!(b.len(), ALIGN);
        assert_eq!(b.as_ptr() as usize % ALIGN, 0);
    }

    #[test]
    fn chunking() {
        let v: Vec<_> = chunks(0, 10, 4).collect();
        assert_eq!(v, vec![(0, 4), (4, 4), (8, 2)]);
    }
}

/// Minimal positioned-I/O interface the test engines run on. `Target`
/// implements it for real devices; tests implement it to simulate fakes.
pub trait Blk: Sync {
    fn size(&self) -> u64;
    fn sector(&self) -> u32;
    fn label(&self) -> String;
    fn try_read_at(&self, buf: &mut [u8], off: u64) -> std::io::Result<()>;
    fn try_write_at(&self, buf: &[u8], off: u64) -> std::io::Result<()>;
    fn sync(&self) -> Result<()>;

    fn read_at(&self, buf: &mut [u8], off: u64) -> Result<()> {
        self.try_read_at(buf, off)
            .map_err(|e| Error::io(self.label(), e))
    }
    fn write_at(&self, buf: &[u8], off: u64) -> Result<()> {
        self.try_write_at(buf, off)
            .map_err(|e| Error::io(self.label(), e))
    }
}

impl Blk for Target {
    fn size(&self) -> u64 {
        Target::size(self)
    }
    fn sector(&self) -> u32 {
        Target::sector(self)
    }
    fn label(&self) -> String {
        self.path.display().to_string()
    }
    fn try_read_at(&self, buf: &mut [u8], off: u64) -> std::io::Result<()> {
        Target::try_read_at(self, buf, off)
    }
    fn try_write_at(&self, buf: &[u8], off: u64) -> std::io::Result<()> {
        Target::try_write_at(self, buf, off)
    }
    fn sync(&self) -> Result<()> {
        Target::sync(self)
    }
}

/// In-memory simulated flash drive for tests: claims `claimed` bytes but
/// only stores `real`; addresses wrap modulo `real` (the common counterfeit
/// firmware trick) or, with `drop_beyond`, writes past `real` vanish.
#[cfg(any(test, feature = "simulate"))]
pub struct SimDrive {
    pub claimed: u64,
    pub real: u64,
    pub drop_beyond: bool,
    data: std::sync::Mutex<Vec<u8>>,
}

#[cfg(any(test, feature = "simulate"))]
impl SimDrive {
    pub fn new(claimed: u64, real: u64, drop_beyond: bool) -> Self {
        Self {
            claimed,
            real,
            drop_beyond,
            data: std::sync::Mutex::new(vec![0; real as usize]),
        }
    }
}

#[cfg(any(test, feature = "simulate"))]
impl Blk for SimDrive {
    fn size(&self) -> u64 {
        self.claimed
    }
    fn sector(&self) -> u32 {
        512
    }
    fn label(&self) -> String {
        "sim".into()
    }
    fn try_read_at(&self, buf: &mut [u8], off: u64) -> std::io::Result<()> {
        let d = self.data.lock().unwrap();
        for (i, b) in buf.iter_mut().enumerate() {
            let a = off + i as u64;
            *b = if a < self.real {
                d[a as usize]
            } else if self.drop_beyond {
                0
            } else {
                d[(a % self.real) as usize]
            };
        }
        Ok(())
    }
    fn try_write_at(&self, buf: &[u8], off: u64) -> std::io::Result<()> {
        let mut d = self.data.lock().unwrap();
        for (i, b) in buf.iter().enumerate() {
            let a = off + i as u64;
            if a < self.real {
                d[a as usize] = *b;
            } else if !self.drop_beyond {
                d[(a % self.real) as usize] = *b;
            }
        }
        Ok(())
    }
    fn sync(&self) -> Result<()> {
        Ok(())
    }
}
