//! File recovery by signature carving (PhotoRec-style).
//!
//! Read-only. The source is read in large aligned chunks and every sector
//! (or every cluster, inside a FAT/exFAT cluster heap) is checked for a known
//! file header. Each hit is validated by walking the format's own structure
//! to its true end: JPEG markers to EOI, PNG chunks to IEND, the ZIP end of
//! central directory, MP4 top-level boxes, the RIFF length, a TIFF IFD walk,
//! and so on. Only contiguous files are recovered (no fragment reassembly).
//! Unreadable chunks are bisected down to sectors, counted, and read as zeros;
//! they never abort the run.
//!
//! Callers must make sure the output directory is not on the source drive
//! ([`check_output_dir`]): writing there would overwrite the very data being
//! recovered.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;
use std::time::Instant;

use serde::{Serialize, Serializer};

use super::scan::Region;
use crate::history;
use crate::io::{AlignedBuf, Blk};
use crate::progress::{Cancel, Ctx};
use crate::{Error, Result};

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
/// Main scan window.
const SCAN_BLOCK: usize = 4 << 20;
/// Cache used by validators and extraction.
const PROBE_BLOCK: usize = 1 << 20;
/// Piece size for searches and copies (leaves room for sector realignment).
const PIECE: usize = 256 << 10;
/// Files whose format cannot tell their length (Matroska with an unknown
/// segment size) end at the next recognised header, or here.
const UNKNOWN_CAP: u64 = 4 * GIB;
/// A JPEG that breaks off after this much data is kept as a partial photo.
const JPEG_PARTIAL_MIN: u64 = 64 * KIB;

/// Structural family: one header check and one validator per family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Jpeg,
    Png,
    Gif,
    Pdf,
    Zip,
    Bmff,
    Riff,
    Tiff,
    Mp3,
    Ebml,
}

const FAMILIES: [Family; 10] = [
    Family::Jpeg,
    Family::Png,
    Family::Gif,
    Family::Pdf,
    Family::Zip,
    Family::Bmff,
    Family::Riff,
    Family::Tiff,
    Family::Mp3,
    Family::Ebml,
];

macro_rules! file_types {
    ($($v:ident = $name:literal, $fam:ident, $max:expr;)*) => {
        /// A recoverable file type. Its name is also the file extension.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum FileType { $($v),* }

        impl FileType {
            pub const ALL: &'static [FileType] = &[$(FileType::$v),*];

            pub fn name(self) -> &'static str {
                match self { $(FileType::$v => $name),* }
            }
            fn family(self) -> Family {
                match self { $(FileType::$v => Family::$fam),* }
            }
            /// Largest file of this type that is recovered by default.
            pub fn default_max(self) -> u64 {
                match self { $(FileType::$v => $max),* }
            }
        }
    };
}

file_types! {
    Jpg = "jpg", Jpeg, 64 * MIB;
    Png = "png", Png, 256 * MIB;
    Gif = "gif", Gif, 64 * MIB;
    Pdf = "pdf", Pdf, 512 * MIB;
    Zip = "zip", Zip, 4 * GIB;
    Docx = "docx", Zip, GIB;
    Xlsx = "xlsx", Zip, GIB;
    Pptx = "pptx", Zip, 2 * GIB;
    Odt = "odt", Zip, GIB;
    Ods = "ods", Zip, GIB;
    Odp = "odp", Zip, 2 * GIB;
    Epub = "epub", Zip, GIB;
    Mp4 = "mp4", Bmff, 64 * GIB;
    Mov = "mov", Bmff, 64 * GIB;
    M4a = "m4a", Bmff, 2 * GIB;
    ThreeGp = "3gp", Bmff, 4 * GIB;
    Heic = "heic", Bmff, 256 * MIB;
    Avif = "avif", Bmff, 256 * MIB;
    Avi = "avi", Riff, 16 * GIB;
    Wav = "wav", Riff, 4 * GIB;
    Cr2 = "cr2", Tiff, 256 * MIB;
    Nef = "nef", Tiff, 256 * MIB;
    Arw = "arw", Tiff, 256 * MIB;
    Dng = "dng", Tiff, 512 * MIB;
    Tif = "tif", Tiff, GIB;
    Mp3 = "mp3", Mp3, GIB;
    Mkv = "mkv", Ebml, 64 * GIB;
    Webm = "webm", Ebml, 64 * GIB;
}

impl fmt::Display for FileType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Serialize for FileType {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

impl FromStr for FileType {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim().to_ascii_lowercase();
        let s = match s.as_str() {
            "jpeg" | "jpe" => "jpg",
            "tiff" => "tif",
            "3gpp" => "3gp",
            "qt" => "mov",
            "matroska" => "mkv",
            "heif" => "heic",
            other => other,
        };
        FileType::ALL
            .iter()
            .copied()
            .find(|t| t.name() == s)
            .ok_or_else(|| Error::Invalid(format!("unknown file type `{s}`")))
    }
}

/// Parse a `--types` list. Besides type names it accepts the groups
/// `raw`, `photo`, `video`, `audio`, `office` and `all`.
pub fn parse_types<S: AsRef<str>>(list: &[S]) -> Result<Vec<FileType>> {
    use FileType::*;
    let mut out = Vec::new();
    for item in list {
        let item = item.as_ref().trim().to_ascii_lowercase();
        if item.is_empty() {
            continue;
        }
        let group: &[FileType] = match item.as_str() {
            "all" => FileType::ALL,
            "raw" => &[Cr2, Nef, Arw, Dng],
            "photo" | "image" => &[Jpg, Png, Gif, Heic, Avif, Tif, Cr2, Nef, Arw, Dng],
            "video" => &[Mp4, Mov, ThreeGp, Avi, Mkv, Webm],
            "audio" => &[Mp3, Wav, M4a],
            "office" | "document" => &[Pdf, Docx, Xlsx, Pptx, Odt, Ods, Odp, Epub],
            _ => {
                out.push(item.parse()?);
                continue;
            }
        };
        out.extend_from_slice(group);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct CarveOptions {
    /// Types to recover; empty means all.
    pub types: Vec<FileType>,
    /// Skip files smaller than this.
    pub min_size: u64,
    /// Upper bound on top of each type's own limit.
    pub max_size: Option<u64>,
    /// Inside a FAT/exFAT cluster heap, only test cluster starts.
    pub use_clusters: bool,
}

impl Default for CarveOptions {
    fn default() -> Self {
        Self {
            types: Vec::new(),
            min_size: 0,
            max_size: None,
            use_clusters: true,
        }
    }
}

impl CarveOptions {
    fn wants(&self, t: FileType) -> bool {
        self.types.is_empty() || self.types.contains(&t)
    }
    fn max_for(&self, t: FileType) -> u64 {
        t.default_max().min(self.max_size.unwrap_or(u64::MAX))
    }
    /// Search limit for a family: the largest limit among its wanted types (0 = family off).
    fn family_max(&self, f: Family) -> u64 {
        FileType::ALL
            .iter()
            .filter(|t| t.family() == f && self.wants(**t))
            .map(|t| self.max_for(*t))
            .max()
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CarvedFile {
    /// Byte offset of the file on the source.
    pub offset: u64,
    pub len: u64,
    #[serde(rename = "type")]
    pub kind: FileType,
    pub path: String,
    /// False when the end could not be confirmed (partial JPEG, Matroska with
    /// unknown size): the file is cut at the next header or a size cap.
    pub complete: bool,
    /// Bytes inside the file that could not be read (stored as zeros).
    pub unreadable_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TypeStats {
    pub files: u64,
    pub bytes: u64,
}

/// A FAT/exFAT filesystem found on the source, used to step by cluster.
#[derive(Debug, Clone, Serialize)]
pub struct FsInfo {
    pub kind: String,
    /// Offset of the boot sector.
    pub start: u64,
    /// Offset of the first cluster.
    pub heap_start: u64,
    pub end: u64,
    pub cluster: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CarveReport {
    pub target: String,
    pub size: u64,
    pub output_dir: String,
    /// Scan step outside cluster heaps (the sector size).
    pub sector: u64,
    pub filesystems: Vec<FsInfo>,
    pub files_recovered: u64,
    pub bytes_recovered: u64,
    pub types: BTreeMap<String, TypeStats>,
    pub unreadable_bytes: u64,
    pub unreadable: Vec<Region>,
    /// Header matches that failed structural validation (junk, truncated files).
    pub rejected: u64,
    /// Valid files left out by the type or size filters.
    pub skipped: u64,
    pub cancelled: bool,
    pub seconds: f64,
    pub files: Vec<CarvedFile>,
}

/// Carve `t` into `out_dir/<type>/<offset-hex>.<ext>`.
///
/// Never writes to `t`. On cancellation the files recovered so far are kept
/// and the report has `cancelled: true`. The caller must have checked that
/// `out_dir` is not on the source ([`check_output_dir`]).
pub fn carve(t: &dyn Blk, out_dir: &Path, opts: &CarveOptions, ctx: &Ctx) -> Result<CarveReport> {
    let t0 = Instant::now();
    let size = t.size();
    let ss = (t.sector() as u64).max(512);
    let bad = RefCell::new(BTreeSet::new());
    let mut scan = Reader::new(t, SCAN_BLOCK, &bad, &ctx.cancel);
    let mut probe = Reader::new(t, PROBE_BLOCK, &bad, &ctx.cancel);

    let filesystems = if opts.use_clusters {
        detect_filesystems(&mut probe)
    } else {
        Vec::new()
    };
    let grid = Grid::new(ss, &filesystems);
    let fams: Vec<(Family, u64)> = FAMILIES
        .iter()
        .map(|f| (*f, opts.family_max(*f)))
        .filter(|(_, m)| *m > 0)
        .collect();

    history::ensure_dir(out_dir)?;
    let mut rep = CarveReport {
        target: t.label(),
        size,
        output_dir: out_dir.display().to_string(),
        sector: ss,
        filesystems,
        files_recovered: 0,
        bytes_recovered: 0,
        types: BTreeMap::new(),
        unreadable_bytes: 0,
        unreadable: Vec::new(),
        rejected: 0,
        skipped: 0,
        cancelled: false,
        seconds: 0.0,
        files: Vec::new(),
    };
    let mut dirs = BTreeSet::new();
    let mut reported_bad = 0;
    let mut reported_pos = 0;

    ctx.progress.phase("Carving", size);
    let mut pos = grid.next(0);
    while pos < size {
        if ctx.cancel.is_cancelled() {
            rep.cancelled = true;
            break;
        }
        if pos >= reported_pos + MIB || pos < reported_pos {
            ctx.progress.position(pos);
            reported_pos = pos;
        }
        let mut next = pos + 1;
        let hit = sniff(scan.slice(pos, ss as usize))
            .and_then(|f| fams.iter().find(|x| x.0 == f).copied());
        if let Some((fam, fmax)) = hit {
            let end = size.min(pos.saturating_add(fmax));
            match validate(fam, &mut probe, pos, end) {
                _ if ctx.cancel.is_cancelled() => {
                    rep.cancelled = true;
                    break;
                }
                None => rep.rejected += 1,
                Some(h) => {
                    // A validated file has no other files inside it; skip
                    // past it. TIFF lengths are estimates, so keep looking.
                    if fam != Family::Tiff {
                        next = pos + h.len;
                    }
                    if !opts.wants(h.kind) || h.len < opts.min_size || h.len > opts.max_for(h.kind)
                    {
                        rep.skipped += 1;
                    } else if let Some(f) = extract(&mut probe, out_dir, pos, &h, &mut dirs)? {
                        let s = rep.types.entry(h.kind.name().to_string()).or_default();
                        s.files += 1;
                        s.bytes += f.len;
                        rep.files_recovered += 1;
                        rep.bytes_recovered += f.len;
                        rep.files.push(f);
                    } else {
                        rep.cancelled = true;
                        break;
                    }
                }
            }
        }
        let nb = bad.borrow().len();
        if nb != reported_bad {
            ctx.progress.note(&format!(
                "unreadable sectors near offset {pos:#x} ({} so far)",
                nb
            ));
            reported_bad = nb;
        }
        pos = grid.next(next);
    }
    ctx.progress.position(pos.min(size));

    let bad = bad.into_inner();
    for &s in &bad {
        let len = ss.min(size - s);
        match rep.unreadable.last_mut() {
            Some(r) if r.start + r.len == s => r.len += len,
            _ => rep.unreadable.push(Region { start: s, len }),
        }
    }
    rep.unreadable_bytes = rep.unreadable.iter().map(|r| r.len).sum();
    rep.seconds = t0.elapsed().as_secs_f64();
    Ok(rep)
}

/// Copy a validated file out. Returns None if cancelled mid-copy (the partial
/// output is removed).
fn extract(
    r: &mut Reader,
    out_dir: &Path,
    off: u64,
    h: &Hit,
    dirs: &mut BTreeSet<FileType>,
) -> Result<Option<CarvedFile>> {
    let dir = out_dir.join(h.kind.name());
    if dirs.insert(h.kind) {
        history::ensure_dir(&dir)?;
    }
    let path = dir.join(format!("{off:012x}.{}", h.kind.name()));
    let io_err = |e| Error::io(path.display().to_string(), e);
    let mut f =
        std::io::BufWriter::with_capacity(PIECE, std::fs::File::create(&path).map_err(io_err)?);
    let stop = off + h.len;
    let mut q = off;
    while q < stop {
        if r.cancel.is_cancelled() {
            drop(f);
            let _ = std::fs::remove_file(&path);
            return Ok(None);
        }
        let s = r.slice(q, PIECE.min((stop - q) as usize));
        if s.is_empty() {
            break;
        }
        f.write_all(s).map_err(io_err)?;
        q += s.len() as u64;
    }
    f.flush().map_err(io_err)?;
    drop(f);
    history::give_to_user(&path);
    let ss = r.ss;
    let unreadable = r
        .bad
        .borrow()
        .range(off / ss * ss..stop)
        .map(|&s| (s + ss).min(stop) - s.max(off))
        .sum();
    Ok(Some(CarvedFile {
        offset: off,
        len: h.len,
        kind: h.kind,
        path: path.display().to_string(),
        complete: h.complete,
        unreadable_bytes: unreadable,
    }))
}

// ---------------------------------------------------------------------------
// Reading

/// Sector-aligned read cache over the source. Unreadable sectors are found by
/// bisection, remembered in `bad` (shared between readers, so each is tried
/// once) and returned as zeros.
struct Reader<'a> {
    t: &'a dyn Blk,
    size: u64,
    ss: u64,
    buf: AlignedBuf,
    start: u64,
    len: usize,
    bad: &'a RefCell<BTreeSet<u64>>,
    cancel: &'a Cancel,
}

impl<'a> Reader<'a> {
    fn new(
        t: &'a dyn Blk,
        block: usize,
        bad: &'a RefCell<BTreeSet<u64>>,
        cancel: &'a Cancel,
    ) -> Self {
        Self {
            t,
            size: t.size(),
            ss: (t.sector() as u64).max(512),
            buf: AlignedBuf::new(block),
            start: 0,
            len: 0,
            bad,
            cancel,
        }
    }

    fn load(&mut self, off: u64) {
        let start = off / self.ss * self.ss;
        let len = (self.buf.len() as u64).min(self.size - start) as usize;
        self.len = 0;
        self.read_range(start, 0, len);
        self.start = start;
        self.len = len;
    }

    fn read_range(&mut self, abs: u64, bo: usize, len: usize) {
        let end = abs + len as u64;
        let known_bad = self.bad.borrow().range(abs..end).next().is_some();
        let t = self.t;
        if !known_bad && t.try_read_at(&mut self.buf[bo..bo + len], abs).is_ok() {
            return;
        }
        if len as u64 <= self.ss {
            self.buf[bo..bo + len].fill(0);
            self.bad.borrow_mut().insert(abs);
            return;
        }
        let half = ((len as u64 / self.ss / 2).max(1) * self.ss) as usize;
        self.read_range(abs, bo, half);
        self.read_range(abs + half as u64, bo + half, len - half);
    }

    /// Bytes [off, off+n), shorter only at the end of the source.
    /// `n` must not exceed the block size minus one sector.
    fn slice(&mut self, off: u64, n: usize) -> &[u8] {
        let n = n.min(self.size.saturating_sub(off) as usize);
        if n == 0 {
            return &[];
        }
        debug_assert!(n as u64 <= self.buf.len() as u64 - self.ss);
        if off < self.start || off + n as u64 > self.start + self.len as u64 {
            self.load(off);
        }
        let s = (off - self.start) as usize;
        &self.buf[s..s + n]
    }

    fn bytes<const N: usize>(&mut self, off: u64) -> Option<[u8; N]> {
        self.slice(off, N).try_into().ok()
    }
    fn u8(&mut self, off: u64) -> Option<u8> {
        self.slice(off, 1).first().copied()
    }
    fn be16(&mut self, off: u64) -> Option<u16> {
        self.bytes(off).map(u16::from_be_bytes)
    }
    fn be32(&mut self, off: u64) -> Option<u32> {
        self.bytes(off).map(u32::from_be_bytes)
    }
    fn be64(&mut self, off: u64) -> Option<u64> {
        self.bytes(off).map(u64::from_be_bytes)
    }

    /// First occurrence of `needle` starting in [from, end - len].
    fn find(&mut self, from: u64, end: u64, needle: &[u8]) -> Option<u64> {
        let k = needle.len() as u64;
        let mut p = from;
        while p + k <= end {
            if self.cancel.is_cancelled() {
                return None;
            }
            let n = (PIECE as u64).min(end - p) as usize;
            let s = self.slice(p, n);
            if (s.len() as u64) < k {
                return None;
            }
            if let Some(i) = memmem(s, needle) {
                return Some(p + i as u64);
            }
            p += s.len() as u64 - (k - 1);
        }
        None
    }

    fn crc32(&mut self, off: u64, n: u64) -> Option<u32> {
        let mut h = crc32fast::Hasher::new();
        let mut q = off;
        while q < off + n {
            let s = self.slice(q, PIECE.min((off + n - q) as usize));
            if s.is_empty() {
                return None;
            }
            h.update(s);
            q += s.len() as u64;
        }
        Some(h.finalize())
    }
}

fn memmem(h: &[u8], n: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + n.len() <= h.len() {
        let j = h[i..=h.len() - n.len()].iter().position(|&b| b == n[0])?;
        i += j;
        if &h[i..i + n.len()] == n {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn le16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn le32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn le64(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn be32(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Scan grid (sector step, or cluster step inside FAT/exFAT heaps)

struct Grid {
    ss: u64,
    /// (heap start, heap end, cluster size)
    heaps: Vec<(u64, u64, u64)>,
}

impl Grid {
    fn new(ss: u64, fs: &[FsInfo]) -> Self {
        let mut heaps: Vec<_> = fs
            .iter()
            .filter(|f| f.cluster > ss && f.cluster % ss == 0 && f.heap_start % ss == 0)
            .map(|f| (f.heap_start, f.end, f.cluster))
            .collect();
        heaps.sort();
        Self { ss, heaps }
    }

    /// First candidate offset at or after `p`.
    fn next(&self, p: u64) -> u64 {
        let q = p.next_multiple_of(self.ss);
        for &(s, e, c) in &self.heaps {
            if q >= s && q < e {
                let r = s + (q - s).div_ceil(c) * c;
                return if r < e {
                    r
                } else {
                    e.next_multiple_of(self.ss)
                };
            }
        }
        q
    }
}

fn detect_filesystems(r: &mut Reader) -> Vec<FsInfo> {
    let mut out = Vec::new();
    let size = r.size;
    let lba = r.ss;
    let Some(s0) = r.bytes::<512>(0) else {
        return out;
    };
    if let Some(f) = fat_info(&s0, 0, size) {
        out.push(f);
        return out;
    }
    if s0[510..512] != [0x55, 0xAA] {
        return out;
    }
    let mut parts = Vec::new();
    if (0..4).any(|i| s0[446 + 16 * i + 4] == 0xEE) {
        if let Some(g) = r.bytes::<92>(lba)
            && &g[..8] == b"EFI PART"
        {
            let table = le64(&g, 72).saturating_mul(lba);
            let esz = le32(&g, 84) as u64;
            if esz >= 128 {
                for i in 0..(le32(&g, 80) as u64).min(128) {
                    let Some(e) = r.bytes::<48>(table + i * esz) else {
                        break;
                    };
                    let (first, last) = (le64(&e, 32), le64(&e, 40));
                    if first != 0 && last >= first {
                        parts.push((first * lba, (last + 1) * lba));
                    }
                }
            }
        }
    } else {
        for i in 0..4 {
            let e = &s0[446 + 16 * i..446 + 16 * (i + 1)];
            let (start, count) = (le32(e, 8) as u64 * lba, le32(e, 12) as u64 * lba);
            if e[4] != 0 && !matches!(e[4], 0x05 | 0x0F | 0x85) && count > 0 {
                parts.push((start, start + count));
            }
        }
    }
    for (s, e) in parts {
        if s < size
            && let Some(bs) = r.bytes::<512>(s)
            && let Some(f) = fat_info(&bs, s, e.min(size))
        {
            out.push(f);
        }
    }
    out
}

fn fat_info(bs: &[u8; 512], start: u64, end: u64) -> Option<FsInfo> {
    if bs[510..512] != [0x55, 0xAA] {
        return None;
    }
    if &bs[3..11] == b"EXFAT   " {
        let (bshift, cshift) = (bs[108] as u32, bs[109] as u32);
        if !(9..=12).contains(&bshift) || bshift + cshift > 25 {
            return None;
        }
        let bps = 1u64 << bshift;
        let cluster = bps << cshift;
        let heap = start + le32(bs, 88) as u64 * bps;
        let fend = (heap + le32(bs, 92) as u64 * cluster).min(end);
        return (heap < fend).then(|| FsInfo {
            kind: "exfat".into(),
            start,
            heap_start: heap,
            end: fend,
            cluster,
        });
    }
    if !matches!(bs[0], 0xEB | 0xE9) {
        return None;
    }
    let bps = le16(bs, 11) as u64;
    let spc = bs[13] as u64;
    let reserved = le16(bs, 14) as u64;
    let nfats = bs[16] as u64;
    if !matches!(bps, 512 | 1024 | 2048 | 4096)
        || spc == 0
        || !spc.is_power_of_two()
        || reserved == 0
        || !(1..=2).contains(&nfats)
    {
        return None;
    }
    let root = le16(bs, 17) as u64;
    let fat16 = le16(bs, 22) as u64;
    let fatsz = if fat16 != 0 {
        fat16
    } else {
        le32(bs, 36) as u64
    };
    let tot = match le16(bs, 19) {
        0 => le32(bs, 32) as u64,
        n => n as u64,
    };
    if fatsz == 0 || tot == 0 {
        return None;
    }
    let heap = start + (reserved + nfats * fatsz) * bps + (root * 32).div_ceil(bps) * bps;
    let fend = (start + tot * bps).min(end);
    (heap < fend).then(|| FsInfo {
        kind: if fat16 == 0 { "fat32" } else { "fat" }.into(),
        start,
        heap_start: heap,
        end: fend,
        cluster: spc * bps,
    })
}

// ---------------------------------------------------------------------------
// Header detection

/// Cheap check of the first bytes of a sector.
fn sniff(s: &[u8]) -> Option<Family> {
    if s.len() < 16 {
        return None;
    }
    let b32 = |i| be32(s, i);
    let brand_ok = s[8..12]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b' ');
    match s {
        [
            0xFF,
            0xD8,
            0xFF,
            0xC0..=0xC2 | 0xC4 | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE,
            ..,
        ] => Some(Family::Jpeg),
        [
            0x89,
            b'P',
            b'N',
            b'G',
            0x0D,
            0x0A,
            0x1A,
            0x0A,
            0,
            0,
            0,
            13,
            b'I',
            b'H',
            b'D',
            b'R',
            ..,
        ] => Some(Family::Png),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some(Family::Gif),
        [b'%', b'P', b'D', b'F', b'-', b'1' | b'2', b'.', d, ..] if d.is_ascii_digit() => {
            Some(Family::Pdf)
        }
        [b'P', b'K', 3, 4, v, 0, _, _, m, 0, ..]
            if (10..=63).contains(v) && matches!(m, 0 | 8 | 9 | 12 | 14 | 93 | 95 | 98 | 99) =>
        {
            Some(Family::Zip)
        }
        _ if &s[4..8] == b"ftyp" && (16..=512).contains(&b32(0)) && b32(0) % 4 == 0 && brand_ok => {
            Some(Family::Bmff)
        }
        _ if b32(0) == 8 && &s[4..8] == b"wide" && &s[12..16] == b"mdat" => Some(Family::Bmff),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'A',
            b'V',
            b'I',
            b' ',
            ..,
        ]
        | [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'A',
            b'V',
            b'E',
            ..,
        ] => Some(Family::Riff),
        [b'I', b'I', 42, 0, ..] if (8..64 * MIB as u32).contains(&le32(s, 4)) => Some(Family::Tiff),
        [b'M', b'M', 0, 42, ..] if (8..64 * MIB as u32).contains(&b32(4)) => Some(Family::Tiff),
        [b'I', b'D', b'3', 2..=4, v, _, a, b, c, d, ..]
            if *v != 0xFF && (a | b | c | d) & 0x80 == 0 =>
        {
            Some(Family::Mp3)
        }
        [0x1A, 0x45, 0xDF, 0xA3, ..] => Some(Family::Ebml),
        _ => None,
    }
}

/// First sector in [from, end) that starts with a recognised header (or `end`).
fn next_header(r: &mut Reader, from: u64, end: u64) -> u64 {
    let ss = r.ss;
    let mut p = from.next_multiple_of(ss);
    while p < end {
        if r.cancel.is_cancelled() {
            return end;
        }
        let s = r.slice(p, ss as usize);
        if s.is_empty() {
            break;
        }
        if sniff(s).is_some() {
            return p;
        }
        p += ss;
    }
    end
}

// ---------------------------------------------------------------------------
// Validators: given a header at `off`, find where the file ends (never past `end`).

struct Hit {
    len: u64,
    kind: FileType,
    complete: bool,
}

impl Hit {
    fn new(len: u64, kind: FileType) -> Option<Self> {
        Some(Self {
            len,
            kind,
            complete: true,
        })
    }
}

fn validate(fam: Family, r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    match fam {
        Family::Jpeg => jpeg(r, off, end),
        Family::Png => png(r, off, end),
        Family::Gif => gif(r, off, end),
        Family::Pdf => pdf(r, off, end),
        Family::Zip => zip(r, off, end),
        Family::Bmff => bmff(r, off, end),
        Family::Riff => riff(r, off, end),
        Family::Tiff => tiff(r, off, end),
        Family::Mp3 => mp3(r, off, end),
        Family::Ebml => ebml(r, off, end),
    }
}

fn jpeg(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    let (e, complete) = jpeg_walk(r, off, end, 0)?;
    Some(Hit {
        len: e - off,
        kind: FileType::Jpg,
        complete,
    })
}

/// Walk JPEG segments from SOI to EOI. EXIF thumbnails live inside APP1 and
/// are skipped by segment length, so their EOI never ends the outer image.
/// MPF (multi-picture) images append further JPEGs after EOI; those are
/// included. Returns (end offset, complete).
fn jpeg_walk(r: &mut Reader, start: u64, end: u64, depth: u32) -> Option<(u64, bool)> {
    let mut p = start + 2;
    let (mut sof, mut sos, mut mpf, mut after_scan) = (false, false, false, false);
    let broken =
        |at: u64, sos: bool| (sos && at - start >= JPEG_PARTIAL_MIN).then_some((at, false));
    loop {
        if p + 2 > end || r.u8(p)? != 0xFF {
            return broken(p.min(end), sos);
        }
        let mut m = r.u8(p + 1)?;
        while m == 0xFF {
            p += 1;
            if p + 2 > end {
                return broken(end, sos);
            }
            m = r.u8(p + 1)?;
        }
        let seg = p;
        p += 2;
        // After scan data only these markers may follow; anything else means
        // we ran into foreign data (the file was cut or fragmented).
        if after_scan && !matches!(m, 0xD9 | 0xDA | 0xC4 | 0xDB | 0xDC | 0xDD | 0xFE) {
            return broken(seg, sos);
        }
        after_scan = false;
        match m {
            0xD9 => {
                if !(sof && sos) {
                    return None;
                }
                let mut e = p;
                if mpf
                    && depth < 4
                    && r.bytes::<3>(e) == Some([0xFF, 0xD8, 0xFF])
                    && let Some((e2, true)) = jpeg_walk(r, e, end, depth + 1)
                {
                    e = e2;
                }
                return Some((e, true));
            }
            0xD0..=0xD7 | 0x01 => {}
            0x00 | 0xD8 => return broken(seg, sos),
            _ => {
                let len = r.be16(p)? as u64;
                if len < 2 {
                    return broken(seg, sos);
                }
                if m == 0xE2 && r.bytes::<4>(p + 2) == Some(*b"MPF\0") {
                    mpf = true;
                }
                if (0xC0..=0xCF).contains(&m) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
                    let h: [u8; 6] = r.bytes(p + 2)?;
                    if !matches!(h[0], 8 | 12 | 16) || !(1..=4).contains(&h[5]) || len < 8 {
                        return broken(seg, sos);
                    }
                    sof = true;
                }
                p += len;
                if m == 0xDA {
                    if !sof {
                        return None;
                    }
                    sos = true;
                    match jpeg_entropy(r, p, end) {
                        Ok(q) => {
                            p = q;
                            after_scan = true;
                        }
                        Err(q) => return broken(q, true),
                    }
                }
            }
        }
    }
}

/// Skip entropy-coded data: returns the offset of the next real marker, or
/// Err(break offset) at the limit or at an all-zero sector (erased flash,
/// i.e. the photo is truncated there). Sectors we failed to read are zeros
/// too but don't count as a break.
fn jpeg_entropy(r: &mut Reader, mut p: u64, end: u64) -> std::result::Result<u64, u64> {
    let ss = r.ss;
    let bad = r.bad;
    loop {
        if p + 2 > end || r.cancel.is_cancelled() {
            return Err(p.min(end));
        }
        let base = p;
        let s = r.slice(p, PIECE.min((end - p) as usize));
        let len = s.len();
        if len < 2 {
            return Err(p);
        }
        let mut lim = len;
        let mut b = ((ss - base % ss) % ss) as usize;
        while b + 8 <= len {
            if s[b..b + 8] == [0; 8] && !bad.borrow().contains(&(base + b as u64)) {
                lim = b;
                break;
            }
            b += ss as usize;
        }
        let mut i = 0;
        let mut resume = None;
        while let Some(j) = s[i..lim].iter().position(|&x| x == 0xFF) {
            let k = i + j;
            if k + 1 >= len {
                resume = Some(base + k as u64);
                break;
            }
            match s[k + 1] {
                0x00 | 0xD0..=0xD7 | 0xFF => i = k + 1,
                _ => return Ok(base + k as u64),
            }
        }
        if let Some(q) = resume {
            if q == base {
                return Err(q);
            }
            p = q;
        } else if lim < len {
            return Err(base + lim as u64);
        } else {
            p = base + len as u64;
        }
    }
}

fn png(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    let mut p = off + 8;
    let mut first = true;
    loop {
        if p + 12 > end {
            return None;
        }
        let len = r.be32(p)? as u64;
        let typ: [u8; 4] = r.bytes(p + 4)?;
        if len > 0x7FFF_FFFF || !typ.iter().all(u8::is_ascii_alphabetic) || p + 12 + len > end {
            return None;
        }
        if first && (&typ != b"IHDR" || len != 13) {
            return None;
        }
        first = false;
        if r.crc32(p + 4, len + 4)? != r.be32(p + 8 + len)? {
            return None;
        }
        p += 12 + len;
        if &typ == b"IEND" {
            return Hit::new(p - off, FileType::Png);
        }
    }
}

fn gif(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    let skip_blocks = |r: &mut Reader, mut p: u64| -> Option<u64> {
        loop {
            let n = r.u8(p)? as u64;
            p += 1 + n;
            if n == 0 {
                return Some(p);
            }
            if p > end {
                return None;
            }
        }
    };
    let lsd: [u8; 7] = r.bytes(off + 6)?;
    if le16(&lsd, 0) == 0 || le16(&lsd, 2) == 0 {
        return None;
    }
    let mut p = off + 13;
    if lsd[4] & 0x80 != 0 {
        p += 3 << ((lsd[4] & 7) + 1);
    }
    let mut images = 0;
    loop {
        if p >= end {
            return None;
        }
        match r.u8(p)? {
            0x3B => return (images > 0).then(|| Hit::new(p + 1 - off, FileType::Gif))?,
            0x21 => p = skip_blocks(r, p + 2)?,
            0x2C => {
                let d: [u8; 10] = r.bytes(p)?;
                p += 10;
                if d[9] & 0x80 != 0 {
                    p += 3 << ((d[9] & 7) + 1);
                }
                if !(2..=12).contains(&r.u8(p)?) {
                    return None;
                }
                p = skip_blocks(r, p + 1)?;
                images += 1;
            }
            _ => return None,
        }
    }
}

/// PDFs end at `%%EOF`, but linearized files and incremental updates have
/// several; keep going while what follows an `%%EOF` looks like more PDF.
fn pdf(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    let mut p = off + 8;
    let mut last = None;
    while let Some(e) = r.find(p, end, b"%%EOF") {
        let mut q = e + 5;
        for _ in 0..2 {
            match r.u8(q) {
                Some(b'\r' | b'\n') if q < end => q += 1,
                _ => break,
            }
        }
        p = q;
        if r.find(e.saturating_sub(1024).max(off), e, b"startxref")
            .is_none()
        {
            continue;
        }
        last = Some(q);
        let peek = r.slice(q, 64).to_vec();
        if !pdf_continues(&peek) {
            break;
        }
    }
    Hit::new(last? - off, FileType::Pdf)
}

fn pdf_continues(s: &[u8]) -> bool {
    let t = s.trim_ascii_start();
    if t.starts_with(b"xref") || t.starts_with(b"trailer") || t.starts_with(b"startxref") {
        return true;
    }
    let mut w = t
        .split(|c| c.is_ascii_whitespace())
        .filter(|w| !w.is_empty());
    let num = |x: Option<&[u8]>| x.is_some_and(|x| x.iter().all(u8::is_ascii_digit));
    num(w.next()) && num(w.next()) && w.next().is_some_and(|x| x.starts_with(b"obj"))
}

fn zip(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    let lfh: [u8; 30] = r.bytes(off)?;
    let nlen = le16(&lfh, 26);
    if nlen == 0 || nlen > 1024 {
        return None;
    }
    let mut p = off + 30;
    while let Some(e) = r.find(p, end, b"PK\x05\x06") {
        p = e + 1;
        let Some(d) = r.bytes::<22>(e) else { break };
        if le16(&d, 4) != le16(&d, 6) || le16(&d, 8) != le16(&d, 10) {
            continue;
        }
        let (cd_size, cd_off) = (le32(&d, 12) as u64, le32(&d, 16) as u64);
        let (cd, cd_size, entries) =
            if cd_off == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF || le16(&d, 10) == 0xFFFF {
                // ZIP64: the locator sits right before the EOCD.
                if e < off + 20 {
                    continue;
                }
                let Some(loc) = r.bytes::<20>(e - 20) else {
                    continue;
                };
                if &loc[..4] != b"PK\x06\x07" {
                    continue;
                }
                let z = off.saturating_add(le64(&loc, 8));
                let Some(rec) = r.bytes::<56>(z) else {
                    continue;
                };
                let (size, at) = (le64(&rec, 40), le64(&rec, 48));
                if &rec[..4] != b"PK\x06\x06" || off.saturating_add(at).saturating_add(size) != z {
                    continue;
                }
                (off + at, size, le64(&rec, 32))
            } else {
                if off + cd_off + cd_size != e {
                    continue;
                }
                (off + cd_off, cd_size, le16(&d, 10) as u64)
            };
        if entries == 0 || r.bytes::<4>(cd) != Some(*b"PK\x01\x02") {
            continue;
        }
        let stop = e + 22 + le16(&d, 20) as u64;
        if stop > end {
            return None;
        }
        let kind = zip_kind(r, off, cd, cd_size, entries);
        return Hit::new(stop - off, kind);
    }
    None
}

/// Office Open XML, OpenDocument and EPUB are ZIPs; tell them apart by content.
fn zip_kind(r: &mut Reader, off: u64, cd: u64, cd_size: u64, entries: u64) -> FileType {
    use FileType::*;
    if let Some(h) = r.bytes::<30>(off) {
        let (nlen, elen, csize) = (le16(&h, 26) as u64, le16(&h, 28) as u64, le32(&h, 18));
        if nlen == 8 && r.bytes::<8>(off + 30) == Some(*b"mimetype") && csize <= 128 {
            let mt = r.slice(off + 30 + nlen + elen, csize as usize).to_vec();
            match &mt[..] {
                b"application/epub+zip" => return Epub,
                b"application/vnd.oasis.opendocument.text" => return Odt,
                b"application/vnd.oasis.opendocument.spreadsheet" => return Ods,
                b"application/vnd.oasis.opendocument.presentation" => return Odp,
                _ => {}
            }
        }
    }
    let mut p = cd;
    for _ in 0..entries.min(4096) {
        let Some(h) = r.bytes::<46>(p) else { break };
        if &h[..4] != b"PK\x01\x02" {
            break;
        }
        let (nlen, elen, clen) = (
            le16(&h, 28) as u64,
            le16(&h, 30) as u64,
            le16(&h, 32) as u64,
        );
        let name = r.slice(p + 46, nlen.min(64) as usize);
        for (prefix, t) in [(&b"word/"[..], Docx), (b"xl/", Xlsx), (b"ppt/", Pptx)] {
            if name.starts_with(prefix) {
                return t;
            }
        }
        p += 46 + nlen + elen + clen;
        if p >= cd + cd_size {
            break;
        }
    }
    Zip
}

/// Top-level ISO-BMFF / QuickTime box types.
const BMFF_TOP: [&[u8; 4]; 19] = [
    b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"pnot", b"udta", b"meta",
    b"moof", b"mfra", b"sidx", b"styp", b"pdin", b"prft", b"emsg", b"ssix", b"junk",
];

/// MP4 / MOV / HEIC: walk top-level boxes until something that isn't one.
fn bmff(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    use FileType::*;
    let mut p = off;
    let (mut moov, mut mdat, mut meta) = (false, false, false);
    let mut brand = *b"    ";
    while p + 8 <= end {
        let h: [u8; 8] = r.bytes(p)?;
        let typ: &[u8; 4] = h[4..8].try_into().unwrap();
        if !BMFF_TOP.contains(&typ) {
            break;
        }
        let mut sz = be32(&h, 0) as u64;
        let mut hdr = 8;
        if sz == 1 {
            sz = r.be64(p + 8)?;
            hdr = 16;
        }
        // Size 0 ("runs to end of file") means we can't know the length.
        if sz < hdr || p.checked_add(sz)? > end {
            return None;
        }
        if p == off {
            match typ {
                b"ftyp" => brand = r.bytes(p + 8)?,
                b"wide" => {}
                _ => return None,
            }
        }
        match typ {
            b"moov" => moov = true,
            b"mdat" => mdat = true,
            b"meta" => meta = true,
            _ => {}
        }
        p += sz;
    }
    let kind = match &brand {
        b"qt  " | b"    " => Mov,
        b"M4A " | b"M4B " | b"M4P " => M4a,
        b"heic" | b"heix" | b"heim" | b"heis" | b"hevc" | b"hevx" | b"mif1" | b"msf1" => Heic,
        b"avif" | b"avis" => Avif,
        [b'3', b'g', ..] => ThreeGp,
        _ => Mp4,
    };
    let still = matches!(kind, Heic | Avif);
    (mdat && (moov || (still && meta))).then(|| Hit::new(p - off, kind))?
}

/// AVI / WAV: the RIFF length, cross-checked by walking the sub-chunks.
/// OpenDML AVIs over 1 GiB continue in `RIFF AVIX` chunks.
fn riff(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    let h: [u8; 12] = r.bytes(off)?;
    let avi = &h[8..12] == b"AVI ";
    let mut len = le32(&h, 4) as u64 + 8;
    let body_end = off + len;
    if len < 24 || body_end > end {
        return None;
    }
    let mut c = off + 12;
    let (mut first, mut fmt) = (None, false);
    for _ in 0..10_000 {
        if c + 8 > body_end {
            break;
        }
        let ch: [u8; 8] = r.bytes(c)?;
        if !ch[..4].iter().all(|b| (0x20..0x7F).contains(b)) {
            return None;
        }
        first.get_or_insert([ch[0], ch[1], ch[2], ch[3]]);
        fmt |= &ch[..4] == b"fmt ";
        let csz = le32(&ch, 4) as u64;
        c += 8 + csz + (csz & 1);
    }
    if c != body_end && c != body_end + 1 {
        return None;
    }
    if avi && first != Some(*b"LIST") || !avi && !fmt {
        return None;
    }
    let mut complete = true;
    if avi {
        while let Some(x) = r.bytes::<12>(off + len) {
            if &x[..4] != b"RIFF" || &x[8..12] != b"AVIX" {
                break;
            }
            let l = le32(&x, 4) as u64 + 8;
            if off + len + l > end {
                complete = false;
                break;
            }
            len += l;
        }
    }
    let kind = if avi { FileType::Avi } else { FileType::Wav };
    Some(Hit {
        len,
        kind,
        complete,
    })
}

#[derive(Clone, Copy)]
struct Endian(bool);
impl Endian {
    fn u16(self, b: &[u8], i: usize) -> u16 {
        let v = [b[i], b[i + 1]];
        if self.0 {
            u16::from_le_bytes(v)
        } else {
            u16::from_be_bytes(v)
        }
    }
    fn u32(self, b: &[u8], i: usize) -> u32 {
        let v = b[i..i + 4].try_into().unwrap();
        if self.0 {
            u32::from_le_bytes(v)
        } else {
            u32::from_be_bytes(v)
        }
    }
}

/// TIFF-based camera RAW (CR2/NEF/ARW/DNG) and plain TIFF. The length is
/// estimated as the furthest byte referenced from the IFD tree (strips,
/// tiles, JPEG previews, out-of-line values, SubIFDs, EXIF IFD).
fn tiff(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    use FileType::*;
    let h: [u8; 16] = r.bytes(off)?;
    let e = Endian(h[0] == b'I');
    let limit = end - off;
    let mut max_end = 8u64;
    let mut queue = vec![(e.u32(&h, 4) as u64, true)];
    let mut seen = BTreeSet::new();
    let (mut make, mut dng) = (Vec::new(), false);
    while let Some((o, ifd0)) = queue.pop() {
        let fail = |ifd0| if ifd0 { None } else { Some(()) };
        if o < 8 || o + 2 > limit || !seen.insert(o) || seen.len() > 64 {
            fail(ifd0)?;
            continue;
        }
        let n = e.u16(&r.bytes::<2>(off + o)?, 0) as u64;
        let tbl = n * 12 + 4;
        if n == 0 || n > 1000 || o + 2 + tbl > limit {
            fail(ifd0)?;
            continue;
        }
        let raw = r.slice(off + o + 2, tbl as usize).to_vec();
        let (mut prev, mut bad) = (0u16, 0u64);
        let (mut offs, mut counts) = (Vec::new(), Vec::new());
        let (mut jpg_at, mut jpg_len) = (0u64, 0u64);
        for en in raw[..(n * 12) as usize].as_chunks::<12>().0 {
            let (tag, typ, cnt) = (e.u16(en, 0), e.u16(en, 2), e.u32(en, 4) as u64);
            let tsz: u64 = match typ {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => {
                    bad += 1;
                    continue;
                }
            };
            if tag < prev {
                bad += 1;
            }
            prev = tag;
            let bytes = cnt.saturating_mul(tsz);
            let at = (bytes > 4).then(|| e.u32(en, 8) as u64);
            if let Some(a) = at {
                if a.saturating_add(bytes) > limit {
                    bad += 1;
                    continue;
                }
                max_end = max_end.max(a + bytes);
            }
            let vals = |r: &mut Reader| -> Vec<u64> {
                let n = cnt.min(1 << 16) as usize;
                let data = match at {
                    None => en[8..12].to_vec(),
                    Some(a) => r.slice(off + a, n * tsz as usize).to_vec(),
                };
                (0..n)
                    .filter(|i| (i + 1) * tsz as usize <= data.len())
                    .map(|i| match tsz {
                        2 => e.u16(&data, i * 2) as u64,
                        4 => e.u32(&data, i * 4) as u64,
                        _ => data[i] as u64,
                    })
                    .collect()
            };
            match tag {
                0x010F if bytes <= 64 * KIB => {
                    make = match at {
                        None => en[8..12].to_vec(),
                        Some(a) => r.slice(off + a, bytes.min(64) as usize).to_vec(),
                    }
                }
                0xC612 => dng = true,
                0x0111 | 0x0144 => offs = vals(r),
                0x0117 | 0x0145 => counts = vals(r),
                0x0201 => jpg_at = vals(r).first().copied().unwrap_or(0),
                0x0202 => jpg_len = vals(r).first().copied().unwrap_or(0),
                0x014A | 0x8769 => queue.extend(vals(r).into_iter().map(|v| (v, false))),
                _ => {}
            }
        }
        if bad * 2 > n || (ifd0 && n < 3) {
            fail(ifd0)?;
            continue;
        }
        for x in offs.iter().zip(&counts).map(|(a, b)| a + b) {
            if x <= limit {
                max_end = max_end.max(x);
            }
        }
        if jpg_at > 0 && jpg_at + jpg_len <= limit {
            max_end = max_end.max(jpg_at + jpg_len);
        }
        max_end = max_end.max(o + 2 + tbl);
        let next = e.u32(&raw, (n * 12) as usize) as u64;
        if next != 0 {
            queue.push((next, false));
        }
    }
    let kind = if &h[8..10] == b"CR" && h[10] == 2 {
        Cr2
    } else if dng {
        Dng
    } else if make.starts_with(b"NIKON") {
        Nef
    } else if make.starts_with(b"SONY") {
        Arw
    } else {
        Tif
    };
    Hit::new(max_end, kind)
}

/// MPEG audio frame length from a 4-byte header (None if not a valid header).
fn mpeg_frame_len(w: u32) -> Option<u64> {
    if w >> 21 != 0x7FF {
        return None;
    }
    let ver = (w >> 19) & 3; // 0 = 2.5, 2 = 2, 3 = 1
    let layer = (w >> 17) & 3; // 1 = III, 2 = II, 3 = I
    let bi = ((w >> 12) & 0xF) as usize;
    let si = ((w >> 10) & 3) as usize;
    let pad = ((w >> 9) & 1) as u64;
    if ver == 1 || layer == 0 || bi == 0 || bi == 15 || si == 3 {
        return None;
    }
    const V1: [[u64; 14]; 3] = [
        [
            32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
        ],
        [
            32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
        ],
        [
            32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
        ],
    ];
    const V2: [[u64; 14]; 2] = [
        [
            32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
        ],
        [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    ];
    let li = (3 - layer) as usize; // 0 = I, 1 = II, 2 = III
    let kbps = if ver == 3 {
        V1[li][bi - 1]
    } else {
        V2[li.min(1)][bi - 1]
    };
    let sr = [44100u64, 48000, 32000][si] >> (3 - ver).min(2);
    let bps = kbps * 1000;
    Some(match li {
        0 => (12 * bps / sr + pad) * 4,
        2 if ver != 3 => 72 * bps / sr + pad,
        _ => 144 * bps / sr + pad,
    })
}

/// MP3 with an ID3v2 tag: skip the tag, then follow the chain of frames.
fn mp3(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    let h: [u8; 10] = r.bytes(off)?;
    let tag = h[6..10].iter().fold(0u64, |a, b| (a << 7) | *b as u64);
    let mut p = off + 10 + tag + if h[5] & 0x10 != 0 { 10 } else { 0 };
    let pad_end = (p + 64 * KIB).min(end);
    while p < pad_end && r.u8(p)? == 0 {
        p += 1;
    }
    let (mut key, mut frames) = (None, 0);
    while p + 4 <= end {
        let w = r.be32(p)?;
        let Some(fl) = mpeg_frame_len(w) else { break };
        if *key.get_or_insert(w & 0xFFFE_0C00) != w & 0xFFFE_0C00 || p + fl > end {
            break;
        }
        p += fl;
        frames += 1;
    }
    if frames < 8 {
        return None;
    }
    if p + 128 <= end && r.bytes::<3>(p) == Some(*b"TAG") {
        p += 128;
    }
    Hit::new(p - off, FileType::Mp3)
}

/// EBML variable-length integer: (value, length, all-ones "unknown size").
fn vint(r: &mut Reader, p: u64) -> Option<(u64, u64, bool)> {
    let b = r.u8(p)?;
    if b == 0 {
        return None;
    }
    let len = b.leading_zeros() as u64 + 1;
    let mut v = (b as u64) & ((1 << (8 - len)) - 1);
    for i in 1..len {
        v = (v << 8) | r.u8(p + i)? as u64;
    }
    Some((v, len, v == (1 << (7 * len)) - 1))
}

/// Matroska / WebM: EBML header, then the Segment size. Live recordings
/// leave the size unknown; then cut at the next header or the cap.
fn ebml(r: &mut Reader, off: u64, end: u64) -> Option<Hit> {
    let (hsize, hl, unknown) = vint(r, off + 4)?;
    if unknown || hsize > 256 {
        return None;
    }
    let hend = off + 4 + hl + hsize;
    let mut p = off + 4 + hl;
    let mut doctype = Vec::new();
    while p < hend {
        let b = r.u8(p)?;
        let il = b.leading_zeros() as u64 + 1;
        if b == 0 || il > 4 {
            return None;
        }
        let id = r.slice(p, il as usize).to_vec();
        let (sz, sl, _) = vint(r, p + il)?;
        let d = p + il + sl;
        if d + sz > hend {
            return None;
        }
        if id == [0x42, 0x82] {
            doctype = r.slice(d, sz.min(32) as usize).to_vec();
        }
        p = d + sz;
    }
    let kind = match doctype.strip_suffix(&[0]).unwrap_or(&doctype) {
        b"webm" => FileType::Webm,
        b"matroska" => FileType::Mkv,
        _ => return None,
    };
    if r.bytes::<4>(hend)? != [0x18, 0x53, 0x80, 0x67] {
        return None;
    }
    let (sz, sl, unknown) = vint(r, hend + 4)?;
    let data = hend + 4 + sl;
    if !unknown {
        let e = data.checked_add(sz)?;
        return (e <= end).then(|| Hit::new(e - off, kind))?;
    }
    let stop = next_header(r, data, end.min(off + UNKNOWN_CAP));
    Some(Hit {
        len: stop - off,
        kind,
        complete: false,
    })
}

// ---------------------------------------------------------------------------
// Output-location safety

/// Refuse an output directory on the drive being recovered: every file
/// written there could overwrite the deleted data we are trying to save.
///
/// `source` is the device or image path; `mountpoints` are the mountpoints of
/// the device and its partitions (as reported by discovery). The check compares
/// the output filesystem's st_dev (resolved through sysfs to its physical
/// disks, across partitions and dm/LUKS/LVM layers) and its mount source with
/// the source device. Call it before anything is created in `out`.
pub fn check_output_dir(source: &Path, out: &Path, mountpoints: &[String]) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let refuse = |reason: String| {
        Err(Error::Unsafe {
            device: source.display().to_string(),
            reason,
        })
    };
    let on_source = || {
        format!(
            "the output directory {} is on the drive being recovered; \
             writing there would overwrite the deleted files. Use another drive",
            out.display()
        )
    };
    let abs = if out.is_absolute() {
        out.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| Error::io(".", e))?
            .join(out)
    };
    let existing = abs
        .ancestors()
        .find(|a| a.exists())
        .unwrap_or(Path::new("/"));
    let canon = std::fs::canonicalize(existing)
        .map_err(|e| Error::io(existing.display().to_string(), e))?;
    let src = std::fs::metadata(source).map_err(|e| Error::io(source.display().to_string(), e))?;

    let mount = mount_of(&canon);
    if let Some((mp, _)) = &mount
        && mountpoints.iter().any(|m| m == mp)
    {
        return refuse(on_source());
    }
    if src.file_type().is_file() {
        if let Ok(s) = std::fs::canonicalize(source)
            && (canon == s || std::fs::canonicalize(&abs).is_ok_and(|a| a == s))
        {
            return refuse("the output directory is the source image itself".into());
        }
        return Ok(());
    }
    if !src.file_type().is_block_device() {
        return Ok(());
    }
    let src_disks = disks_of(src.rdev());
    let same = |dev: u64| dev == src.rdev() || !disks_of(dev).is_disjoint(&src_disks);
    let out_dev = std::fs::metadata(&canon)
        .map_err(|e| Error::io(canon.display().to_string(), e))?
        .dev();
    if same(out_dev) {
        return refuse(on_source());
    }
    if let Some((_, msrc)) = &mount
        && msrc.starts_with("/dev/")
        && let Ok(m) = std::fs::metadata(msrc)
        && m.file_type().is_block_device()
        && same(m.rdev())
    {
        return refuse(on_source());
    }
    Ok(())
}

/// Whole disks underneath a block device number: a partition maps to its
/// parent, a dm/md device to its slaves (recursively).
fn disks_of(dev: u64) -> BTreeSet<String> {
    fn walk(sys: &Path, out: &mut BTreeSet<String>, depth: u32) {
        if depth > 8 {
            return;
        }
        let mut leaf = true;
        if let Ok(rd) = std::fs::read_dir(sys.join("slaves")) {
            for e in rd.flatten() {
                if let Ok(p) = std::fs::canonicalize(e.path()) {
                    leaf = false;
                    walk(&p, out, depth + 1);
                }
            }
        }
        if !leaf {
            return;
        }
        let node = if sys.join("partition").exists() {
            sys.parent()
        } else {
            Some(sys)
        };
        if let Some(n) = node.and_then(|n| n.file_name()) {
            out.insert(n.to_string_lossy().into_owned());
        }
    }
    let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0xfff);
    let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0xff);
    let mut out = BTreeSet::new();
    if let Ok(p) = std::fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")) {
        walk(&p, &mut out, 0);
    }
    out
}

/// The mount containing `path`: (mountpoint, mount source).
fn mount_of(path: &Path) -> Option<(String, String)> {
    let unescape = |s: &str| {
        s.replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    };
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    info.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let sep = f.iter().position(|x| *x == "-")?;
            Some((unescape(f.get(4)?), unescape(f.get(sep + 2)?)))
        })
        .filter(|(mp, _)| path.starts_with(mp))
        .max_by_key(|(mp, _)| mp.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::Silent;
    use std::fs;
    use std::path::PathBuf;

    /// In-memory disk with optional unreadable sectors.
    struct MemDisk {
        data: Vec<u8>,
        bad: Vec<u64>,
    }

    impl Blk for MemDisk {
        fn size(&self) -> u64 {
            self.data.len() as u64
        }
        fn sector(&self) -> u32 {
            512
        }
        fn label(&self) -> String {
            "mem".into()
        }
        fn try_read_at(&self, buf: &mut [u8], off: u64) -> std::io::Result<()> {
            let end = off + buf.len() as u64;
            if self.bad.iter().any(|&b| b < end && b + 512 > off) {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
            if end > self.size() {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            buf.copy_from_slice(&self.data[off as usize..end as usize]);
            Ok(())
        }
        fn try_write_at(&self, _: &[u8], _: u64) -> std::io::Result<()> {
            panic!("carving must never write to the source");
        }
        fn sync(&self) -> Result<()> {
            Ok(())
        }
    }

    struct Rng(u64);
    impl Rng {
        fn byte(&mut self) -> u8 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 24) as u8
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.byte()).collect()
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("udt-carve-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn run(disk: &dyn Blk, out: &Path, opts: &CarveOptions) -> CarveReport {
        carve(disk, out, opts, &Ctx::new(&Silent, Cancel::new())).unwrap()
    }

    // --- synthetic files ---------------------------------------------------

    /// Baseline JPEG: JFIF, an EXIF APP1 holding a complete thumbnail JPEG
    /// (its own SOI..EOI), DQT, SOF0, DHT, SOS, stuffed entropy data with
    /// restart markers, EOI.
    fn make_jpeg(rng: &mut Rng, scan_len: usize) -> Vec<u8> {
        fn seg(v: &mut Vec<u8>, m: u8, body: &[u8]) {
            v.extend([0xFF, m]);
            v.extend(((body.len() + 2) as u16).to_be_bytes());
            v.extend(body);
        }
        let mut v = vec![0xFF, 0xD8];
        seg(&mut v, 0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let mut exif = b"Exif\0\0II*\0\x08\0\0\0\0\0\0\0\0\0".to_vec();
        exif.extend([0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00]);
        exif.extend([1u8; 64]);
        exif.extend([0xFF, 0xD9]);
        seg(&mut v, 0xE1, &exif);
        let mut dqt = vec![0u8];
        dqt.extend(1..=64u8);
        seg(&mut v, 0xDB, &dqt);
        seg(&mut v, 0xC0, &[8, 0, 16, 0, 16, 1, 1, 0x11, 0]);
        let mut dht = vec![0x00, 1];
        dht.extend([0u8; 15]);
        dht.push(0);
        seg(&mut v, 0xC4, &dht);
        dht[0] = 0x10;
        seg(&mut v, 0xC4, &dht);
        seg(&mut v, 0xDA, &[1, 1, 0x00, 0, 63, 0]);
        for i in 0..scan_len {
            let b = rng.byte();
            v.push(b);
            if b == 0xFF {
                v.push(0);
            }
            if i % 4096 == 4095 {
                v.extend([0xFF, 0xD0 + ((i / 4096) % 8) as u8]);
            }
        }
        v.extend([0xFF, 0xD9]);
        v
    }

    fn png_chunk(v: &mut Vec<u8>, t: &[u8; 4], d: &[u8]) {
        v.extend((d.len() as u32).to_be_bytes());
        v.extend(t);
        v.extend(d);
        let mut h = crc32fast::Hasher::new();
        h.update(t);
        h.update(d);
        v.extend(h.finalize().to_be_bytes());
    }

    fn make_png(rng: &mut Rng) -> Vec<u8> {
        let (w, h) = (64u32, 48u32);
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = w.to_be_bytes().to_vec();
        ihdr.extend(h.to_be_bytes());
        ihdr.extend([8, 2, 0, 0, 0]);
        png_chunk(&mut v, b"IHDR", &ihdr);
        let mut raw = Vec::new();
        for _ in 0..h {
            raw.push(0);
            raw.extend(rng.bytes(w as usize * 3));
        }
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&raw).unwrap();
        png_chunk(&mut v, b"IDAT", &z.finish().unwrap());
        png_chunk(&mut v, b"IEND", &[]);
        v
    }

    /// A PDF with an incremental update, i.e. two `%%EOF`s.
    fn make_pdf() -> Vec<u8> {
        let mut s = String::from(
            "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
             2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n",
        );
        s += &"% padding comment line to make the file span sectors\n".repeat(40);
        let x = s.len();
        s += &format!(
            "xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n\
             trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{x}\n%%EOF\n"
        );
        s += "3 0 obj\n<< /Producer (udt test) >>\nendobj\n";
        let x2 = s.len();
        s += &format!(
            "xref\n3 1\n0000000000 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R /Prev {x} >>\n\
             startxref\n{x2}\n%%EOF\n"
        );
        s.into_bytes()
    }

    fn make_zip(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let (mut v, mut cd) = (Vec::new(), Vec::new());
        for (name, data) in entries {
            let off = v.len() as u32;
            let crc = crc32fast::hash(data);
            let common = |x: &mut Vec<u8>| {
                x.extend([0, 0, 0, 0, 0, 0, 0, 0]); // flags, method, time, date
                x.extend(crc.to_le_bytes());
                x.extend((data.len() as u32).to_le_bytes());
                x.extend((data.len() as u32).to_le_bytes());
                x.extend((name.len() as u16).to_le_bytes());
                x.extend(0u16.to_le_bytes());
            };
            v.extend(b"PK\x03\x04\x14\x00");
            common(&mut v);
            v.extend(name.as_bytes());
            v.extend(data);
            cd.extend(b"PK\x01\x02\x14\x00\x14\x00");
            common(&mut cd);
            cd.extend([0u8; 10]); // comment len, disk, internal, external attrs
            cd.extend(off.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_off = v.len() as u32;
        v.extend(&cd);
        v.extend(b"PK\x05\x06\0\0\0\0");
        v.extend((entries.len() as u16).to_le_bytes());
        v.extend((entries.len() as u16).to_le_bytes());
        v.extend((cd.len() as u32).to_le_bytes());
        v.extend(cd_off.to_le_bytes());
        v.extend([0, 0]);
        v
    }

    fn bx(t: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        v.extend(t);
        v.extend(body);
        v
    }

    fn make_mp4(rng: &mut Rng, brand: &[u8; 4]) -> Vec<u8> {
        let mut ftyp = brand.to_vec();
        ftyp.extend(b"\0\0\x02\0isomiso2mp41");
        let mut v = bx(b"ftyp", &ftyp);
        v.extend(bx(b"moov", &bx(b"mvhd", &[0u8; 100])));
        v.extend(bx(b"mdat", &rng.bytes(6000)));
        v
    }

    fn make_gif(rng: &mut Rng) -> Vec<u8> {
        let mut v = b"GIF89a\x02\x00\x02\x00\x80\x00\x00".to_vec();
        v.extend([0, 0, 0, 255, 255, 255]);
        v.extend([0x21, 0xF9, 4, 0, 0, 0, 0, 0]);
        v.extend([0x21, 0xFE]);
        for _ in 0..8 {
            v.push(255);
            v.extend(rng.bytes(255));
        }
        v.push(0);
        v.extend([0x2C, 0, 0, 0, 0, 2, 0, 2, 0, 0, 2, 2, 0x4C, 0x01, 0, 0x3B]);
        v
    }

    fn make_wav(rng: &mut Rng) -> Vec<u8> {
        let data = rng.bytes(9000);
        let mut v = b"RIFF".to_vec();
        v.extend((4 + 24 + 8 + data.len() as u32).to_le_bytes());
        v.extend(b"WAVEfmt \x10\0\0\0\x01\0\x02\0\x44\xAC\0\0\x10\xB1\x02\0\x04\0\x10\0data");
        v.extend((data.len() as u32).to_le_bytes());
        v.extend(data);
        v
    }

    fn make_nef(rng: &mut Rng) -> Vec<u8> {
        let mut v = b"II*\0\x08\0\0\0".to_vec();
        let ent = |v: &mut Vec<u8>, tag: u16, typ: u16, cnt: u32, val: u32| {
            v.extend(tag.to_le_bytes());
            v.extend(typ.to_le_bytes());
            v.extend(cnt.to_le_bytes());
            v.extend(val.to_le_bytes());
        };
        let strip_len = 7000u32;
        v.extend(4u16.to_le_bytes());
        ent(&mut v, 0x0100, 3, 1, 640);
        ent(&mut v, 0x010F, 2, 6, 62);
        ent(&mut v, 0x0111, 4, 1, 68);
        ent(&mut v, 0x0117, 4, 1, strip_len);
        v.extend(0u32.to_le_bytes());
        assert_eq!(v.len(), 62);
        v.extend(b"NIKON\0");
        v.extend(rng.bytes(strip_len as usize));
        v
    }

    fn make_mp3(rng: &mut Rng) -> Vec<u8> {
        let mut v = b"ID3\x04\0\0\0\0\0\x14".to_vec();
        v.extend([0u8; 20]);
        for _ in 0..30 {
            // MPEG-1 Layer III, 128 kbit/s, 44.1 kHz: 417-byte frames.
            v.extend([0xFF, 0xFB, 0x90, 0x00]);
            v.extend(rng.bytes(413));
        }
        v.extend(b"TAG");
        v.extend([b' '; 125]);
        v
    }

    fn make_mkv(rng: &mut Rng, unknown: bool) -> Vec<u8> {
        let mut hdr = vec![0x42, 0x86, 0x81, 1, 0x42, 0x82, 0x88];
        hdr.extend(b"matroska");
        hdr.extend([0x42, 0x87, 0x81, 4, 0x42, 0x85, 0x81, 2]);
        let mut v = vec![0x1A, 0x45, 0xDF, 0xA3, 0x80 | hdr.len() as u8];
        v.extend(hdr);
        let body = rng.bytes(5000);
        v.extend([0x18, 0x53, 0x80, 0x67]);
        if unknown {
            v.push(0xFF);
        } else {
            v.push(0x01);
            v.extend(&(body.len() as u64).to_be_bytes()[1..]);
        }
        v.extend(body);
        v
    }

    /// Random garbage with each file placed at an odd sector number, with
    /// a few sectors of garbage between files.
    fn layout(rng: &mut Rng, files: &[&[u8]], size: usize) -> (Vec<u8>, Vec<u64>) {
        let mut img = rng.bytes(size);
        let mut offs = Vec::new();
        let mut sector = 1u64;
        for (k, f) in files.iter().enumerate() {
            sector += 4 + 2 * k as u64;
            sector |= 1;
            let off = sector * 512;
            img[off as usize..off as usize + f.len()].copy_from_slice(f);
            offs.push(off);
            sector = (off + f.len() as u64).div_ceil(512);
        }
        assert!((sector * 512) as usize <= size);
        (img, offs)
    }

    fn assert_recovered(rep: &CarveReport, off: u64, kind: FileType, data: &[u8]) {
        let f = rep
            .files
            .iter()
            .find(|f| f.offset == off)
            .unwrap_or_else(|| panic!("no file recovered at {off:#x} ({kind}): {:#?}", rep.files));
        assert_eq!(f.kind, kind, "type at {off:#x}");
        assert!(f.complete);
        assert!(
            f.path.ends_with(&format!("{kind}/{off:012x}.{kind}")),
            "{}",
            f.path
        );
        let got = fs::read(&f.path).unwrap();
        assert_eq!(got.len(), data.len(), "length of {kind} at {off:#x}");
        assert!(got == data, "{kind} at {off:#x} not byte-exact");
    }

    // --- tests ---------------------------------------------------------------

    #[test]
    fn recovers_common_types_byte_exact() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        let jpg = make_jpeg(&mut rng, 20_000);
        let png = make_png(&mut rng);
        let pdf = make_pdf();
        let zip = make_zip(&[
            ("hello.txt", b"hello from udt".to_vec()),
            ("data.bin", rng.bytes(3000)),
        ]);
        let mp4 = make_mp4(&mut rng, b"isom");
        let files: [(&[u8], FileType); 5] = [
            (&jpg, FileType::Jpg),
            (&png, FileType::Png),
            (&pdf, FileType::Pdf),
            (&zip, FileType::Zip),
            (&mp4, FileType::Mp4),
        ];
        let blobs: Vec<&[u8]> = files.iter().map(|f| f.0).collect();
        let (img, offs) = layout(&mut rng, &blobs, 2 << 20);
        let disk = MemDisk {
            data: img,
            bad: vec![],
        };
        let out = tmpdir("common");
        let rep = run(&disk, &out, &CarveOptions::default());
        for ((data, kind), off) in files.iter().zip(&offs) {
            assert_recovered(&rep, *off, *kind, data);
        }
        assert_eq!(rep.files_recovered, 5, "{:#?}", rep.files);
        assert_eq!(rep.types["jpg"].files, 1);
        assert_eq!(
            rep.bytes_recovered,
            blobs.iter().map(|b| b.len() as u64).sum::<u64>()
        );
        assert_eq!(rep.unreadable_bytes, 0);
        assert!(!rep.cancelled);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn recovers_other_types() {
        let mut rng = Rng(0xdead_beef_cafe_f00d);
        let docx = make_zip(&[
            ("[Content_Types].xml", b"<Types/>".to_vec()),
            ("word/document.xml", rng.bytes(2000)),
        ]);
        let odt = make_zip(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.text".to_vec(),
            ),
            ("content.xml", rng.bytes(1000)),
        ]);
        let files: Vec<(Vec<u8>, FileType)> = vec![
            (make_gif(&mut rng), FileType::Gif),
            (make_wav(&mut rng), FileType::Wav),
            (make_nef(&mut rng), FileType::Nef),
            (make_mp3(&mut rng), FileType::Mp3),
            (make_mkv(&mut rng, false), FileType::Mkv),
            (make_mp4(&mut rng, b"qt  "), FileType::Mov),
            (docx, FileType::Docx),
            (odt, FileType::Odt),
        ];
        let blobs: Vec<&[u8]> = files.iter().map(|f| &f.0[..]).collect();
        let (img, offs) = layout(&mut rng, &blobs, 2 << 20);
        let disk = MemDisk {
            data: img,
            bad: vec![],
        };
        let out = tmpdir("other");
        let rep = run(&disk, &out, &CarveOptions::default());
        for ((data, kind), off) in files.iter().zip(&offs) {
            assert_recovered(&rep, *off, *kind, data);
        }
        assert_eq!(rep.files_recovered, files.len() as u64, "{:#?}", rep.files);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn truncated_files_are_rejected_or_capped() {
        let mut rng = Rng(0x0bad_f11e_5eed_0001);
        let png = make_png(&mut rng);
        let zip = make_zip(&[("a.bin", rng.bytes(4000))]);
        let jpg = make_jpeg(&mut rng, 6000);
        let mp4 = make_mp4(&mut rng, b"isom");
        let good = make_jpeg(&mut rng, 3000);
        let mkv = make_mkv(&mut rng, true);
        let tail = make_png(&mut rng);
        let blobs: Vec<&[u8]> = vec![
            &png[..png.len() * 2 / 3],
            &zip[..zip.len() - 30],
            &jpg[..jpg.len() / 2],
            &good,
            &mkv,
            &tail,
        ];
        let (mut img, offs) = layout(&mut rng, &blobs, 2 << 20);
        // An MP4 cut off by the end of the device: its mdat box overruns.
        let cut = &mp4[..mp4.len() - 100];
        let mp4_at = (img.len() - cut.len() - 512) / 512 * 512;
        img.truncate(mp4_at + cut.len());
        img[mp4_at..].copy_from_slice(cut);
        let disk = MemDisk {
            data: img,
            bad: vec![],
        };
        let out = tmpdir("trunc");
        let rep = run(&disk, &out, &CarveOptions::default());
        let at = |o: u64| rep.files.iter().find(|f| f.offset == o);
        for &o in offs[..3].iter().chain([&(mp4_at as u64)]) {
            assert!(at(o).is_none(), "truncated file at {o:#x} was carved");
        }
        assert!(rep.rejected >= 4);
        assert_recovered(&rep, offs[3], FileType::Jpg, &good);
        // Unknown-size Matroska: capped at the next header (the PNG).
        let m = at(offs[4]).expect("mkv");
        assert_eq!(m.kind, FileType::Mkv);
        assert!(!m.complete);
        assert_eq!(m.offset + m.len, offs[5]);
        assert_eq!(&fs::read(&m.path).unwrap()[..mkv.len()], &mkv[..]);
        assert_recovered(&rep, offs[5], FileType::Png, &tail);
        assert_eq!(rep.files_recovered, 3, "{:#?}", rep.files);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn bad_sectors_are_skipped_and_counted() {
        let mut rng = Rng(0x5eed_0000_0000_0002);
        let jpg = make_jpeg(&mut rng, 40_000);
        let png = make_png(&mut rng);
        let (img, offs) = layout(&mut rng, &[&jpg, &png], 1 << 20);
        // One bad sector in the JPEG's scan data, one in the garbage at the end.
        let in_jpg = (offs[0] + 20_000).next_multiple_of(512);
        let disk = MemDisk {
            data: img,
            bad: vec![in_jpg, (1 << 20) - 4096],
        };
        let out = tmpdir("bad");
        let rep = run(&disk, &out, &CarveOptions::default());
        assert_eq!(rep.unreadable_bytes, 1024);
        assert_eq!(rep.unreadable.len(), 2);
        assert_recovered(&rep, offs[1], FileType::Png, &png);
        let f = rep.files.iter().find(|f| f.offset == offs[0]).unwrap();
        assert_eq!(f.len, jpg.len() as u64);
        assert_eq!(f.unreadable_bytes, 512);
        let mut want = jpg.clone();
        let z = (in_jpg - offs[0]) as usize;
        want[z..z + 512].fill(0);
        assert!(fs::read(&f.path).unwrap() == want);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn filters_by_type_and_size() {
        let mut rng = Rng(0x5eed_0000_0000_0003);
        let jpg = make_jpeg(&mut rng, 20_000);
        let png = make_png(&mut rng);
        let (img, offs) = layout(&mut rng, &[&jpg, &png], 1 << 20);
        let disk = MemDisk {
            data: img,
            bad: vec![],
        };
        let out = tmpdir("filter");
        let opts = CarveOptions {
            types: parse_types(&["png"]).unwrap(),
            ..Default::default()
        };
        let rep = run(&disk, &out, &opts);
        assert_eq!(rep.files.len(), 1);
        assert_recovered(&rep, offs[1], FileType::Png, &png);
        let opts = CarveOptions {
            min_size: png.len() as u64 + 1,
            ..Default::default()
        };
        let rep = run(&disk, &out, &opts);
        assert_eq!(rep.files.len(), 1);
        assert_eq!(rep.files[0].kind, FileType::Jpg);
        assert_eq!(rep.skipped, 1);
        assert_eq!(
            parse_types(&["raw", "JPEG"]).unwrap(),
            vec![
                FileType::Jpg,
                FileType::Cr2,
                FileType::Nef,
                FileType::Arw,
                FileType::Dng
            ]
        );
        assert!(parse_types(&["exe"]).is_err());
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn cancel_keeps_partial_report() {
        let mut rng = Rng(7);
        let disk = MemDisk {
            data: rng.bytes(1 << 20),
            bad: vec![],
        };
        let out = tmpdir("cancel");
        let c = Cancel::new();
        c.cancel();
        let rep = carve(&disk, &out, &CarveOptions::default(), &Ctx::new(&Silent, c)).unwrap();
        assert!(rep.cancelled);
        let _ = fs::remove_dir_all(&out);
    }

    #[test]
    fn cluster_grid() {
        let fs = [FsInfo {
            kind: "fat32".into(),
            start: 1 << 20,
            heap_start: (1 << 20) + 8192,
            end: 1 << 30,
            cluster: 32768,
        }];
        let g = Grid::new(512, &fs);
        assert_eq!(g.next(0), 0);
        assert_eq!(g.next(1), 512);
        assert_eq!(g.next((1 << 20) + 8192), (1 << 20) + 8192);
        assert_eq!(g.next((1 << 20) + 8193), (1 << 20) + 8192 + 32768);
        assert_eq!(g.next((1 << 30) - 1), 1 << 30);
    }

    #[test]
    fn output_dir_checks() {
        let d = tmpdir("check");
        let img = d.join("src.img");
        fs::write(&img, [0u8; 4096]).unwrap();
        check_output_dir(&img, &d.join("out/deeper"), &[]).unwrap();
        assert!(check_output_dir(&img, &img, &[]).is_err());
        // A device whose filesystem is mounted where the output would go.
        if let Some((mp, _)) = mount_of(&fs::canonicalize(&d).unwrap()) {
            assert!(check_output_dir(&img, &d.join("out"), &[mp]).is_err());
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// Real FAT image built with mkfs.vfat + mtools: copy files in, delete
    /// them, then carve the image. Skipped when the tools are missing.
    #[test]
    fn recovers_deleted_files_from_fat_image() {
        use std::process::Command;
        let tool = |name: &str| {
            [
                name.to_string(),
                format!("/usr/sbin/{name}"),
                format!("/sbin/{name}"),
            ]
            .into_iter()
            .find(|p| Command::new(p).arg("--version").output().is_ok())
        };
        let (Some(mkfs), Some(mcopy), Some(mdel)) =
            (tool("mkfs.vfat"), tool("mcopy"), tool("mdel"))
        else {
            eprintln!("mkfs.vfat / mtools not available; skipping");
            return;
        };
        let d = tmpdir("fat");
        let img = d.join("card.img");
        fs::File::create(&img).unwrap().set_len(64 << 20).unwrap();
        let ok = |c: &mut Command| {
            let o = c.env("MTOOLS_SKIP_CHECK", "1").output().unwrap();
            assert!(
                o.status.success(),
                "{c:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        };
        ok(Command::new(&mkfs).args(["-n", "UDTTEST"]).arg(&img));

        let mut rng = Rng(0x5eed_0000_0000_0004);
        let files: Vec<(&str, Vec<u8>, FileType)> = vec![
            ("IMG_0001.JPG", make_jpeg(&mut rng, 150_000), FileType::Jpg),
            ("PIC.PNG", make_png(&mut rng), FileType::Png),
            ("DOC.PDF", make_pdf(), FileType::Pdf),
            (
                "ARCHIVE.ZIP",
                make_zip(&[("x.bin", rng.bytes(50_000))]),
                FileType::Zip,
            ),
            ("CLIP.MP4", make_mp4(&mut rng, b"isom"), FileType::Mp4),
            ("KEEP.JPG", make_jpeg(&mut rng, 30_000), FileType::Jpg),
        ];
        for (name, data, _) in &files {
            let src = d.join(name);
            fs::write(&src, data).unwrap();
            ok(Command::new(&mcopy)
                .arg("-i")
                .arg(&img)
                .arg(&src)
                .arg(format!("::/{name}")));
        }
        for (name, _, _) in &files[..5] {
            ok(Command::new(&mdel)
                .arg("-i")
                .arg(&img)
                .arg(format!("::/{name}")));
        }

        let t = crate::io::Target::open_opts(&img, crate::io::Access::Read, false).unwrap();
        let out = d.join("recovered");
        let rep = run(&t, &out, &CarveOptions::default());
        assert_eq!(rep.filesystems.len(), 1, "{:?}", rep.filesystems);
        let fsi = &rep.filesystems[0];
        for (name, data, kind) in &files {
            let f = rep
                .files
                .iter()
                .find(|f| f.kind == *kind && f.len == data.len() as u64)
                .unwrap_or_else(|| panic!("{name} not recovered: {:#?}", rep.files));
            assert!(fs::read(&f.path).unwrap() == *data, "{name} differs");
            assert_eq!((f.offset - fsi.heap_start) % fsi.cluster, 0);
        }
        assert_eq!(rep.files_recovered, files.len() as u64, "{:#?}", rep.files);
        let _ = fs::remove_dir_all(&d);
    }
}
