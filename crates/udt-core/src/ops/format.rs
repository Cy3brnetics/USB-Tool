//! Partitioning, formatting and encryption.
//!
//! * Partition tables (MBR / GPT) are written natively.
//! * FAT16/FAT32 are formatted natively (any size — no 32 GB limit).
//! * exFAT, NTFS, ext4, btrfs, f2fs, xfs use the platform `mkfs.*` tools.
//! * Encryption: LUKS2 via `cryptsetup` (Linux).

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::device::{Device, Transport};
use crate::io::{Access, Target};
use crate::pattern::{FastRng, new_seed};
use crate::progress::Ctx;
use crate::units::{GIB, MIB};
use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fs {
    Fat16,
    Fat32,
    Exfat,
    Ntfs,
    Ext4,
    Btrfs,
    F2fs,
    Xfs,
}

impl Fs {
    /// SD Association rules: FAT16 ≤ 2 GB, FAT32 ≤ 32 GB, exFAT above.
    pub fn auto(size: u64) -> Fs {
        if size <= 2 * GIB {
            Fs::Fat16
        } else if size <= 32 * GIB {
            Fs::Fat32
        } else {
            Fs::Exfat
        }
    }
    fn mbr_type(self) -> u8 {
        match self {
            Fs::Fat16 => 0x0e,
            Fs::Fat32 => 0x0c,
            Fs::Exfat | Fs::Ntfs => 0x07,
            _ => 0x83,
        }
    }
    fn gpt_type(self) -> &'static str {
        match self {
            Fs::Fat16 | Fs::Fat32 | Fs::Exfat | Fs::Ntfs => GPT_BASIC_DATA,
            _ => GPT_LINUX_FS,
        }
    }
    pub fn label_max(self) -> usize {
        match self {
            Fs::Fat16 | Fs::Fat32 => 11,
            Fs::Exfat => 11,
            Fs::Ntfs => 32,
            Fs::Ext4 | Fs::F2fs => 16,
            Fs::Xfs => 12,
            Fs::Btrfs => 255,
        }
    }
    /// The external tool this filesystem needs, if any.
    pub fn tool(self) -> Option<&'static str> {
        match self {
            Fs::Fat16 | Fs::Fat32 | Fs::Exfat => None,
            Fs::Ntfs => Some("mkfs.ntfs"),
            Fs::Ext4 => Some("mkfs.ext4"),
            Fs::Btrfs => Some("mkfs.btrfs"),
            Fs::F2fs => Some("mkfs.f2fs"),
            Fs::Xfs => Some("mkfs.xfs"),
        }
    }
}

impl std::str::FromStr for Fs {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "fat16" | "fat" => Fs::Fat16,
            "fat32" | "vfat" => Fs::Fat32,
            "exfat" => Fs::Exfat,
            "ntfs" => Fs::Ntfs,
            "ext4" => Fs::Ext4,
            "btrfs" => Fs::Btrfs,
            "f2fs" => Fs::F2fs,
            "xfs" => Fs::Xfs,
            _ => return Err(Error::Invalid(format!("unknown filesystem '{s}'"))),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Table {
    Mbr,
    Gpt,
    /// No partition table: filesystem on the whole device ("superfloppy").
    None,
}

const GPT_BASIC_DATA: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
const GPT_LINUX_FS: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";
const GPT_LUKS: &str = "CA7D7CCB-63ED-4C53-861C-1742536059CC";

#[derive(Debug, Clone)]
pub struct FormatOptions {
    pub fs: Fs,
    pub table: Table,
    pub label: String,
    /// Cluster / allocation unit in bytes (None = filesystem default).
    pub cluster: Option<u32>,
    /// Partition alignment (SD cards: erase-block size; default 1 MiB, SD 4 MiB).
    pub align: u64,
}

impl FormatOptions {
    /// Sensible defaults for this device: SD rules, MBR for compatibility below 2 TiB.
    pub fn for_device(d: &Device) -> Self {
        let sd_like = d.transport == Transport::Mmc || d.sd.is_some();
        Self {
            fs: Fs::auto(d.size),
            table: if d.size > 2 * 1024 * GIB {
                Table::Gpt
            } else {
                Table::Mbr
            },
            label: "UDT".into(),
            cluster: None,
            align: if sd_like { 4 * MIB } else { MIB },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FormatReport {
    pub target: String,
    pub table: Table,
    pub fs: Fs,
    pub partition: Option<String>,
    pub start: u64,
    pub size: u64,
    pub label: String,
    pub encrypted: bool,
    pub seconds: f64,
}

/// Partition + format. `dev_path` is the whole device (or an image file).
pub fn format(t: &Target, d: &Device, o: &FormatOptions, ctx: &Ctx) -> Result<FormatReport> {
    run(t, d, o, None, ctx)
}

/// Partition + LUKS2 + format inside the encrypted container.
pub fn encrypt(
    t: &Target,
    d: &Device,
    o: &FormatOptions,
    passphrase: &str,
    ctx: &Ctx,
) -> Result<FormatReport> {
    if passphrase.len() < 8 {
        return Err(Error::Invalid(
            "passphrase must be at least 8 characters".into(),
        ));
    }
    if d.transport == Transport::File {
        return Err(Error::Unsupported(
            "LUKS on image files (attach it as a loop device first)",
        ));
    }
    run(t, d, o, Some(passphrase), ctx)
}

fn run(
    t: &Target,
    d: &Device,
    o: &FormatOptions,
    luks: Option<&str>,
    ctx: &Ctx,
) -> Result<FormatReport> {
    let started = Instant::now();
    if o.label.len() > o.fs.label_max() {
        return Err(Error::Invalid(format!(
            "label too long for {:?} (max {} chars)",
            o.fs,
            o.fs.label_max()
        )));
    }
    if let Some(tool) = o.fs.tool()
        && !have(tool)
    {
        return Err(Error::Tool {
            tool: tool.into(),
            msg: "not installed".into(),
        });
    }
    if luks.is_some() && !have("cryptsetup") {
        return Err(Error::Tool {
            tool: "cryptsetup".into(),
            msg: "not installed".into(),
        });
    }
    let ss = t.sector() as u64;
    let size = t.size();
    let path = t.path().to_path_buf();

    ctx.progress.phase("Clearing old signatures", 2);
    clear_signatures(&path, size)?;
    ctx.progress.position(1);

    let (start, len) = match o.table {
        Table::None => (0, size),
        Table::Mbr | Table::Gpt => {
            let start = o.align.max(MIB);
            let mut end = size;
            if o.table == Table::Gpt {
                end -= 33 * 512.max(ss); // backup GPT
            }
            let end = end / o.align * o.align;
            if o.table == Table::Mbr && size > (u32::MAX as u64) * ss {
                return Err(Error::Invalid(
                    "MBR cannot address more than 2 TiB; use --table gpt".into(),
                ));
            }
            let ptype_gpt = if luks.is_some() {
                GPT_LUKS
            } else {
                o.fs.gpt_type()
            };
            let ptype_mbr = if luks.is_some() {
                0x83
            } else {
                o.fs.mbr_type()
            };
            ctx.progress.phase("Writing partition table", 1);
            let mut f = raw_open(&path)?;
            match o.table {
                Table::Mbr => write_mbr(&mut f, ss, start, end - start, ptype_mbr)?,
                Table::Gpt => write_gpt(&mut f, ss, size, start, end - start, ptype_gpt, &o.label)?,
                Table::None => unreachable!(),
            }
            f.sync_all()
                .map_err(|e| Error::io(path.display().to_string(), e))?;
            (start, end - start)
        }
    };
    t.reread_partitions().ok();

    // The node mkfs runs on.
    let is_file = d.transport == Transport::File;
    let part_node = if o.table == Table::None || is_file {
        None
    } else {
        Some(wait_for_node(&d.partition_path(1))?)
    };
    let node = part_node
        .clone()
        .unwrap_or_else(|| path.display().to_string());
    let (node_off, node_len) = if part_node.is_some() || o.table == Table::None {
        (0, len)
    } else {
        (start, len)
    };

    ctx.progress.phase(&format!("Creating {:?}", o.fs), 1);
    let mut encrypted = false;
    if let Some(pass) = luks {
        let mapper = format!("udt-{:08x}", new_seed() as u32);
        cmd_stdin(
            "cryptsetup",
            &[
                "luksFormat",
                "--type",
                "luks2",
                "--batch-mode",
                "--label",
                &o.label,
                "--key-file",
                "-",
                &node,
            ],
            pass,
        )?;
        cmd_stdin(
            "cryptsetup",
            &["open", "--key-file", "-", &node, &mapper],
            pass,
        )?;
        let inner = format!("/dev/mapper/{mapper}");
        let inner_len = Target::open(&inner, Access::Read)
            .map(|t| t.size())
            .unwrap_or(len);
        let r = mkfs(Path::new(&inner), 0, inner_len, o, ss);
        let _ = cmd("cryptsetup", &["close", &mapper]);
        r?;
        encrypted = true;
    } else {
        mkfs(Path::new(&node), node_off, node_len, o, ss)?;
    }
    ctx.progress.position(1);
    t.reread_partitions().ok();
    Ok(FormatReport {
        target: path.display().to_string(),
        table: o.table,
        fs: o.fs,
        partition: part_node,
        start,
        size: len,
        label: o.label.clone(),
        encrypted,
        seconds: started.elapsed().as_secs_f64(),
    })
}

fn raw_open(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| Error::io(path.display().to_string(), e))
}

/// Zero the first and last 16 MiB: kills old MBR/GPT (incl. backup GPT), and
/// filesystem/LUKS/RAID signatures so nothing auto-mounts stale metadata.
fn clear_signatures(path: &Path, size: u64) -> Result<()> {
    let mut f = raw_open(path)?;
    let io = |e| Error::io(path.display().to_string(), e);
    let edge = (16 * MIB).min(size / 2);
    let zero = vec![0u8; MIB as usize];
    for base in [0, size - edge] {
        f.seek(SeekFrom::Start(base)).map_err(io)?;
        let mut left = edge;
        while left > 0 {
            let n = left.min(MIB) as usize;
            f.write_all(&zero[..n]).map_err(io)?;
            left -= n as u64;
        }
    }
    f.sync_all().map_err(io)
}

fn write_mbr(f: &mut File, ss: u64, start: u64, len: u64, ptype: u8) -> Result<()> {
    let mut mbr = [0u8; 512];
    let sig = FastRng::new(new_seed()).next_u64() as u32;
    mbr[440..444].copy_from_slice(&sig.to_le_bytes());
    let e = &mut mbr[446..462];
    e[0] = 0x00;
    e[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]);
    e[4] = ptype;
    e[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
    e[8..12].copy_from_slice(&((start / ss) as u32).to_le_bytes());
    e[12..16].copy_from_slice(&((len / ss) as u32).to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xaa;
    f.seek(SeekFrom::Start(0))
        .and_then(|_| f.write_all(&mbr))
        .map_err(|e| Error::io("mbr", e))
}

/// GUID string → on-disk mixed-endian bytes.
fn guid_bytes(s: &str) -> [u8; 16] {
    let h: Vec<u8> = hex::decode(s.replace('-', "")).expect("valid guid");
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&[h[3], h[2], h[1], h[0]]);
    b[4..6].copy_from_slice(&[h[5], h[4]]);
    b[6..8].copy_from_slice(&[h[7], h[6]]);
    b[8..16].copy_from_slice(&h[8..16]);
    b
}

fn random_guid() -> [u8; 16] {
    let mut r = FastRng::new(new_seed());
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&r.next_u64().to_le_bytes());
    b[8..].copy_from_slice(&r.next_u64().to_le_bytes());
    b[7] = (b[7] & 0x0f) | 0x40; // version 4 (mixed-endian field 3)
    b[8] = (b[8] & 0x3f) | 0x80; // variant
    b
}

fn write_gpt(
    f: &mut File,
    ss: u64,
    size: u64,
    start: u64,
    len: u64,
    ptype: &str,
    name: &str,
) -> Result<()> {
    let io = |e| Error::io("gpt", e);
    let lbas = size / ss;
    let entries_bytes = 128 * 128u64;
    let entry_lbas = entries_bytes.div_ceil(ss);
    let first_usable = 2 + entry_lbas;
    let last_usable = lbas - 2 - entry_lbas;

    // protective MBR
    let mut pmbr = [0u8; 512];
    let e = &mut pmbr[446..462];
    e[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
    e[4] = 0xee;
    e[5..8].copy_from_slice(&[0xff, 0xff, 0xff]);
    e[8..12].copy_from_slice(&1u32.to_le_bytes());
    e[12..16].copy_from_slice(&((lbas - 1).min(u32::MAX as u64) as u32).to_le_bytes());
    pmbr[510] = 0x55;
    pmbr[511] = 0xaa;

    // partition entry array
    let mut entries = vec![0u8; entries_bytes as usize];
    let pe = &mut entries[..128];
    pe[0..16].copy_from_slice(&guid_bytes(ptype));
    pe[16..32].copy_from_slice(&random_guid());
    pe[32..40].copy_from_slice(&(start / ss).to_le_bytes());
    pe[40..48].copy_from_slice(&((start + len) / ss - 1).to_le_bytes());
    for (i, c) in name.encode_utf16().take(36).enumerate() {
        pe[56 + i * 2..58 + i * 2].copy_from_slice(&c.to_le_bytes());
    }
    let entries_crc = crc32fast::hash(&entries);
    let disk_guid = random_guid();

    let header = |my: u64, alt: u64, entries_lba: u64| {
        let mut h = vec![0u8; ss as usize];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my.to_le_bytes());
        h[32..40].copy_from_slice(&alt.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid);
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crc32fast::hash(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    };
    let backup_entries = lbas - 1 - entry_lbas;
    let w = |f: &mut File, lba: u64, data: &[u8]| {
        f.seek(SeekFrom::Start(lba * ss))
            .and_then(|_| f.write_all(data))
    };
    w(f, 0, &pmbr).map_err(io)?;
    w(f, 1, &header(1, lbas - 1, 2)).map_err(io)?;
    w(f, 2, &entries).map_err(io)?;
    w(f, backup_entries, &entries).map_err(io)?;
    w(f, lbas - 1, &header(lbas - 1, 1, backup_entries)).map_err(io)?;
    Ok(())
}

fn wait_for_node(p: &str) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let _ = Command::new("udevadm")
        .args(["settle", "--timeout=5"])
        .status();
    while Instant::now() < deadline {
        if Path::new(p).exists() {
            return Ok(p.into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(Error::Invalid(format!("partition {p} did not appear")))
}

/// Make a filesystem in [off, off+len) of `node`.
fn mkfs(node: &Path, off: u64, len: u64, o: &FormatOptions, ss: u64) -> Result<()> {
    match o.fs {
        Fs::Fat16 | Fs::Fat32 => fat_native(node, off, len, o, ss),
        Fs::Exfat => exfat_native(node, off, len, o, ss),
        fs => {
            if off != 0 {
                return Err(Error::Unsupported(
                    "non-FAT filesystems inside partitioned image files",
                ));
            }
            let n = node.display().to_string();
            let cl = o.cluster.map(|c| c.to_string());
            let mut a: Vec<&str> = vec![];
            match fs {
                Fs::Ntfs => {
                    a.extend(["-f", "-F", "-L", &o.label]);
                    if let Some(c) = &cl {
                        a.extend(["-c", c]);
                    }
                }
                // No root-reserved blocks on removable media.
                Fs::Ext4 => a.extend(["-F", "-m", "0", "-L", &o.label]),
                Fs::Btrfs => a.extend(["-f", "-L", &o.label]),
                Fs::F2fs => a.extend(["-f", "-l", &o.label]),
                Fs::Xfs => a.extend(["-f", "-L", &o.label]),
                Fs::Fat16 | Fs::Fat32 | Fs::Exfat => unreachable!(),
            }
            a.push(&n);
            cmd(fs.tool().unwrap(), &a)
        }
    }
}

/// Read/Write/Seek view of a byte range inside a file/device.
struct Slice {
    f: File,
    start: u64,
    len: u64,
    pos: u64,
}

impl Read for Slice {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (buf.len() as u64).min(self.len.saturating_sub(self.pos)) as usize;
        self.f.seek(SeekFrom::Start(self.start + self.pos))?;
        let r = self.f.read(&mut buf[..n])?;
        self.pos += r as u64;
        Ok(r)
    }
}
impl Write for Slice {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = (buf.len() as u64).min(self.len.saturating_sub(self.pos)) as usize;
        if n == 0 && !buf.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "end of partition",
            ));
        }
        self.f.seek(SeekFrom::Start(self.start + self.pos))?;
        let w = self.f.write(&buf[..n])?;
        self.pos += w as u64;
        Ok(w)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.f.flush()
    }
}
impl Seek for Slice {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        let new = match p {
            SeekFrom::Start(o) => o as i64,
            SeekFrom::End(o) => self.len as i64 + o,
            SeekFrom::Current(o) => self.pos as i64 + o,
        };
        if new < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

fn exfat_native(node: &Path, off: u64, len: u64, o: &FormatOptions, ss: u64) -> Result<()> {
    let f = raw_open(node)?;
    let mut s = std::io::BufWriter::with_capacity(
        1 << 20,
        Slice {
            f,
            start: off,
            len,
            pos: 0,
        },
    );
    super::exfat::format(&mut s, len, ss as u32, o.cluster, &o.label, off / ss)?;
    let f = s
        .into_inner()
        .map_err(|e| Error::io(node.display().to_string(), e.into_error()))?
        .f;
    f.sync_all()
        .map_err(|e| Error::io(node.display().to_string(), e))
}

fn fat_native(node: &Path, off: u64, len: u64, o: &FormatOptions, ss: u64) -> Result<()> {
    let f = raw_open(node)?;
    let mut label = [b' '; 11];
    for (i, b) in o.label.to_ascii_uppercase().bytes().take(11).enumerate() {
        label[i] = b;
    }
    let mut opts = fatfs::FormatVolumeOptions::new()
        .fat_type(if o.fs == Fs::Fat16 {
            fatfs::FatType::Fat16
        } else {
            fatfs::FatType::Fat32
        })
        .volume_label(label)
        .bytes_per_sector(ss as u16);
    if let Some(c) = o.cluster {
        opts = opts.bytes_per_cluster(c);
    } else if o.fs == Fs::Fat32 {
        // Match the SD Association / Windows defaults so devices (cameras, consoles) are happy.
        let c = match len {
            0..=8_589_934_592 => 4096,
            8_589_934_593..=17_179_869_184 => 8192,
            17_179_869_185..=34_359_738_368 => 16384,
            _ => 32768,
        };
        opts = opts.bytes_per_cluster(c);
    }
    let mut s = std::io::BufWriter::with_capacity(
        1 << 20,
        Slice {
            f,
            start: off,
            len,
            pos: 0,
        },
    );
    let r = fatfs::format_volume(StreamAdapter(&mut s), opts);
    s.flush()
        .map_err(|e| Error::io(node.display().to_string(), e))?;
    let f = s
        .into_inner()
        .map_err(|e| Error::io(node.display().to_string(), e.into_error()))?
        .f;
    f.sync_all()
        .map_err(|e| Error::io(node.display().to_string(), e))?;
    r.map_err(|e| Error::Tool {
        tool: "fat formatter".into(),
        msg: e.to_string(),
    })
}

/// BufWriter doesn't implement Read; fatfs needs Read+Write+Seek.
struct StreamAdapter<'a>(&'a mut std::io::BufWriter<Slice>);
impl Read for StreamAdapter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.flush()?;
        self.0.get_mut().read(buf)
    }
}
impl Write for StreamAdapter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}
impl Seek for StreamAdapter<'_> {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        self.0.seek(p)
    }
}

pub fn have(tool: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
        .unwrap_or(false)
        || ["/usr/sbin", "/sbin"]
            .iter()
            .any(|d| Path::new(d).join(tool).is_file())
}

fn cmd(tool: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(tool)
        .args(args)
        .output()
        .map_err(|e| Error::Tool {
            tool: tool.into(),
            msg: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(Error::Tool {
            tool: tool.into(),
            msg: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn cmd_stdin(tool: &str, args: &[&str], input: &str) -> Result<()> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Tool {
            tool: tool.into(),
            msg: e.to_string(),
        })?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .map_err(|e| Error::Tool {
            tool: tool.into(),
            msg: e.to_string(),
        })?;
    let out = child.wait_with_output().map_err(|e| Error::Tool {
        tool: tool.into(),
        msg: e.to_string(),
    })?;
    if !out.status.success() {
        return Err(Error::Tool {
            tool: tool.into(),
            msg: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::{Cancel, Silent};

    fn img(name: &str, size: u64) -> (std::path::PathBuf, Device) {
        let p = std::env::temp_dir().join(format!("udt-fmt-{name}-{}.img", std::process::id()));
        File::create(&p).unwrap().set_len(size).unwrap();
        let d = crate::device::resolve(p.to_str().unwrap()).unwrap();
        (p, d)
    }

    fn mounted_fat_roundtrip(p: &Path, off: u64, len: u64) {
        let f = OpenOptions::new().read(true).write(true).open(p).unwrap();
        let s = Slice {
            f,
            start: off,
            len,
            pos: 0,
        };
        let fs = fatfs::FileSystem::new(s, fatfs::FsOptions::new()).unwrap();
        assert_eq!(fs.fat_type(), fatfs::FatType::Fat32);
        let mut file = fs.root_dir().create_file("hello.txt").unwrap();
        file.write_all(b"udt").unwrap();
    }

    #[test]
    fn gpt_fat32() {
        let (p, d) = img("gpt", 600 * MIB);
        let t = Target::open(&p, Access::Write).unwrap();
        let o = FormatOptions {
            fs: Fs::Fat32,
            table: Table::Gpt,
            label: "TEST".into(),
            cluster: Some(4096),
            align: MIB,
        };
        let ctx = Ctx::new(&Silent, Cancel::new());
        let r = format(&t, &d, &o, &ctx).unwrap();
        drop(t);
        let data = std::fs::read(&p).unwrap();
        assert_eq!(&data[512..520], b"EFI PART");
        let hdr = &data[512..512 + 92];
        let mut z = hdr.to_vec();
        z[16..20].fill(0);
        assert_eq!(
            crc32fast::hash(&z),
            u32::from_le_bytes(hdr[16..20].try_into().unwrap())
        );
        let backup = &data[data.len() - 512..];
        assert_eq!(&backup[..8], b"EFI PART");
        mounted_fat_roundtrip(&p, r.start, r.size);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn mbr_exfat_partition_passes_fsck() {
        let (p, d) = img("exfat", 700 * MIB);
        let t = Target::open(&p, Access::Write).unwrap();
        let o = FormatOptions {
            fs: Fs::Exfat,
            table: Table::Mbr,
            label: "CAMERA".into(),
            cluster: None,
            align: 4 * MIB,
        };
        let r = format(&t, &d, &o, &Ctx::new(&Silent, Cancel::new())).unwrap();
        drop(t);
        let data = std::fs::read(&p).unwrap();
        assert_eq!(data[446 + 4], 0x07);
        let part = &data[r.start as usize..(r.start + r.size) as usize];
        assert_eq!(&part[3..11], b"EXFAT   ");
        let q = p.with_extension("part");
        std::fs::write(&q, part).unwrap();
        if let Ok(out) = std::process::Command::new("fsck.exfat")
            .arg("-n")
            .arg(&q)
            .output()
        {
            assert!(
                out.status.success(),
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::fs::remove_file(q).unwrap();
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn mbr_fat32() {
        let (p, d) = img("mbr", 300 * MIB);
        let t = Target::open(&p, Access::Write).unwrap();
        let o = FormatOptions {
            fs: Fs::Fat32,
            table: Table::Mbr,
            label: "X".into(),
            cluster: Some(1024),
            align: 4 * MIB,
        };
        let r = format(&t, &d, &o, &Ctx::new(&Silent, Cancel::new())).unwrap();
        assert_eq!(r.start, 4 * MIB);
        drop(t);
        let data = std::fs::read(&p).unwrap();
        assert_eq!(data[446 + 4], 0x0c);
        mounted_fat_roundtrip(&p, r.start, r.size);
        std::fs::remove_file(p).unwrap();
    }
}
