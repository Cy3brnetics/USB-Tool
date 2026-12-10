//! Images: flash (write image → device, with verify), backup (device →
//! image, optionally zstd-compressed), and image inspection (hybrid ISO
//! detection, Windows installer detection, compression sniffing).

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::mpsc::sync_channel;
use std::time::Instant;

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::meter::{Meter, Throughput};
use crate::io::{AlignedBuf, Target, chunks};
use crate::progress::Ctx;
use crate::units;
use crate::{Error, Result};

const CHUNK: usize = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Compression {
    None,
    Gzip,
    Xz,
    Zstd,
    Bzip2,
    Zip,
}

#[derive(Debug, Clone, Serialize)]
pub struct IsoInfo {
    pub volume_id: String,
    /// Has an MBR/GPT too, so `dd`-style writing produces a bootable stick.
    pub hybrid: bool,
    /// Windows installer media: needs a filesystem-copy writer, not raw writing.
    pub windows: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImageInfo {
    pub path: String,
    pub file_size: u64,
    pub compression: Compression,
    /// Uncompressed size if known up front.
    pub size: Option<u64>,
    pub iso: Option<IsoInfo>,
    /// "mbr", "gpt", or None.
    pub partition_table: Option<String>,
    pub warnings: Vec<String>,
}

fn sniff(head: &[u8]) -> Compression {
    match head {
        [0x1f, 0x8b, ..] => Compression::Gzip,
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Compression::Xz,
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Compression::Zstd,
        [b'B', b'Z', b'h', ..] => Compression::Bzip2,
        [b'P', b'K', 3, 4, ..] => Compression::Zip,
        _ => Compression::None,
    }
}

fn open_stream(path: &Path, c: Compression) -> Result<Box<dyn Read + Send>> {
    let f = File::open(path).map_err(|e| Error::io(path.display().to_string(), e))?;
    let r = BufReader::with_capacity(1 << 20, f);
    Ok(match c {
        Compression::None => Box::new(r),
        Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(r)),
        Compression::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(r)),
        Compression::Zstd => Box::new(
            zstd::Decoder::with_buffer(r).map_err(|e| Error::io(path.display().to_string(), e))?,
        ),
        Compression::Bzip2 | Compression::Zip => {
            return Err(Error::Invalid(format!(
                "{c:?} images are not supported yet — extract it first"
            )));
        }
    })
}

pub fn inspect(path: &Path) -> Result<ImageInfo> {
    let p = path.display().to_string();
    let mut f = File::open(path).map_err(|e| Error::io(&p, e))?;
    let file_size = f.metadata().map_err(|e| Error::io(&p, e))?.len();
    let mut head = [0u8; 8];
    let n = f.read(&mut head).map_err(|e| Error::io(&p, e))?;
    let compression = sniff(&head[..n]);
    let size = match compression {
        Compression::None => Some(file_size),
        Compression::Zstd => {
            let mut h = [0u8; 18];
            f.seek(SeekFrom::Start(0)).ok();
            let n = f.read(&mut h).unwrap_or(0);
            zstd::zstd_safe::get_frame_content_size(&h[..n])
                .ok()
                .flatten()
        }
        _ => None,
    };
    // Look at the first 64 KiB of the decompressed content.
    let mut s = open_stream(path, compression)?;
    let mut buf = vec![0u8; 64 << 10];
    let mut got = 0;
    while got < buf.len() {
        match s.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) => return Err(Error::io(&p, e)),
        }
    }
    let buf = &buf[..got];
    let mbr = buf.len() >= 512 && buf[510] == 0x55 && buf[511] == 0xaa;
    let gpt = buf.len() >= 520 && &buf[512..520] == b"EFI PART";
    let partition_table = if gpt {
        Some("gpt".into())
    } else if mbr {
        Some("mbr".into())
    } else {
        None
    };
    let iso = (buf.len() >= 0x8028 + 32 && &buf[0x8001..0x8006] == b"CD001").then(|| {
        let vol = String::from_utf8_lossy(&buf[0x8028..0x8048])
            .trim()
            .to_string();
        let u = vol.to_ascii_uppercase();
        let windows = [
            "CCCOMA_", "CPBA_", "CCSA_", "CENA_", "IR5_", "IRM_", "ESD-ISO",
        ]
        .iter()
        .any(|p| u.starts_with(p))
            || ["X64FRE", "X86FRE", "A64FRE"].iter().any(|p| u.contains(p));
        IsoInfo {
            volume_id: vol,
            hybrid: mbr || gpt,
            windows,
        }
    });
    let mut warnings = vec![];
    if let Some(i) = &iso {
        if i.windows {
            warnings.push(
                "Windows installer ISO: raw writing will NOT boot. Use Windows-USB mode (FAT32/NTFS file copy) instead."
                    .into(),
            );
        } else if !i.hybrid {
            warnings.push(
                "ISO is not hybrid (no MBR/GPT): a raw-written stick will likely not boot.".into(),
            );
        }
    }
    Ok(ImageInfo {
        path: p,
        file_size,
        compression,
        size,
        iso,
        partition_table,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct FlashReport {
    pub image: ImageInfo,
    pub target: String,
    pub bytes: u64,
    pub sha256: String,
    pub write: Throughput,
    pub verified: Option<bool>,
    pub read: Option<Throughput>,
}

/// Write an image (raw or compressed) to a device, hashing as it streams,
/// then read it back and compare hashes.
pub fn flash(image: &Path, t: &Target, verify: bool, ctx: &Ctx) -> Result<FlashReport> {
    let info = inspect(image)?;
    if let Some(sz) = info.size
        && sz > t.size()
    {
        return Err(Error::Invalid(format!(
            "image ({}) is larger than the device ({})",
            units::bytes(sz),
            units::bytes(t.size())
        )));
    }
    let mut stream = open_stream(image, info.compression)?;
    let ss = t.sector() as usize;
    let dev_size = t.size();

    // Decompression runs on its own thread so the device never waits on the CPU.
    let (tx, rx) = sync_channel::<std::io::Result<Vec<u8>>>(4);
    let cancel = ctx.cancel.clone();
    let reader = std::thread::spawn(move || {
        loop {
            if cancel.is_cancelled() {
                return;
            }
            let mut v = vec![0u8; CHUNK];
            let mut got = 0;
            while got < CHUNK {
                match stream.read(&mut v[got..]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        return;
                    }
                }
            }
            v.truncate(got);
            let done = got < CHUNK;
            if tx.send(Ok(v)).is_err() || done {
                return;
            }
        }
    });

    let total = info.size.unwrap_or(0);
    ctx.progress.phase(
        if total > 0 {
            "Writing image"
        } else {
            "Writing image (size unknown)"
        },
        total,
    );
    let mut buf = AlignedBuf::new(CHUNK);
    let mut hasher = Sha256::new();
    let mut meter = Meter::new(total.max(1 << 30));
    let mut off = 0u64;
    for chunk in rx {
        let chunk = chunk.map_err(|e| Error::io(image.display().to_string(), e))?;
        if chunk.is_empty() {
            break;
        }
        ctx.cancel.check()?;
        let n = chunk.len();
        if off + n as u64 > dev_size {
            return Err(Error::Invalid("image is larger than the device".into()));
        }
        hasher.update(&chunk);
        buf[..n].copy_from_slice(&chunk);
        let padded = n.next_multiple_of(ss);
        buf[n..padded].fill(0);
        let t0 = Instant::now();
        t.write_at(&buf[..padded], off)?;
        meter.add(n as u64, t0.elapsed());
        off += n as u64;
        ctx.progress.position(off);
    }
    let _ = reader.join();
    ctx.cancel.check()?;
    let t0 = Instant::now();
    t.sync()?;
    meter.add(0, t0.elapsed());
    let sha = hex::encode(hasher.finalize());

    let (verified, read) = if verify {
        let (h, tp) = hash_range(t, off, "Verifying", ctx)?;
        (Some(h == sha), Some(tp))
    } else {
        (None, None)
    };
    t.reread_partitions().ok();
    Ok(FlashReport {
        image: info,
        target: t.path().display().to_string(),
        bytes: off,
        sha256: sha,
        write: meter.finish(),
        verified,
        read,
    })
}

/// SHA-256 of the first `len` bytes of a target.
pub fn hash_range(t: &Target, len: u64, phase: &str, ctx: &Ctx) -> Result<(String, Throughput)> {
    let ss = t.sector() as u64;
    let mut buf = AlignedBuf::new(CHUNK);
    let mut h = Sha256::new();
    let mut m = Meter::new(len);
    ctx.progress.phase(phase, len);
    for (off, n) in chunks(0, len, CHUNK as u64) {
        ctx.cancel.check()?;
        let aligned = (n as u64).next_multiple_of(ss) as usize;
        let t0 = Instant::now();
        t.read_at(&mut buf[..aligned], off)?;
        m.add(n as u64, t0.elapsed());
        h.update(&buf[..n]);
        ctx.progress.position(off + n as u64);
    }
    Ok((hex::encode(h.finalize()), m.finish()))
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupReport {
    pub source: String,
    pub output: String,
    pub bytes: u64,
    pub stored: u64,
    pub compressed: bool,
    pub sha256: String,
    pub read: Throughput,
}

/// Image a device to a file. `.zst` output is compressed; raw output is
/// written sparse (all-zero chunks become holes).
pub fn backup(t: &Target, out: &Path, ctx: &Ctx) -> Result<BackupReport> {
    let op = out.display().to_string();
    let io = |e| Error::io(&op, e);
    let compressed = out.extension().is_some_and(|e| e == "zst" || e == "zstd");
    let file = File::create(out).map_err(io)?;
    let size = t.size();
    let mut enc = if compressed {
        let mut e = zstd::Encoder::new(file.try_clone().map_err(io)?, 3).map_err(io)?;
        e.include_contentsize(true).map_err(io)?;
        e.set_pledged_src_size(Some(size)).map_err(io)?;
        Some(e)
    } else {
        None
    };
    let mut raw = file;
    let mut buf = AlignedBuf::new(CHUNK);
    let mut h = Sha256::new();
    let mut m = Meter::new(size);
    ctx.progress.phase("Reading device", size);
    for (off, n) in chunks(0, size, CHUNK as u64) {
        ctx.cancel.check()?;
        let t0 = Instant::now();
        t.read_at(&mut buf[..n], off)?;
        m.add(n as u64, t0.elapsed());
        h.update(&buf[..n]);
        match enc.as_mut() {
            Some(e) => e.write_all(&buf[..n]).map_err(io)?,
            None if buf[..n].iter().all(|&b| b == 0) => {
                raw.seek(SeekFrom::Current(n as i64)).map_err(io)?;
            }
            None => raw.write_all(&buf[..n]).map_err(io)?,
        }
        ctx.progress.position(off + n as u64);
    }
    let file = match enc {
        Some(e) => e.finish().map_err(io)?,
        None => {
            raw.set_len(size).map_err(io)?;
            raw
        }
    };
    file.sync_all().map_err(io)?;
    let sha = hex::encode(h.finalize());
    let side = format!("{op}.sha256");
    std::fs::write(&side, format!("{sha}  {}\n", t.path().display()))
        .map_err(|e| Error::io(&side, e))?;
    let stored = std::fs::metadata(out).map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.blocks() * 512
    });
    Ok(BackupReport {
        source: t.path().display().to_string(),
        output: op,
        bytes: size,
        stored: stored.unwrap_or(0),
        compressed,
        sha256: sha,
        read: m.finish(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::Access;
    use crate::progress::{Cancel, Silent};

    #[test]
    fn flash_backup_roundtrip_zstd() {
        let d = std::env::temp_dir().join(format!("udt-img-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // source "disk" with an MBR signature and some content
        let mut img = vec![0u8; 3 << 20];
        img[510] = 0x55;
        img[511] = 0xaa;
        for (i, b) in img[1 << 20..].iter_mut().enumerate() {
            *b = (i % 253) as u8;
        }
        let img = &img[..img.len() - 1000]; // odd length: exercises sector padding
        let raw = d.join("src.img");
        std::fs::write(&raw, img).unwrap();
        let zst = d.join("src.img.zst");
        std::fs::write(&zst, zstd::encode_all(img, 3).unwrap()).unwrap();

        let dev = d.join("dev.bin");
        File::create(&dev).unwrap().set_len(8 << 20).unwrap();
        let ctx = Ctx::new(&Silent, Cancel::new());
        let info = inspect(&zst).unwrap();
        assert_eq!(info.compression, Compression::Zstd);
        assert_eq!(info.partition_table.as_deref(), Some("mbr"));

        let t = Target::open(&dev, Access::Write).unwrap();
        let r = flash(&zst, &t, true, &ctx).unwrap();
        assert_eq!(r.verified, Some(true));
        assert_eq!(r.bytes, img.len() as u64);

        let back = d.join("back.img.zst");
        let b = backup(&t, &back, &ctx).unwrap();
        assert!(b.stored < 8 << 20);
        let restored = zstd::decode_all(File::open(&back).unwrap()).unwrap();
        assert_eq!(&restored[..img.len()], img);
        std::fs::remove_dir_all(d).unwrap();
    }
}
