//! Native exFAT formatter (Microsoft exFAT specification, rev. 1.00), so
//! formatting doesn't depend on exfatprogs being installed.
//!
//! Layout: main + backup boot regions (12 sectors each), one FAT aligned to
//! the alignment unit, then the cluster heap (also aligned) holding the
//! allocation bitmap, the compressed up-case table and the root directory.

use std::io::{Seek, SeekFrom, Write};

use serde::Serialize;

use crate::units::{KIB, MIB};
use crate::{Error, Result};

#[derive(Debug, Clone, Serialize)]
pub struct ExfatLayout {
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u32,
    pub fat_offset: u32,
    pub fat_length: u32,
    pub cluster_heap_offset: u32,
    pub cluster_count: u32,
    pub root_cluster: u32,
    pub serial: u32,
}

/// Microsoft's default allocation unit for a volume of `len` bytes.
pub fn default_cluster(len: u64) -> u32 {
    match len {
        0..=268_435_456 => 4 * KIB as u32,
        268_435_457..=34_359_738_368 => 32 * KIB as u32,
        _ => 128 * KIB as u32,
    }
}

/// The rotating checksum the spec uses for the boot region and up-case table.
fn checksum(cs: u32, bytes: &[u8], skip: &[usize]) -> u32 {
    let mut c = cs;
    for (i, &b) in bytes.iter().enumerate() {
        if skip.contains(&i) {
            continue;
        }
        c = c.rotate_right(1).wrapping_add(b as u32);
    }
    c
}

/// Up-case table compressed as the spec recommends: runs of identity
/// mappings become `0xFFFF, run_length`.
pub fn upcase_table() -> Vec<u8> {
    let up = |c: u32| -> u16 {
        if (0xD800..0xE000).contains(&c) {
            return c as u16;
        }
        let Some(ch) = char::from_u32(c) else {
            return c as u16;
        };
        let mut it = ch.to_uppercase();
        match (it.next(), it.next()) {
            (Some(u), None) if (u as u32) <= 0xFFFF => u as u16,
            _ => c as u16,
        }
    };
    let mut out: Vec<u16> = Vec::new();
    let mut c = 0u32;
    while c <= 0xFFFF {
        let mut run = 0u32;
        while c + run <= 0xFFFF && up(c + run) as u32 == c + run {
            run += 1;
        }
        if run > 2 {
            out.extend([0xFFFF, run as u16]);
            c += run;
        } else if run > 0 {
            for k in 0..run {
                out.push((c + k) as u16);
            }
            c += run;
        } else {
            out.push(up(c));
            c += 1;
        }
    }
    out.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|e| Error::io("exfat volume", e))
}

/// Write an empty exFAT filesystem of `len` bytes into `w` (positioned at the
/// volume start). `partition_offset` is in sectors (0 = unknown).
pub fn format<W: Write + Seek>(
    w: &mut W,
    len: u64,
    sector: u32,
    cluster: Option<u32>,
    label: &str,
    partition_offset: u64,
) -> Result<ExfatLayout> {
    let ss = sector as u64;
    if !(512..=4096).contains(&sector) || !sector.is_power_of_two() {
        return Err(Error::Invalid(format!("unsupported sector size {sector}")));
    }
    let cl = cluster.unwrap_or_else(|| default_cluster(len)) as u64;
    if !cl.is_power_of_two() || cl < ss || cl > 32 * MIB {
        return Err(Error::Invalid(format!("bad exFAT cluster size {cl}")));
    }
    let label16: Vec<u16> = label.encode_utf16().collect();
    if label16.len() > 11 {
        return Err(Error::Invalid(
            "exFAT labels are at most 11 characters".into(),
        ));
    }
    let vol_sectors = len / ss;
    let spc = cl / ss;
    // Align the FAT and heap like Windows / SD Formatter: 1 MiB on big
    // volumes, the cluster size (min 32 sectors) on tiny ones.
    let align = if len >= 256 * MIB {
        (MIB / ss).max(spc)
    } else {
        spc.max(32)
    };
    let fat_offset = 24u64.next_multiple_of(align);
    let mut count = (vol_sectors.saturating_sub(fat_offset)) / spc;
    let (fat_length, heap_offset) = loop {
        let fat_len = ((count + 2) * 4).div_ceil(ss);
        let heap = (fat_offset + fat_len).next_multiple_of(align);
        let fits = vol_sectors.saturating_sub(heap) / spc;
        if fits >= count {
            break (fat_len, heap);
        }
        count = fits;
    };
    if count < 16 {
        return Err(Error::Invalid("volume too small for exFAT".into()));
    }
    if count > 0xFFFF_FFF5 {
        return Err(Error::Invalid(
            "too many clusters; use a larger cluster size".into(),
        ));
    }
    let count = count as u32;

    // Heap contents: bitmap, up-case table, root directory (cluster 2 onward).
    let bitmap_len = (count as u64).div_ceil(8);
    let upcase = upcase_table();
    let clusters_for = |b: u64| b.div_ceil(cl).max(1) as u32;
    let bitmap_first = 2u32;
    let bitmap_n = clusters_for(bitmap_len);
    let upcase_first = bitmap_first + bitmap_n;
    let upcase_n = clusters_for(upcase.len() as u64);
    let root_first = upcase_first + upcase_n;
    let used = bitmap_n + upcase_n + 1;
    if used > count {
        return Err(Error::Invalid("volume too small for exFAT".into()));
    }
    let serial = crate::pattern::new_seed() as u32;

    // ── boot region ──
    let mut boot = vec![0u8; (12 * ss) as usize];
    {
        let b = &mut boot[..ss as usize];
        b[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
        b[3..11].copy_from_slice(b"EXFAT   ");
        b[64..72].copy_from_slice(&partition_offset.to_le_bytes());
        b[72..80].copy_from_slice(&vol_sectors.to_le_bytes());
        b[80..84].copy_from_slice(&(fat_offset as u32).to_le_bytes());
        b[84..88].copy_from_slice(&(fat_length as u32).to_le_bytes());
        b[88..92].copy_from_slice(&(heap_offset as u32).to_le_bytes());
        b[92..96].copy_from_slice(&count.to_le_bytes());
        b[96..100].copy_from_slice(&root_first.to_le_bytes());
        b[100..104].copy_from_slice(&serial.to_le_bytes());
        b[104..106].copy_from_slice(&0x0100u16.to_le_bytes());
        b[106..108].copy_from_slice(&0u16.to_le_bytes());
        b[108] = ss.trailing_zeros() as u8;
        b[109] = spc.trailing_zeros() as u8;
        b[110] = 1; // number of FATs
        b[111] = 0x80;
        b[112] = ((used as u64 * 100) / count as u64) as u8;
        b[120..510].fill(0xF4); // boot code: hlt
        b[510] = 0x55;
        b[511] = 0xAA;
    }
    for s in 1..=8 {
        let end = ((s + 1) * ss) as usize;
        boot[end - 4..end].copy_from_slice(&[0x00, 0x00, 0x55, 0xAA]);
    }
    let mut cs = 0u32;
    for s in 0..11 {
        let sec = &boot[(s * ss) as usize..((s + 1) * ss) as usize];
        cs = checksum(cs, sec, if s == 0 { &[106, 107, 112] } else { &[] });
    }
    for chunk in boot[(11 * ss) as usize..].as_chunks_mut::<4>().0 {
        chunk.copy_from_slice(&cs.to_le_bytes());
    }

    io(w.seek(SeekFrom::Start(0)))?;
    io(w.write_all(&boot))?;
    io(w.write_all(&boot))?; // backup boot region
    // Zero the gap up to the FAT (stale data could confuse recovery tools).
    let gap = fat_offset * ss - 24 * ss;
    write_zeros(w, gap)?;

    // ── FAT ──
    let mut fat = vec![0u8; (fat_length * ss) as usize];
    let mut set = |i: u32, v: u32| {
        let o = i as usize * 4;
        fat[o..o + 4].copy_from_slice(&v.to_le_bytes());
    };
    set(0, 0xFFFF_FFF8);
    set(1, 0xFFFF_FFFF);
    for (first, n) in [
        (bitmap_first, bitmap_n),
        (upcase_first, upcase_n),
        (root_first, 1),
    ] {
        for k in 0..n {
            let c = first + k;
            set(c, if k + 1 == n { 0xFFFF_FFFF } else { c + 1 });
        }
    }
    io(w.seek(SeekFrom::Start(fat_offset * ss)))?;
    io(w.write_all(&fat))?;
    write_zeros(w, (heap_offset - fat_offset - fat_length) * ss)?;

    // ── heap ──
    let cluster_at = |c: u32| (heap_offset * ss) + (c as u64 - 2) * cl;
    let mut bitmap = vec![0u8; (bitmap_n as u64 * cl) as usize];
    for c in 0..used {
        bitmap[(c / 8) as usize] |= 1 << (c % 8);
    }
    io(w.seek(SeekFrom::Start(cluster_at(bitmap_first))))?;
    io(w.write_all(&bitmap))?;

    let mut up = upcase.clone();
    up.resize((upcase_n as u64 * cl) as usize, 0);
    io(w.seek(SeekFrom::Start(cluster_at(upcase_first))))?;
    io(w.write_all(&up))?;

    let mut root = vec![0u8; cl as usize];
    let mut e = 0;
    if !label16.is_empty() {
        root[0] = 0x83;
        root[1] = label16.len() as u8;
        for (i, ch) in label16.iter().enumerate() {
            root[2 + i * 2..4 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        e += 32;
    }
    // Allocation bitmap entry.
    root[e] = 0x81;
    root[e + 20..e + 24].copy_from_slice(&bitmap_first.to_le_bytes());
    root[e + 24..e + 32].copy_from_slice(&bitmap_len.to_le_bytes());
    e += 32;
    // Up-case table entry.
    root[e] = 0x82;
    root[e + 4..e + 8].copy_from_slice(&checksum(0, &upcase, &[]).to_le_bytes());
    root[e + 20..e + 24].copy_from_slice(&upcase_first.to_le_bytes());
    root[e + 24..e + 32].copy_from_slice(&(upcase.len() as u64).to_le_bytes());
    io(w.seek(SeekFrom::Start(cluster_at(root_first))))?;
    io(w.write_all(&root))?;
    io(w.flush())?;

    Ok(ExfatLayout {
        bytes_per_sector: sector,
        bytes_per_cluster: cl as u32,
        fat_offset: fat_offset as u32,
        fat_length: fat_length as u32,
        cluster_heap_offset: heap_offset as u32,
        cluster_count: count,
        root_cluster: root_first,
        serial,
    })
}

fn write_zeros<W: Write>(w: &mut W, mut n: u64) -> Result<()> {
    let z = vec![0u8; 1 << 20];
    while n > 0 {
        let k = n.min(z.len() as u64) as usize;
        io(w.write_all(&z[..k]))?;
        n -= k as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::process::Command;

    fn fsck(p: &std::path::Path) -> Option<(bool, String)> {
        let out = Command::new("fsck.exfat").arg("-n").arg(p).output().ok()?;
        let s = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Some((out.status.success(), s))
    }

    fn make(name: &str, size: u64, sector: u32, cluster: Option<u32>) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("udt-exfat-{name}-{}.img", std::process::id()));
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&p)
            .unwrap();
        f.set_len(size).unwrap();
        let l = format(&mut f, size, sector, cluster, "UDT TEST", 0).unwrap();
        assert!(l.cluster_count > 0);
        p
    }

    #[test]
    fn upcase_is_compressed_and_sane() {
        let t = upcase_table();
        assert!(t.len() < 8000, "{}", t.len());
        // 'a' (0x61) must map to 'A': find it by expanding.
        let words: Vec<u16> = t
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let mut map = Vec::new();
        let mut i = 0;
        while i < words.len() {
            if words[i] == 0xFFFF {
                let n = words[i + 1] as usize;
                let base = map.len();
                map.extend((base..base + n).map(|v| v as u16));
                i += 2;
            } else {
                map.push(words[i]);
                i += 1;
            }
        }
        assert_eq!(map.len(), 0x10000);
        assert_eq!(map[0x61], 0x41);
        assert_eq!(map[0x41], 0x41);
        assert_eq!(map[0xE9], 0xC9);
    }

    #[test]
    fn fsck_accepts_various_geometries() {
        for (name, size, ss, cl) in [
            ("small", 64 * MIB, 512, None),
            ("mid", 600 * MIB, 512, None),
            ("4k", 300 * MIB, 4096, None),
            ("bigcl", 512 * MIB, 512, Some(256 * KIB as u32)),
        ] {
            let p = make(name, size, ss, cl);
            match fsck(&p) {
                Some((ok, out)) => assert!(ok, "{name}: fsck.exfat failed:\n{out}"),
                None => eprintln!("fsck.exfat not installed; skipping external check"),
            }
            std::fs::remove_file(p).unwrap();
        }
    }
}
