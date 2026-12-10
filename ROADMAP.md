# udt roadmap

Goal: one tool that replaces H2testw/f3, CrystalDiskMark, Rufus/Etcher,
SD Card Formatter, Disk Utility wipes and badblocks for USB sticks, SD /
microSD cards, and USB SSD/HDD enclosures, on Linux, Windows and macOS.

## Done (v0.1, Linux)

| Area | What works |
|---|---|
| Identify | sysfs/udev discovery, USB VID/PID + vendor DB, negotiated vs capable USB speed (warns "USB 3 drive on a USB 2 port"), UAS vs BOT, SD CID decode (manufacturer, OEM, date, serial), counterfeit red flags (VID `ffff`, placeholder strings, odd capacities), system-disk detection incl. LUKS/LVM holders, stable drive fingerprint |
| Fake capacity | `probe`: seconds-to-minutes sampled test that adapts to drive speed, non-destructive (backup + diff restore + crash recovery file), detects address wrap and dropped writes. `verify`: full sector-by-sector write/read with self-addressed pattern classifying good / aliased / blank / stale / corrupt / read error; filesystem mode keeps your data |
| Benchmark | O_DIRECT sequential (start/mid/end), random 4K at QD1/4/32 with latency percentiles, sustained write with SLC-cache-cliff detection, SD class rating (Class 2–10, U1/U3, V6–V90, A1/A2), A–F grade, real-world time estimates |
| Health | read-only surface scan with per-sector error pinpointing, slow-region detection, 1000-cell surface map |
| Format | native MBR/GPT, native FAT16/FAT32 at any size, native exFAT, NTFS/ext4/btrfs/f2fs/xfs via mkfs, SD-style 4 MiB alignment and auto filesystem choice |
| Encrypt | LUKS2 + any filesystem via cryptsetup |
| Images | flash .img/.iso/.gz/.xz/.zst with streaming SHA-256 + read-back verify, hybrid-ISO and Windows-ISO detection, backup to sparse raw or zstd with .sha256 sidecar |
| Wipe | zero, random, multi-pass, TRIM, secure discard, quick signature wipe, verify |
| Safety | OS disk always refused, internal disks need a flag, O_EXCL opens, type-the-name confirmation, serial/fingerprint addressing, Ctrl-C restores probe data |
| History | JSON-lines log per drive fingerprint (kept in the invoking user's home under sudo/pkexec) |
| Endurance | `endurance`: N full write+verify cycles, per-cycle speed, new-bad-sector tracking, wear verdict (stable / slowing / degrading / damaged / fake) |
| Batch | `batch <op>`: probe / verify / scan / bench / wipe / format / flash across many drives in parallel, `--all` + `--exclude`, one confirmation, summary table |
| Reports | `report`: self-contained HTML (light/dark), drive identity, verdict at a glance, speed charts, surface map, endurance table |
| Native exFAT | spec-compliant formatter (boot region + checksums, aligned FAT/heap, compressed up-case table, MS default cluster sizes); passes fsck.exfat and mounts on the Linux kernel driver; no exfatprogs needed |
| SMART | `smart`: ATA PASS-THROUGH (16, falling back to 12) over SG_IO for SAT bridges and SATA; identify, attributes + thresholds, overall status, decoded hours/temperature, health findings. Matches smartctl on test drives |
| Probe refinement | binary search past the grid step pins a non-wrapping fake's real capacity to one block |
| File recovery | `carve`: read-only signature carving (PhotoRec-style) of JPEG (marker walk, EXIF thumbnails, MPF), PNG, GIF, PDF, ZIP/DOCX/XLSX/PPTX/ODF/EPUB, MP4/MOV/3GP/M4A/HEIC/AVIF (box walk), AVI/WAV (RIFF, OpenDML), CR2/NEF/ARW/DNG/TIFF (IFD walk), MP3 (ID3 + frame chain), MKV/WebM; cluster-step scanning on FAT/exFAT, bad sectors bisected and skipped, per-type size limits, refuses an output directory on the source drive |
| GUI (Linux) | `udt-gui` (egui): drive cards with link speed / flags / findings, one-click "Is this drive real?" verdict, all operations with forms and type-the-name confirmation, live progress + MB/s graph, surface-map grid, result views, history; privileged steps run the CLI via pkexec with `--progress-json`, cancel via stdin |

## Next

1. **GUI, remaining** (`udt-gui` basics are done, see above). Done since: polkit
   action `org.udt.run` (`packaging/linux/org.udt.policy`, auth_admin_keep, so
   one prompt covers a few minutes of work) plus a `.desktop` entry; the GUI
   prefers `/usr/bin/udt` and always passes pkexec that exact path; backups,
   `.sha256` sidecars, kept verify files and probe recovery files are chowned to
   the invoking user; recover, hash, endurance (per-cycle table + chart) screens,
   in-process image inspector and HTML report export (with xdg-open); points/s
   and IOPS readouts for probe and random-I/O phases. Still open: authorization
   that survives longer than polkit's keep window (a long-lived privileged helper
   over D-Bus instead of one pkexec per operation), remembering GUI settings
   between runs, a live per-cycle endurance table (currently the cycle lines
   stream into Messages and the table appears at the end); UAC-elevated helper
   (Windows), SMJobBless/authorization (macOS).
2. **Windows backend**: `\\.\PhysicalDriveN`, `IOCTL_STORAGE_QUERY_PROPERTY`,
   SetupAPI for USB topology, `FSCTL_LOCK_VOLUME`/dismount, FILE_FLAG_NO_BUFFERING.
3. **macOS backend**: IOKit enumeration, `/dev/rdiskN`, F_NOCACHE, diskutil unmount.
4. **Windows-USB mode**: build bootable Windows installers (GPT+FAT32 with
   split `install.wim`, or NTFS + UEFI:NTFS), plus multi-boot (Ventoy-style).
5. **SMART, remaining**: vendor pass-through for bridges without SAT (old JMicron/
   Prolific/Cypress), NVMe health log via RTL9210/JMS583/ASM2362 bridges, self-test start/poll.
6. **Encryption, portable**: VeraCrypt-compatible containers and BitLocker To Go
   so encrypted sticks open on any OS.
7. **Reports**: PDF export and a shareable result card (HTML done).
8. **Fake-drive database**: opt-in anonymous submission of VID/PID + claimed vs
    real capacity to flag known counterfeit models instantly.
