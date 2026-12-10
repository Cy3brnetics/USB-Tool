<img src="assets/icon.svg" width="64" height="64" alt="">

# udt — USB Drive Tester

One tool for USB sticks, SD/microSD cards and USB SSD/HDD enclosures:
**is it real, is it healthy, how fast is it**, plus format, encrypt, flash, back up and wipe.

```
udt list                         # external drives, with counterfeit red flags
udt info sde                     # controller, USB link speed, SD card ID, findings
udt probe sde                    # is the capacity real? (non-destructive, adaptive)
udt verify sde                   # full write+verify of every sector (destructive)
udt verify /run/media/me/STICK   # same, through the filesystem (keeps your files)
udt bench sde                    # read benchmark; --write / --sustained for more
udt scan sde                     # read-only surface scan + health map
udt format sde --fs fat32        # FAT32 at any size, MBR/GPT, SD alignment
udt encrypt sde --fs exfat       # LUKS2 + filesystem
udt flash distro.iso.xz sde      # write + verify (.img/.iso/.gz/.xz/.zst)
udt backup sde stick.img.zst     # compressed image + sha256
udt wipe sde --mode random --verify
udt endurance sde -n 5           # burn-in: 5 full cycles, tracks speed + new bad sectors
udt batch probe --all -x sdb     # every external drive at once (duplicator mode)
udt batch flash os.img sdc sdd   # same image to many drives, each verified
udt history sde                  # past results for this exact drive
udt report sde                   # standalone HTML report with charts + surface map
udt carve sde ~/recovered        # recover deleted photos/videos/docs (read-only, PhotoRec-style)
```

Drives can be addressed by name (`sde`), path, serial number or udt fingerprint.
Every command supports `--json`. Exit code 2 means "the drive is fake/failing/mismatched".

Safety: the OS disk is always refused, internal disks need `--allow-internal`,
destructive commands require typing the device name, and an interrupted probe
restores your data (or use `udt recover`). Batch runs list every drive and need
you to type the drive count; `--exclude` keeps named drives out of `--all`.
Under sudo/pkexec, history and reports go to the invoking user's home.

Build: `cargo build --release` → `target/release/udt`. Raw device access needs root
(or membership in the `disk` group).

## GUI

`udt-gui` (egui) is a desktop front-end: drive cards with USB link speed and
red flags, a one-click **"Is this drive real?"** probe with a big verdict,
benchmark / verify / surface scan (with the surface map) / format / encrypt /
flash / backup / wipe, live MB/s graphs, and per-drive history.

```
cargo build -p udt -p udt-gui     # keep udt next to udt-gui (or put it on PATH)
./target/debug/udt-gui
```

The GUI runs unprivileged: discovery reads sysfs directly, and each operation runs
`udt … --json --progress-json` as a child, through `pkexec` when the device isn't
accessible to you (needs a polkit agent; not needed for image files or the `disk`
group). Destructive actions need the device name typed in, as on the CLI, and are
disabled for system disks. "Open image file…" lets you try everything on a plain file
(`truncate -s 1G test.img`).

`--progress-json` is a global CLI flag for front-ends: progress goes to stderr as JSON
lines `{"phase":…,"total":…,"pos":…,"note":…}`, and a `cancel` line on stdin stops the
operation gracefully (same as Ctrl-C).

See [ROADMAP.md](ROADMAP.md) for what's next (GUI, Windows/macOS, Windows-USB mode, SMART, …).
