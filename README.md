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
udt smart sdf                    # SMART health for USB SSD/HDD enclosures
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
benchmark / verify / surface scan (with the surface map) / endurance (per-cycle
table and speed chart) / hash / format / encrypt / flash / backup / wipe /
probe recovery, live MB/s graphs (points/s during probes, IOPS for random I/O),
per-drive history, HTML report export, and an image inspector.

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

Reports and image inspection run in-process as you (no root). Backups, kept
`verify --keep` test files and probe recovery files are handed back to you
(chowned to `PKEXEC_UID`/`SUDO_UID`) rather than left owned by root.

### Installing (polkit policy, menu entry)

```
install -Dm755 target/release/udt     /usr/bin/udt
install -Dm755 target/release/udt-gui /usr/bin/udt-gui
install -Dm644 packaging/linux/org.udt.policy  /usr/share/polkit-1/actions/org.udt.policy
install -Dm644 packaging/linux/udt-gui.desktop /usr/share/applications/udt-gui.desktop
install -Dm644 assets/icon.svg /usr/share/icons/hicolor/scalable/apps/udt-gui.svg
```

The policy defines the action `org.udt.run` for exactly `/usr/bin/udt`
(`org.freedesktop.policykit.exec.path`), so the password prompt says
"Authentication is required to test or modify a storage device" instead of
pkexec's generic message. It uses `auth_admin_keep`: after you authenticate
once, polkit remembers it for a few minutes (about five by default) in your
login session, so back-to-back operations don't ask again. That only works if
every run uses the same action, so the GUI always hands pkexec the literal
`/usr/bin/udt` (even when it found the CLI as `/bin/udt` or through a symlink).
When the policy is installed and `/usr/bin/udt` exists, the GUI prefers it over
a `udt` next to `udt-gui`; the "use /usr/bin/udt" checkbox in the top bar
switches between the two (a development `target/debug/udt` falls back to the
generic pkexec action, which prompts every time on most distributions).

`--progress-json` is a global CLI flag for front-ends: progress goes to stderr as JSON
lines `{"phase":…,"total":…,"pos":…,"note":…}`, and a `cancel` line on stdin stops the
operation gracefully (same as Ctrl-C).

See [ROADMAP.md](ROADMAP.md) for what's next (GUI, Windows/macOS, Windows-USB mode, SMART, …).

## Support this project

`udt` is free and built in spare time. If it helps you, you can chip in on [Ko-fi](https://ko-fi.com/gabemurk).

Donations pay for:

- test hardware: fake sticks, odd SD cards and USB enclosures with untested bridge chips
- hosting and CI for Windows and macOS builds
- AI tokens and credits for reviewing the code that can erase data
- time to work on it

Got a fake or strange drive to give? Open an issue to offer hardware. No hardware needed to help: attach the output of `udt info <dev> --json` and `udt report <dev>` to an issue.
