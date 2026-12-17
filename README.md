ChecksumTool
============

Quickly check files against a hash, on Windows (Explorer) and Linux (GNOME
Files, a.k.a. Nautilus).

Right-click any file in Explorer or Files and choose **Checksum**. A small window shows the
file's name, size, MD5, SHA-1, SHA-256 and SHA-512. Copy the expected hash from
the download page: the matching digest turns **green**, the others **red**. The
window rechecks every time the clipboard changes, so you can leave it open and
copy several candidate hashes.

Double-click any value to copy it to the clipboard (that digest then shows
green, since the clipboard now holds it). Press Esc to close the window.

Several files
-------------

Select several files and choose **Checksum**, or right-click a folder: the
window lists every file (a folder's own files, not its subfolders) with the
same green and red matching. Explorer offers the menu entry for up to 15
selected files; for more, use the folder. Files has no such limit.

Publishing checksums
--------------------

**Save SHA256SUMS** writes the SHA-256 of every file listed to `SHA256SUMS` in
their folder, in the format `sha256sum` uses, so others can check a download
with:

```
sha256sum -c SHA256SUMS
```

It asks before replacing an existing `SHA256SUMS`. Files that couldn't be read
are left out, with a warning.

Verifying a download
--------------------

Choose **Checksum** on a checksum list on its own (`SHA256SUMS`, `SHA512SUMS`,
`MD5SUMS`, `*.sha256`, `*.md5`...) and it checks the files it names instead of
hashing the list, like `sha256sum -c`: each file shows OK, FAILED, Missing or
Can't read file, with the expected and actual digests, and a summary line
underneath. It reads the GNU format (`<hex>  name` and `<hex> *name`) and the
BSD one (`SHA256 (name) = <hex>`). The algorithm comes from the list's name
when it names one (`SHA256SUMS`, `x.md5`), otherwise from each digest's length
(`SHA2SUMS`, `CHECKSUMS`). Lists of algorithms the tool doesn't compute
(`B2SUMS`, `SHA384SUMS`...), and lists without any checksum line, are hashed
like any file.

The clipboard must hold the hex digest (either case). Spaces and line breaks
around it are ignored.

On Linux under Wayland (Fedora's default), only the focused window may read
the clipboard: copy the hash, then click the Checksum window, and it
rechecks. Under X11 it rechecks at once, as on Windows.

Install on Windows
------------------

Run `ChecksumToolSetup.exe` (it asks for administrator rights). It installs to
`C:\Program Files\ChecksumTool`, adds **Checksum** to the right-click menu of
files and folders, and adds **Checksum Tool** to Settings > Apps, where it can be
uninstalled. Running the setup again upgrades or reinstalls, even while a
Checksum window is open.

For scripted installs: `ChecksumToolSetup.exe /quiet`, and
`"C:\Program Files\ChecksumTool\uninstall.exe" /uninstall /quiet`.

To build the setup (the app is embedded in it):

```
windows\build-setup.cmd
```

This writes `target\release\ChecksumToolSetup.exe`.

Without the setup, `windows\install.cmd` / `windows\uninstall.cmd` add and
remove only the menu entries, for a `ChecksumTool.exe` in the same folder (run
them elevated).

Install on Linux (Fedora, GNOME Files)
--------------------------------------

The menu entry is a [nautilus-python](https://gitlab.gnome.org/GNOME/nautilus-python)
extension, and the window uses GTK 4 and libadwaita:

```
sudo dnf install nautilus-python gtk4-devel libadwaita-devel
linux/install.sh
nautilus -q
```

`install.sh` builds the release binary and installs, for the current user:

* `~/.local/bin/checksum-tool`,
* `~/.local/share/nautilus-python/extensions/checksum_tool.py` (the menu entry),
* a hidden `.desktop` file and an icon, for the window's name and icon.

`nautilus -q` restarts Files so it loads the extension. Set `PREFIX` to
install elsewhere (`PREFIX=/usr/local`); `linux/uninstall.sh` removes it all.
`checksum-tool -- <files or folders>` also works from a terminal.

Performance
-----------

* On Windows, a plain Win32 window with no runtime to load: the window is up
  almost at once. On Linux, a GTK 4 window that skips the D-Bus round trip of
  a single-instance app.
* The file is read once, in 1 MiB chunks shared by four hashing threads (one
  per digest), so a run takes as long as the slowest digest, not the sum of
  all four. Memory stays at 8 MiB whatever the file size.
* Without SHA-NI, SHA-256 is the slowest digest. Its round function is
  compiled a second time for BMI2 and chosen at runtime, which makes it about
  33% faster on CPUs that have BMI2 but not SHA-NI. CPUs with SHA-NI use the
  `sha2` crate's hardware path instead.

Measured on an i5-10600K (no SHA-NI) with a 2 GiB file already in the OS cache,
from launch to the last digest shown:

| | window shown | all four digests |
|---|---|---|
| Version 1 (C#) | ~115 ms | 23.1 s |
| Version 2 (Rust) | ~25 ms | 5.8 s |

`cargo run --release --example backend_bench` compares the digest backends
(RustCrypto, Windows CNG and the local SHA-256) on a Windows machine.

Development
-----------

```
core/      checksum_core: everything both platforms share. Hashing,
           checksum lists, SHA256SUMS, and `session`, the window's model:
           which files, their progress, every text and its colour.
windows/   ChecksumTool.exe (Win32), its setup, and the .cmd scripts.
linux/     checksum-tool (GTK 4), the Nautilus extension, install.sh.
```

A front end only draws what the session says and feeds it the hashing
thread's events and the clipboard's text, so the two windows behave alike
and the behaviour is tested once, in `core`.

```
cargo test --release --workspace
cargo clippy --release --workspace --all-targets
```

Both work on either platform: the other platform's front end builds as a
stub. To type-check the Windows code from Linux:
`rustup target add x86_64-pc-windows-gnu`, then
`cargo clippy --target x86_64-pc-windows-gnu --workspace --all-targets`
(the resource compiler, `x86_64-w64-mingw32-windres`, comes with
`mingw64-binutils`; `windows/setup` also needs `CHECKSUM_TOOL_EXE` pointing at
a built `ChecksumTool.exe`).

History
-------

Version 1 was a C# WinForms app (`ChecksumContextWindow`). Version 2 is a Rust
port with the same window, texts, layout and colours, and these fixes:

* Read-only files, and files another program has open for writing, are hashed.
  Version 1 asked for write access and stayed on "Loading..." forever.
* A read error mid-file shows "Can't read file" instead of "Loading...".
* Files of 0 to 9 bytes show "0 bytes" to "9 bytes", not "00 bytes" to "09 bytes".
* `&` in a file name is shown, not swallowed as a keyboard-shortcut marker.
* The window registers as a clipboard format listener. Version 1 joined the
  legacy clipboard-viewer chain without passing messages on, which could stop
  other viewers from seeing clipboard changes.
* A clipboard held open by another program no longer raises an unhandled-exception error.
* Text stays sharp at display scaling above 100% (per-monitor DPI aware).
* The window is wide enough to show a whole SHA-512 (version 1's 640 px cut it
  off).
* `install.cmd` quotes the file path, so paths with spaces work.
* Version 2.0 renames the executable to `ChecksumTool.exe` and adds a setup.
  The setup takes over version 1's right-click entry (same registry key).
  Version 1's own folder (`C:\Program Files\ChecksumContext`) is left alone.
