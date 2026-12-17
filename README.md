ChecksumTool
============

Quickly check files against a hash.

Right-click any file in Explorer and choose **Checksum**. A small window shows the
file's name, size, MD5, SHA-1, SHA-256 and SHA-512. Copy the expected hash from
the download page: the matching digest turns **green**, the others **red**. The
window rechecks every time the clipboard changes, so you can leave it open and
copy several candidate hashes.

The clipboard must hold exactly the hex digest (either case, no spaces or line
breaks).

Install
-------

```
cargo build --release
```

Copy `target\release\ChecksumContextWindow.exe`, `install.cmd` and
`uninstall.cmd` to a folder (for example `C:\Program Files\ChecksumContext`),
then run `install.cmd` from an elevated prompt. `uninstall.cmd` removes the
menu entry.

The executable keeps the name of the earlier C# version, so it can replace that
build in place.

Performance
-----------

* Plain Win32 window with no runtime to load: the window is up almost at once.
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
(RustCrypto, Windows CNG and the local SHA-256) on the current machine.

Development
-----------

```
cargo test --release
cargo clippy --release --all-targets
```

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
* `install.cmd` quotes the file path, so paths with spaces work.
