<!-- markdownlint-configure-file {
  "MD033": false,
  "MD041": false
} -->

<div align="center">

# RZR (`rzr`)

RZR (razor) is a SIMD + adaptive RAM-streaming archive extractor that frees consumed archive blocks as it unpacks — so a 180 GiB archive that unpacks to 200 GiB needs ~200 GiB of free space instead of 380 GiB.

[![CI](https://img.shields.io/github/actions/workflow/status/syedinsaf/rzr/ci.yml?style=for-the-badge&logo=githubactions&logoColor=white&color=rust)](https://github.com/syedinsaf/rzr/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/syedinsaf/rzr?include_prereleases&style=for-the-badge&logo=github&logoColor=white&color=rust)](https://github.com/syedinsaf/rzr/releases)
[![Downloads](https://img.shields.io/github/downloads/syedinsaf/rzr/total?style=for-the-badge&logo=github&logoColor=white&color=rust)](https://github.com/syedinsaf/rzr/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-brightgreen?style=for-the-badge&logo=github&logoColor=white)](LICENSE)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-rust?style=for-the-badge)

[Download](https://github.com/syedinsaf/rzr/releases) •
[Usage](#usage) •
[Build](#build) •
[Safety](#safety)

</div>

---

> [!WARNING]
> **By default, the source archive is DESTROYED as it is extracted.**  
> Keep a backup if it is your only copy, or pass `-k` / `--keep` (or toggle **Keep Archive: ON** in `rzr-gui`) for non-destructive extraction.  
> When interrupted in a resumable mode, a CRC32-protected crash-recovery journal (`..<name>.rzr.journal`) is saved so you can re-run to continue.

## Why RZR?

Traditional extractors (`unzip`, `7z`, WinRAR) require enough free space for **both** the archive and the extracted files at the same time. RZR reclaims space continuously while streaming:

- **O(1) hole punching (automatic when supported):** Frees consumed chunks in place without shifting data:
  - **Windows (NTFS / ReFS):** `FSCTL_SET_SPARSE` + `FSCTL_SET_ZERO_DATA` + `FILE_FLAG_SEQUENTIAL_SCAN`
  - **Linux (ext4 / Btrfs / XFS / F2FS / tmpfs):** `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` + `posix_fadvise(DONTNEED)`
  - **macOS (APFS):** `fcntl(F_PUNCHHOLE)` + `F_RDAHEAD`
- **O(1) reverse tail truncation (default for multi-entry ZIP, plain `.tar`, and multi-block `.7z`, and automatic fallback on FAT32 / exFAT or `--reverse`):** Extracts entries/blocks in parallel batches (`rayon`) from the end backward, `sync_all()`s extracted files to disk, updates an atomic CRC32 crash-recovery journal, and shrinks the archive with `set_len()`.
- **Shift-and-truncate fallback:** Used automatically when neither hole punching nor reverse truncation applies.
- **SIMD & adaptive RAM streaming:** Runtime AVX-512 / AVX2 non-temporal copies, 8-block pipelined AES-NI CTR decryption, `zlib-rs` SIMD deflate, `crc32fast`, `mimalloc`, and an auto-sized async read-ahead / write-behind ring (`--ram-budget`, scaling down to 16 MiB SSD streaming when free RAM is tight).

Whole volumes are deleted as soon as they are exhausted; the final volume is deleted only after extraction and integrity checks succeed.

## Benchmarks

> [!NOTE]
> These numbers were measured with **rzr 0.9.1** (pre-1.0). They are kept for
> reference only; they have **not** been re-measured on the current 1.2.0
> build and should not be quoted as current performance. Re-measure with
> `test-data/make_benchmarks.py` (below) before citing them.

Measured on Windows 11 (Build 26300, NTFS), AMD Ryzen 9 9950X3D (16C/32T), 64 GiB RAM, Crucial T500 4TB NVMe SSD (`CT4000T500SSD3`), with `sync_all()` and `sync_dir()` enabled:

- **Methodology:** Warm OS page cache, fresh archive copy per run, 2 timed runs averaged per workload (`rzr -y`). No baseline extractors (`unzip`, `7z`, `tar`) were measured alongside, so the table shows absolute times only. For a fair comparison, time the same workload with each tool on a fresh copy and report the median of ≥ 5 runs.
- **Payload:** Mixed-entropy data (50% random + 50% repeating pattern), 8 × 192 MiB files (1.5 GiB) for large-file tests; 2,000 × 128 KiB files (250 MiB) for small-file tests; 4 × 192 MiB files (768 MiB) for AES-256 ZIP

| Workload | Time (`rzr 0.9.1`, warm cache) | Throughput |
|---|---|---|
| **Deflate ZIP (1.5 GiB)** | **0.577 s** | 2,663.7 MiB/s |
| **Stored ZIP (1.5 GiB)** | **0.734 s** | 2,093.5 MiB/s |
| **2,000 Small Files (250 MiB)** | **0.766 s** | 326.4 MiB/s |
| **AES-256 ZIP (768 MiB)** | **0.405 s** | 1,897.7 MiB/s |
| **Plain TAR (1.5 GiB)** | **0.566 s** | 2,712.0 MiB/s |
| **TAR.GZ (1.5 GiB)** | **1.332 s** | 1,152.9 MiB/s |
| **Multi-block 7z (1.5 GiB)** | **0.560 s** | 2,744.3 MiB/s |

The 56 GiB runs below are **cold-cache** (archive larger than the 64 GiB RAM
page cache could hold, so sustained disk throughput dominates) on `D:\`, 8 × 7 GiB
files, single timed run each, `rzr 0.9.1`:
- **Deflate ZIP (56 GiB):** `45.44 s` (`1,261.9 MiB/s`)
- **Stored ZIP (56 GiB):** `52.29 s` (`1,096.5 MiB/s`)
- **Plain TAR (56 GiB):** `50.40 s` (`1,137.7 MiB/s`)

### Reproducing the workloads

`test-data/make_benchmarks.py` generates the payloads deterministically
(fixed seeds) and packs them into the formats above:

```sh
python3 test-data/make_benchmarks.py --out bench --large   # 1.5 GiB / 768 MiB / 250 MiB
python3 test-data/make_benchmarks.py --out bench --huge    # 56 GiB (needs ~56 GiB free)
```

The 7z workload needs `pip install py7zr`; the AES-256 workload needs
`pip install zip`. Then time each archive with a fresh copy per run and
report the median of ≥ 5 runs, e.g. `time rzr -y bench/deflate-1.5gib.zip`.

## Supported Formats

| Format | Volume styles | Codecs / Encryption |
|---|---|---|
| **ZIP** | `.zip`, `.z01` + `.zip`, `.zip.001` | Stored, Deflate, Deflate64, BZip2, LZMA, Zstd; ZipCrypto & WinZip AES (128/192/256-bit, AE-1/AE-2) |
| **7z** | `.7z`, `.7z.001` | Standard 7z codecs (LZMA/LZMA2, BZip2, Deflate, PPMd, Zstd, LZ4, Brotli) & AES-256 encrypted archives |
| **TAR** | `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz`/`.tbz2`, `.tar.xz`/`.txz`, `.tar.lzma`/`.tlz`, `.tar.zst`/`.tzst`, plus `.tar*.001` splits | Uncompressed and single-stream compressed tarballs |
| **RAR** | `.rar`, `.part1.rar`, `.r00`, `.rar.001` | Extracted via the external `unrar` / WinRAR `UnRAR.exe` CLI |

## Desktop GUI (`rzr-gui`)

RZR includes an experimental GPU-accelerated desktop app (`crates/rzr-gui`) powered by [GPUI](https://www.gpui.dev/):

- Drag-and-drop or browse any archive/split volume
- Live progress, freed-bytes, speed, ETA, and console log
- Password field with copy/paste/selection/show-hide + **Verify** pre-flight button
- **Chunk**, **RAM**, **Keep Archive**, **Replace**, and **Unrecoverable** controls with persisted settings and hover hints

## Download & Verify

Prebuilt CLI (`rzr-1.2.0-<platform>`) and desktop GUI (`rzr-gui-1.2.0-<platform>`) archives are published on [GitHub Releases](https://github.com/syedinsaf/rzr/releases):

- **Windows:** `windows-msvc-x86_64.zip`, `windows-msvc-arm64.zip`, `windows-gnu-x86_64.zip` *(CLI only)*
- **Linux:** `linux-x86_64.tar.gz`, `linux-static-x86_64.tar.gz` *(CLI only)*, `linux-arm64.tar.gz` *(CLI only)*
- **macOS:** `macos-arm64.tar.gz`, `macos-x86_64.tar.gz`

Each release includes `checksums.txt` and per-archive `.sha256` files (`sha256sum -c *.sha256`).

### Linux GUI Runtime Dependencies

If `rzr-gui` fails to start on Linux due to missing shared libraries or Vulkan:

```sh
# Arch Linux
sudo pacman -S libxkbcommon libxkbcommon-x11 wayland libxcb vulkan-icd-loader fontconfig

# Ubuntu / Debian
sudo apt install libxkbcommon0 libxkbcommon-x11-0 libwayland-client0 libxcb1 libvulkan1 libfontconfig1

# Fedora
sudo dnf install libxkbcommon libxkbcommon-x11 libwayland-client libxcb vulkan-loader fontconfig
```

On VMs without a hardware GPU, install `vulkan-swrast` (Arch) or `mesa-vulkan-drivers` (Ubuntu/Debian/Fedora) for software Vulkan, or use the zero-dependency `linux-static-x86_64` CLI binary.

## Build

Requires Rust (`rust-version = 1.101`, edition 2024):

```sh
# CLI only
cargo lite
# binary: target/release/rzr (rzr.exe on Windows)

# CLI + Desktop GUI
cargo full
# binaries: target/release/rzr and target/release/rzr-gui (.exe on Windows)

# GUI only (built with `--profile gui-release`, panic = "unwind" so
# in-process extraction panics are catchable instead of aborting the app)
cargo gui
# binary: target/gui-release/rzr-gui (.exe on Windows)
```

For `.rar` archives, install `unrar` or WinRAR (`rzr --install-unrar`, `sudo pacman -S unrar`, `sudo apt install unrar`, or `winget install RARLab.WinRAR` on Windows; `UnRAR.exe` is auto-detected from `PATH`, the executable directory, `./unrar.exe`, `%LOCALAPPDATA%\rzr\unrar`, or standard WinRAR install folders, or you can pass `--unrar PATH`).

## Usage

```sh
rzr game.zip                    # single zip
rzr game.z01                    # split zip (any volume works: .z01, .zip, .zip.001)
rzr -c 256M -p secret game.zip.001
rzr game.part1.rar              # rar / multi-volume rar (via unrar)
rzr archive.7z.001              # split 7z
rzr backup.tar.zst              # compressed tar
rzr --reverse big.zip           # O(1) tail truncation + journal
rzr -k game.zip                 # non-destructive extraction (keep source archive)
rzr -n game.zip                 # dry run: list volumes, run pre-flight checks, change nothing
```

Output is written next to the archive in a folder named after it (`game.zip` → `game/`).

Terminal output is colored when stderr is a terminal: errors are red, destructive `DELETED` warnings are yellow, and the in-place progress bar is cyan with a green freed-bytes count. Set `NO_COLOR` to disable colors, or `FORCE_COLOR` to enable them when piping. Piped output (logs, scripts) is always plain.

**When to tune `chunk` and `ram`:** Leave both at their defaults for normal use. Lower `--chunk-size` (e.g. `16M` or `4M`) if free disk space is razor-thin so space is reclaimed more often, or raise it (`256M`–`512M`) on large NVMe archives with headroom to reduce punch syscalls. Lower `--ram-budget` (`16M`–`64M`) on low-RAM VMs/containers, or raise it (`512M`–`2G`) on high-RAM desktops for larger read-ahead/write-behind bursts.

### Options

| Option | Description |
|---|---|
| `-c, --chunk-size <SIZE>` | Read buffer / reclaim granularity (`64M`, `512M`, `1G`, or bytes; min `64K`, max `4G`, default `64M`) |
| `--ram-budget <SIZE>` | Total RAM streaming budget for read-ahead and write-behind pools (`16M`–`4G`, auto-tuned from free RAM) |
| `-p, --password <PASSWORD>` | Archive password (also read from `$RZR_PASSWORD`) |
| `-y, --yes` | Start extraction without interactive confirmation |
| `-n, --dry-run` | List discovered volumes, run pre-flight checks, and exit without modifying anything |
| `-v, --verbose` | Print every extracted entry |
| `--unrar <PATH>` | Path to `unrar` executable (auto-detected from `PATH` / WinRAR `UnRAR.exe` / `./unrar.exe`, or override) |
| `--no-punch` | Disable hole punching (uses O(1) reverse truncation when possible, otherwise shift-and-truncate) |
| `--reverse` | Prefer O(1) reverse tail truncation + entry-level crash-recovery journal (ZIP, plain TAR, multi-block 7z) |
| `-k, --keep` | Keep the source archive intact instead of deleting/freeing consumed blocks |
| `--allow-unrecoverable` | Allow destructive extraction on non-resumable archives (compressed TAR, single-file/link/sparse plain TAR, solid 7z, RAR, single-entry compressed/encrypted ZIP) |
| `--replace` | Overwrite existing files if the destination folder is not empty |
| `--ignore-space` | Skip the pre-flight free disk space check (ZIP, 7z, plain TAR, RAR) |
| `--install-unrar` | Install `unrar` via your package manager (or fall back to RARLab's standalone `UnRAR.exe` on Windows) and exit |

## Safety

- **Pre-flight validation & capacity check:** Verifies ZIP Central Directory/volume layout, 7z headers/password, plain TAR headers, `unrar` availability/listing, non-empty output-folder overwrite protection (`--replace` required), and available disk space (`free + reclaimable >= extracted + max(chunk, largest_entry_or_block)`) before prompting or freeing any archive bytes.
- **Path-traversal protection:** Refuses `../` and absolute entry paths.
- **Integrity checks:** Verifies CRC32 / WinZip AE-2 HMAC and uncompressed sizes before deleting the final volume.
- **Crash recovery:** Saves atomic CRC32-protected journals for resumable ZIP, plain TAR, and multi-block 7z extractions.

## License

[Apache-2.0](LICENSE)

## Disclaimer

Use at your own risk. Keep backups of irreplaceable archives whenever possible; the author and contributors are not responsible for data loss resulting from misuse, hardware failure, or interrupted non-resumable extractions.
