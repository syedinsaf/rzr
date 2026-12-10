# RZR (`rzr`)

Extract huge **ZIP**, **RAR**, **7z**, and **TAR** archives on a nearly-full disk by freeing each part of the archive as soon as it has been extracted—so you need roughly `archive size + one chunk` of free space instead of `2 × archive size`.

> **Warning: the source archive is destroyed as it is extracted.**  
> Keep a backup if it is your only copy. When interrupted in a resumable mode, a crash-recovery journal (`..<name>.rzr.journal`) is saved so you can re-run the same command to continue.

## Supported Formats

| Format | Volume styles | Codecs / Encryption |
|---|---|---|
| **ZIP** | `.zip`, `.z01` + `.zip`, `.zip.001` | Stored, Deflate, Deflate64, BZip2, LZMA, Zstd; ZipCrypto & WinZip AES (128/192/256-bit, AE-1/AE-2) |
| **7z** | `.7z`, `.7z.001` | Standard 7z codecs (LZMA/LZMA2, BZip2, Deflate, PPMd, Zstd, LZ4, Brotli) & AES-256 encrypted archives |
| **TAR** | `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz`/`.tbz2`, `.tar.xz`/`.txz`, `.tar.lzma`/`.tlz`, `.tar.zst`/`.tzst`, plus `.tar*.001` splits | Uncompressed and single-stream compressed tarballs |
| **RAR** | `.rar`, `.part1.rar`, `.r00`, `.rar.001` | Extracted via the external `unrar` / WinRAR `UnRAR.exe` CLI |

## Performance & Space Reclamation

- **SIMD-accelerated hot paths:** Runtime AVX-512 / AVX2 non-temporal streaming copies, 8-block pipelined AES-NI CTR decryption, `zlib-rs` SIMD deflate, `crc32fast` PCLMULQDQ/AVX2 CRC32, and `mimalloc`.
- **Adaptive RAM streaming (with low-RAM SSD fallback):** Automatically queries available physical RAM to size the async read-ahead and write-behind rings (up to 512 MiB by default, or set `--ram-budget`), shrinking cleanly when free RAM is tight so SSD streaming stays fast without swap lag.
- **O(1) hole punching (default when supported):**
  - **Linux:** `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` + `posix_fadvise(DONTNEED)`, plus `FALLOC_FL_KEEP_SIZE` output extent preallocation
  - **Windows (NTFS / ReFS):** `FSCTL_SET_SPARSE` + `FSCTL_SET_ZERO_DATA` + `FILE_FLAG_SEQUENTIAL_SCAN`
  - **macOS (APFS):** `fcntl(F_PUNCHHOLE)` + `F_RDAHEAD`
- **O(1) reverse tail truncation (`--reverse`, or auto-selected when hole punching is unavailable):**  
  For ZIP, plain `.tar`, and multi-block `.7z` archives (for example on FAT32/exFAT or with `--no-punch`), entries/blocks are extracted from the end backward and the archive is shrunk with `set_len()`, backed by an atomic CRC-checked crash-recovery journal.
- **Shift-and-truncate fallback:** Used automatically when neither hole punching nor reverse truncation applies.

Whole volumes are deleted as soon as they are exhausted; the final volume is deleted only after extraction succeeds.

## Build

Requires Rust (`rust-version = 1.100`, edition 2024):

```sh
cargo build --release
# binary: target/release/rzr (rzr.exe on Windows)
```

For `.rar` archives, install `unrar` or WinRAR (`sudo pacman -S unrar`, `sudo apt install unrar`, or `winget install RARLab.WinRAR` on Windows; `UnRAR.exe` is auto-detected from `PATH`, the executable directory, `./unrar.exe`, or standard WinRAR install folders, or you can pass `--unrar PATH`).

## Usage

```sh
rzr game.zip                    # single zip
rzr game.z01                    # split zip (any volume works: .z01, .zip, .zip.001)
rzr -c 256M -p secret game.zip.001
rzr game.part1.rar              # rar / multi-volume rar (via unrar)
rzr archive.7z.001              # split 7z
rzr backup.tar.zst              # compressed tar
rzr --reverse big.zip           # O(1) tail truncation + journal
rzr -n game.zip                 # dry run: list volumes, run pre-flight checks, change nothing
```

Output is written next to the archive in a folder named after it (`game.zip` → `game/`).

### Options

- `-c, --chunk-size <SIZE>`: Read buffer / reclaim granularity (`64M`, `512M`, `1G`, or bytes; min `64K`, max `4G`, default `64M`)
- `--ram-budget <SIZE>`: Total RAM streaming budget for read-ahead and write-behind pools (`16M`–`4G`, auto-tuned from free RAM by default)
- `-p, --password <PASSWORD>`: Archive password (also read from `$RZR_PASSWORD`)
- `-y, --yes`: Start extraction without interactive confirmation
- `-n, --dry-run`: List discovered volumes, run pre-flight checks, and exit without modifying anything
- `-v, --verbose`: Print every extracted entry
- `--unrar <PATH>`: Path to `unrar` executable (auto-detected from `PATH` / WinRAR `UnRAR.exe` / `./unrar.exe`, or override manually)
- `--no-punch`: Disable hole punching (uses O(1) reverse truncation when possible, otherwise shift-and-truncate)
- `--reverse`: Prefer O(1) reverse tail truncation + entry-level crash-recovery journal (ZIP, plain TAR, multi-block 7z)

## Safety

- **Pre-flight validation:** Verifies ZIP directory/volume layout, 7z headers/password, and `unrar` availability before prompting or freeing any archive bytes.
- **Path-traversal protection:** Refuses `../` and absolute entry paths.
- **Integrity checks:** Verifies CRC32 / WinZip AE-2 HMAC and uncompressed sizes before deleting the final volume.
- **Crash recovery:** Saves atomic CRC32-protected journals for resumable ZIP, plain TAR, and multi-block 7z extractions.

## License

[Apache-2.0](LICENSE)
