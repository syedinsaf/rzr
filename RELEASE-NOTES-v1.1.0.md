# What's New in **v1.1.0**

The **Live Progress** release. **v1.1.0** gives every extraction path real speed and ETA reporting instead of a flat `0 B/s`: new `ProgressReporter` / `LiveReporter` helpers stream live progress from the reverse extractors (ZIP, plain TAR, multi-block 7z) and the 7z fallback, with parallel batch boundaries carrying the true reclaimed byte count. Deferred `sync_all()` calls after parallel joins remove the filesystem-commit contention that made batches wait on the slowest sync (measured 0.4–1.9 s each on btrfs vs ~50 ms solo). The GUI now adopts each emitter's total outright, so the progress bar reaches 100% and the ETA denominator stays honest even when uncompressed totals exceed the compressed size seeded by the probe.

---

## CLI vs GUI - Which Should You Download?

Every release ships two separate apps built on the same engine:

- **CLI (`rzr`)** - **Command-Line Tool** (terminal). Best for scripts, servers, headless Linux, power users, and maximum automation (`rzr game.zip`, `rzr -k`, `rzr -n`). Tiny standalone binary with no graphics dependencies.
- **GUI (`rzr-gui`)** - **Desktop App** (windowed, GPU-accelerated via GPUI). Best if you want drag-and-drop, a browse button, live speed/ETA progress bars, and clickable toggles (`Keep Archive`, `Replace`, `Unrecoverable`, `Chunk`, `RAM`) without typing commands.

---

## Highlights

- **Live Progress Reporting (`src/io/progress.rs`)**:
  - `ProgressReporter` emits progress events with speed computed as the run's overall average (bytes consumed / wall-clock elapsed), gated behind a 100 ms minimum sample so decode-only burst rates are never published.
  - `LiveReporter` wraps it with a mutex for thread-safe use inside parallel rayon batches: strictly monotonic (workers finish out of order), 25 ms throttle matched to the GUI's 40 ms poll cycle, and `checkpoint()` for batch-boundary events carrying the true reclaimed count.
  - Six unit tests cover no-sender no-ops, resume accounting, monotonicity, throttling, and a regression test for burst-inflated speed from buffered writers.
- **Live Progress on Every Extraction Path (`src/formats/zip.rs`, `src/formats/tar.rs`, `src/formats/sevenz.rs`, `src/formats/rar.rs`, `src/lib.rs`)**:
  - ZIP / TAR / 7z reverse extractors report per-entry progress interpolated onto the archive-offset scale, with batch checkpoints carrying the true reclaimed count. Batches are capped at `min(workers, 4)` so small archives still emit progress events instead of one leap.
  - The 7z fallback (`extract_with_keep`) reports uncompressed bytes written with a 1 MiB reporting interval and 100 ms speed gate, giving the GUI a live speed/ETA for single-block, multi-stream, and `--keep` runs.
  - RAR multi-volume extraction uses `ProgressReporter` instead of ad-hoc `try_send`; the final volume's `freed_bytes` is no longer reported as 0 (it was read after removal).
  - The six synthetic `speed_bps: 0.0` events in `lib.rs` are removed; extractors now emit their own real progress, including the final event.
- **Deferred Syncing (`src/io/writer.rs`)**:
  - `OutSink::flush_and_into_file` flushes the buffered writer and returns the underlying `File` without syncing, so entries can be synced sequentially after a parallel batch joins. This preserves the durability contract (every entry durable before the journal save and truncation) without the contention that serialized concurrent `sync_all()` calls on the filesystem's commit path.
- **GUI Total Fix (`crates/rzr-gui/src/main.rs`)**:
  - The GUI no longer takes `max()` against the probe-seeded compressed `total_size`; it adopts the emitter's `total_bytes` outright. The 7z fallback reports uncompressed totals, which can exceed the compressed size, and the stale max left the bar just short of 100% and made the ETA denominator wrong. Every emitter sends a consistent total for the duration of a run.
- **v1.1.0**: version bumped to 1.1.0 for both crates.

---

## What's Changed

- **feat(io): add ProgressReporter and LiveReporter for live speed/ETA**
- **feat(io): add OutSink::flush_and_into_file for deferred syncing**
- **feat: live progress reporting for all extraction paths**
- **fix(gui): adopt emitter's total_bytes instead of stale max**
- **chore: bump to v1.1.0, ignore scratch files**

**Full Changelog**: https://github.com/syedinsaf/rzr/compare/v1.0.0...v1.1.0

---

## Download Guide - Pick the Right Build

| Platform | Architecture | CLI (`rzr`) | Desktop GUI (`rzr-gui`) | Notes |
| --- | --- | --- | --- | --- |
| 🪟 Windows | x86_64 (MSVC) | ⬇️ [rzr-1.1.0-windows-msvc-x86_64.zip](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-1.1.0-windows-msvc-x86_64.zip) | ⬇️ [rzr-gui-1.1.0-windows-msvc-x86_64.zip](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-gui-1.1.0-windows-msvc-x86_64.zip) | ⭐ Recommended for Windows x64 |
| 🪟 Windows | ARM64 (MSVC) | ⬇️ [rzr-1.1.0-windows-msvc-arm64.zip](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-1.1.0-windows-msvc-arm64.zip) | ⬇️ [rzr-gui-1.1.0-windows-msvc-arm64.zip](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-gui-1.1.0-windows-msvc-arm64.zip) | Native for Snapdragon X / Copilot+ PCs |
| 🪟 Windows | x86_64 (MinGW / GNU) | ⬇️ [rzr-1.1.0-windows-gnu-x86_64.zip](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-1.1.0-windows-gnu-x86_64.zip) | - *(CLI only)* | Only if you explicitly need MinGW |
| 🐧 Linux | x86_64 (glibc) | ⬇️ [rzr-1.1.0-linux-x86_64.tar.gz](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-1.1.0-linux-x86_64.tar.gz) | ⬇️ [rzr-gui-1.1.0-linux-x86_64.tar.gz](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-gui-1.1.0-linux-x86_64.tar.gz) | Runtime deps unchanged |
| 🐧 Linux | x86_64 (static / musl) | ⬇️ [rzr-1.1.0-linux-static-x86_64.tar.gz](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-1.1.0-linux-static-x86_64.tar.gz) | - *(CLI only)* | ⭐ Fully portable, zero-dependency CLI binary |
| 🐧 Linux | ARM64 (aarch64) | ⬇️ [rzr-1.1.0-linux-arm64.tar.gz](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-1.1.0-linux-arm64.tar.gz) | - *(CLI only)* | ARM servers, SBCs |
| 🍎 macOS | Apple Silicon (ARM64) | ⬇️ [rzr-1.1.0-macos-arm64.tar.gz](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-1.1.0-macos-arm64.tar.gz) | ⬇️ [rzr-gui-1.1.0-macos-arm64.tar.gz](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-gui-1.1.0-macos-arm64.tar.gz) | ⭐ M-series Macs *(if Gatekeeper blocks: `xattr -d com.apple.quarantine`)* |
| 🍎 macOS | Intel (x86_64) | ⬇️ [rzr-1.1.0-macos-x86_64.tar.gz](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-1.1.0-macos-x86_64.tar.gz) | ⬇️ [rzr-gui-1.1.0-macos-x86_64.tar.gz](https://github.com/syedinsaf/rzr/releases/download/v1.1.0/rzr-gui-1.1.0-macos-x86_64.tar.gz) | Intel-based Macs *(if Gatekeeper blocks: `xattr -d com.apple.quarantine`)* |

---

## Integrity & Verification

Verify the compressed archives using the master `checksums.txt` file attached to this release:

```bash
# Verify downloaded archive
sha256sum -c checksums.txt

# Verify extracted binary integrity
sha256sum -c *.sha256
```