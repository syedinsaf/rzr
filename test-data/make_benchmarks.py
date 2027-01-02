#!/usr/bin/env python3
"""Reproduce the benchmark workloads described in README.md.

Generates deterministic mixed-entropy payloads (50% random + 50% repeating
pattern) and packs them into the archive formats the README tables use:

  * deflate ZIP (1.5 GiB / 56 GiB), stored ZIP (1.5 GiB / 56 GiB)
  * 2,000 small files (250 MiB) as ZIP
  * AES-256 ZIP (768 MiB, AE-1 via the `zip` package's AES support)
  * plain TAR (1.5 GiB / 56 GiB), TAR.GZ (1.5 GiB)
  * multi-block 7z (1.5 GiB, one block per file)

Usage:
    python3 test-data/make_benchmarks.py --out DIR [--large] [--huge]

    --large  generate the 1.5 GiB / 768 MiB / 250 MiB workloads
    --huge   generate the 56 GiB workloads (8 x 7 GiB files; needs ~56 GiB
             of free space for the archive plus the payload staging)

The generators are deterministic (fixed seed), so two runs with the same
arguments produce byte-identical payloads. Archive bytes differ only where
the packer embeds timestamps; timing results are unaffected.
"""

import argparse
import os
import random
import sys
import tarfile
import zipfile
from pathlib import Path

# 50% random + 50% repeating pattern, matching the README payload description.
# The pattern block repeats every 64 KiB so deflate still compresses well
# while the random half defeats naive "compressible only" biases.
_PATTERN = bytes(range(256)) * 256  # 64 KiB repeating pattern
_CHUNK = 1 << 20  # 1 MiB write granularity


def mixed_entropy_file(path: Path, size: int, seed: int) -> None:
    """Write `size` bytes of mixed-entropy data to `path`."""
    rng = random.Random(seed)
    with path.open("wb") as f:
        remaining = size
        block_index = 0
        while remaining > 0:
            n = min(_CHUNK, remaining)
            buf = bytearray(n)
            # Alternate random / pattern halves per 64 KiB segment.
            for off in range(0, n, 65536):
                seg = min(65536, n - off)
                if block_index % 2 == 0:
                    buf[off : off + seg] = rng.randbytes(seg)
                else:
                    start = (block_index // 2) * 65536 % len(_PATTERN)
                    buf[off : off + seg] = (
                        _PATTERN[start:] + _PATTERN
                    )[:seg]
                block_index += 1
            f.write(buf)
            remaining -= n


def make_zip(out: Path, files: list[tuple[str, Path]], compression: int) -> None:
    with zipfile.ZipFile(out, "w", compression=compression) as z:
        for name, src in files:
            z.write(src, name)


def make_tar(out: Path, files: list[tuple[str, Path]], gzip: bool) -> None:
    mode = "w:gz" if gzip else "w"
    with tarfile.open(out, mode, format=tarfile.GNU_FORMAT) as t:
        for name, src in files:
            t.add(src, arcname=name)


def make_7z(out: Path, files: list[tuple[str, Path]]) -> None:
    """Multi-block 7z via the `py7zr` package (one solid block per file)."""
    import py7zr  # type: ignore

    with py7zr.SevenZipFile(out, "w") as z:
        for name, src in files:
            z.write(src, name)


def aes256_zip(out: Path, files: list[tuple[str, Path]], password: str) -> None:
    """AES-256 (AE-1) ZIP via the third-party `zip` package (stdlib `zipfile`
    has no AES support). Exits with an install hint if it is unavailable."""
    try:
        import zip as zip_aes  # type: ignore
    except ImportError as e:
        sys.exit(
            f"need the `zip` package for AES-256 ZIP generation: {e}\n"
            "pip install zip  (or skip the AES workload)"
        )
    with zip_aes.ZipFile(out, "w", compression=zip_aes.ZIP_DEFLATED) as z:
        z.set_password(password)
        for name, src in files:
            z.write(src, name, password=password)


def gen_files(stage: Path, specs: list[tuple[str, int, int]]) -> list[tuple[str, Path]]:
    """Create staged payload files: (arcname, size, seed) -> [(arcname, path)]."""
    stage.mkdir(parents=True, exist_ok=True)
    out = []
    for name, size, seed in specs:
        path = stage / name
        if not path.exists() or path.stat().st_size != size:
            mixed_entropy_file(path, size, seed)
        out.append((name, path))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path, help="output directory")
    ap.add_argument("--large", action="store_true", help="1.5 GiB / 768 MiB / 250 MiB workloads")
    ap.add_argument("--huge", action="store_true", help="56 GiB workloads (8 x 7 GiB)")
    args = ap.parse_args()

    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    stage = out / "_stage"

    if args.large:
        big = gen_files(stage, [(f"big_{i}.bin", 192 << 20, 1000 + i) for i in range(8)])
        make_zip(out / "deflate-1.5gib.zip", big, zipfile.ZIP_DEFLATED)
        make_zip(out / "stored-1.5gib.zip", big, zipfile.ZIP_STORED)
        make_tar(out / "plain-1.5gib.tar", big, gzip=False)
        make_tar(out / "targz-1.5gib.tar.gz", big, gzip=True)
        try:
            make_7z(out / "multi-block-1.5gib.7z", big)
        except ImportError:
            print("py7zr not installed; skipping 7z workload (pip install py7zr)", file=sys.stderr)

        small = gen_files(stage, [(f"small_{i:04}.bin", 128 << 10, 2000 + i) for i in range(2000)])
        make_zip(out / "small-files-250mib.zip", small, zipfile.ZIP_DEFLATED)

        aes_files = gen_files(stage, [(f"aes_{i}.bin", 192 << 20, 3000 + i) for i in range(4)])
        aes256_zip(out / "aes256-768mib.zip", aes_files, password="benchmark")

    if args.huge:
        huge = gen_files(stage, [(f"huge_{i}.bin", 7 << 30, 4000 + i) for i in range(8)])
        make_zip(out / "deflate-56gib.zip", huge, zipfile.ZIP_DEFLATED)
        make_zip(out / "stored-56gib.zip", huge, zipfile.ZIP_STORED)
        make_tar(out / "plain-56gib.tar", huge, gzip=False)

    print(f"workloads written under {out} (staging dir: {stage})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())