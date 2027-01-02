//! Recognising multi-volume archive names and collecting a whole volume set.

use anyhow::{Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarCompression {
    None,
    Gzip,
    Bzip2,
    Xz,
    Lzma,
    Zstd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Zip,
    Rar,
    Tar(TarCompression),
    SevenZ,
}

/// Naming scheme of a volume set. Volumes of different schemes are never mixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// `a.z01 a.z02 … a.zip` (Info-ZIP / WinZip split). A lone `a.zip` is also this style.
    ZipZ,
    /// `a.zip.001 a.zip.002 …` (raw split)
    ZipNum,
    /// `a.part1.rar a.part2.rar …`
    RarPart,
    /// `a.rar.001 a.rar.002 …`
    RarNum,
    /// `a.rar a.r00 a.r01 …` (old style). A lone `a.rar` is also this style.
    RarOld,
    /// `a.tar`, `a.tar.gz`, `a.tgz`, `a.tar.bz2`, `a.tar.xz`, `a.tar.zst`, …
    TarSingle(TarCompression),
    /// `a.tar.001`, `a.tar.gz.001`, `a.tar.xz.001`, …
    TarNum(TarCompression),
    /// `a.7z`
    SevenZSingle,
    /// `a.7z.001 a.7z.002 …`
    SevenZNum,
}

impl Style {
    pub fn family(self) -> Family {
        match self {
            Style::ZipZ | Style::ZipNum => Family::Zip,
            Style::RarPart | Style::RarNum | Style::RarOld => Family::Rar,
            Style::TarSingle(c) | Style::TarNum(c) => Family::Tar(c),
            Style::SevenZSingle | Style::SevenZNum => Family::SevenZ,
        }
    }
}

#[derive(Debug)]
pub struct VolName {
    pub base: String,
    pub style: Style,
    /// Position in the set. For `ZipZ` the final `.zip` gets `u64::MAX`.
    pub order: u64,
}

fn digits(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

const TAR_EXTS: &[(&str, TarCompression)] = &[
    (".tar.gz", TarCompression::Gzip),
    (".tar.bz2", TarCompression::Bzip2),
    (".tar.xz", TarCompression::Xz),
    (".tar.lzma", TarCompression::Lzma),
    (".tar.zst", TarCompression::Zstd),
    (".tgz", TarCompression::Gzip),
    (".tbz2", TarCompression::Bzip2),
    (".tbz", TarCompression::Bzip2),
    (".txz", TarCompression::Xz),
    (".tlz", TarCompression::Lzma),
    (".tzst", TarCompression::Zstd),
    (".tar", TarCompression::None),
];

fn match_tar_ext(lower: &str) -> Option<(usize, TarCompression)> {
    for &(ext, comp) in TAR_EXTS {
        if let Some(stem) = lower.strip_suffix(ext) {
            return Some((stem.len(), comp));
        }
    }
    None
}

/// Classify a file name as a volume of some archive set (case-insensitive).
pub fn classify(name: &str) -> Option<VolName> {
    // ASCII lowercasing keeps byte offsets identical to `name`.
    let lower = name.to_ascii_lowercase();
    let base_of = |keep: usize| name[..keep].to_string();

    // *.zip.NNN / *.rar.NNN / *.7z.NNN / *.tar[.ext].NNN
    if let Some((head, tail)) = lower.rsplit_once('.')
        && let Some(n) = digits(tail)
    {
        if head.ends_with(".zip") {
            return Some(VolName {
                base: base_of(head.len() - 4),
                style: Style::ZipNum,
                order: n,
            });
        }
        if head.ends_with(".rar") {
            return Some(VolName {
                base: base_of(head.len() - 4),
                style: Style::RarNum,
                order: n,
            });
        }
        if head.ends_with(".7z") {
            return Some(VolName {
                base: base_of(head.len() - 3),
                style: Style::SevenZNum,
                order: n,
            });
        }
        if let Some((stem_len, comp)) = match_tar_ext(head) {
            return Some(VolName {
                base: base_of(stem_len),
                style: Style::TarNum(comp),
                order: n,
            });
        }
        return None;
    }
    // *.zip
    if let Some(stem) = lower.strip_suffix(".zip") {
        return Some(VolName {
            base: base_of(stem.len()),
            style: Style::ZipZ,
            order: u64::MAX,
        });
    }
    // *.7z
    if let Some(stem) = lower.strip_suffix(".7z") {
        return Some(VolName {
            base: base_of(stem.len()),
            style: Style::SevenZSingle,
            order: 0,
        });
    }
    // *.tar / *.tar.gz / *.tgz / *.tar.bz2 / *.tar.xz / *.tar.zst ...
    if let Some((stem_len, comp)) = match_tar_ext(&lower) {
        return Some(VolName {
            base: base_of(stem_len),
            style: Style::TarSingle(comp),
            order: 0,
        });
    }
    // *.rar and *.partN.rar
    if let Some(stem) = lower.strip_suffix(".rar") {
        if let Some((s2, tail)) = stem.rsplit_once('.')
            && let Some(n) = tail.strip_prefix("part").and_then(digits)
        {
            return Some(VolName {
                base: base_of(s2.len()),
                style: Style::RarPart,
                order: n,
            });
        }
        return Some(VolName {
            base: base_of(stem.len()),
            style: Style::RarOld,
            order: 0,
        });
    }
    // *.zNN / *.rNN
    if let Some((stem, tail)) = lower.rsplit_once('.') {
        if let Some(n) = tail.strip_prefix('z').and_then(digits) {
            return Some(VolName {
                base: base_of(stem.len()),
                style: Style::ZipZ,
                order: n,
            });
        }
        if let Some(n) = tail.strip_prefix('r').and_then(digits) {
            return Some(VolName {
                base: base_of(stem.len()),
                style: Style::RarOld,
                order: n + 1,
            });
        }
    }
    None
}

#[derive(Debug)]
pub struct VolumeSet {
    pub family: Family,
    pub style: Style,
    pub base: String,
    pub dir: PathBuf,
    pub vols: Vec<PathBuf>,
    pub total_size: u64,
}

/// Find every volume that belongs to the same set as `main` and validate the set.
pub fn discover(main: &Path) -> Result<VolumeSet> {
    if !main.is_file() {
        bail!("{}: not a file", main.display());
    }
    let fname = main
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("archive file name is not valid UTF-8"))?;
    let me = classify(fname).ok_or_else(|| {
        anyhow::anyhow!(
            "{fname}: not a recognised archive name (supported: .zip .z01 .zip.001 .rar .r00 .part1.rar .rar.001 .7z .7z.001 .tar .tar.gz .tgz .tar.bz2 .tar.xz .tar.zst)"
        )
    })?;
    // An empty (or "."/"..") base would make the output directory the archive
    // directory itself (`dir.join("") == dir`), so `--replace` would write
    // extracted files into the archive folder.
    if me.base.is_empty() || me.base == "." || me.base == ".." {
        anyhow::bail!(
            "{fname}: archive name has no base name; the output folder would be the archive directory itself"
        );
    }
    let dir = match main.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };

    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for ent in fs::read_dir(&dir)? {
        let ent = ent?;
        let Some(n) = ent.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(v) = classify(&n)
            && v.style == me.style
            && v.base.eq_ignore_ascii_case(&me.base)
            && ent.path().is_file()
        {
            found.push((v.order, ent.path()));
        }
    }
    found.sort();
    found.dedup_by_key(|(o, _)| *o);

    // Completeness check: a missing volume must never be discovered halfway through.
    let orders: Vec<u64> = found.iter().map(|(o, _)| *o).collect();
    let numbered: Vec<u64> = orders.iter().copied().filter(|&o| o != u64::MAX).collect();
    let (first, what) = match me.style {
        Style::ZipZ => (1, "z01, z02, …"),
        Style::ZipNum | Style::RarPart | Style::RarNum | Style::TarNum(_) | Style::SevenZNum => {
            (1, "001, 002, …")
        }
        Style::RarOld => (0, "rar, r00, r01, …"),
        Style::TarSingle(_) | Style::SevenZSingle => (0, "single archive"),
    };
    for (i, &o) in numbered.iter().enumerate() {
        if o != first + i as u64 {
            bail!(
                "volume set for '{}' has a gap or missing volume (expected {what} without holes)",
                me.base
            );
        }
    }
    if me.style == Style::ZipZ && !numbered.is_empty() && !orders.contains(&u64::MAX) {
        bail!("split ZIP '{}' is missing its final .zip volume", me.base);
    }

    let vols: Vec<PathBuf> = found.into_iter().map(|(_, p)| p).collect();
    let mut total = 0u64;
    for v in &vols {
        total = total
            .checked_add(fs::metadata(v)?.len())
            .ok_or_else(|| anyhow::anyhow!("archive volume set total size overflows u64"))?;
    }
    Ok(VolumeSet {
        family: me.style.family(),
        style: me.style,
        base: me.base,
        dir,
        vols,
        total_size: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_cases() {
        let c = |s| classify(s).map(|v| (v.base, v.style, v.order));
        assert_eq!(c("game.zip"), Some(("game".into(), Style::ZipZ, u64::MAX)));
        assert_eq!(c("game.Z03"), Some(("game".into(), Style::ZipZ, 3)));
        assert_eq!(c("game.zip.002"), Some(("game".into(), Style::ZipNum, 2)));
        assert_eq!(c("a.b.part01.rar"), Some(("a.b".into(), Style::RarPart, 1)));
        assert_eq!(c("game.rar"), Some(("game".into(), Style::RarOld, 0)));
        assert_eq!(c("game.r00"), Some(("game".into(), Style::RarOld, 1)));
        assert_eq!(c("game.RAR.001"), Some(("game".into(), Style::RarNum, 1)));
        assert_eq!(c("game.7z"), Some(("game".into(), Style::SevenZSingle, 0)));
        assert_eq!(c("game.7z.001"), Some(("game".into(), Style::SevenZNum, 1)));
        assert_eq!(
            c("src.tar.gz"),
            Some(("src".into(), Style::TarSingle(TarCompression::Gzip), 0))
        );
        assert_eq!(
            c("src.TXZ"),
            Some(("src".into(), Style::TarSingle(TarCompression::Xz), 0))
        );
        assert_eq!(
            c("src.tar.zst.002"),
            Some(("src".into(), Style::TarNum(TarCompression::Zstd), 2))
        );
        assert_eq!(c("readme.txt"), None);
    }
}
