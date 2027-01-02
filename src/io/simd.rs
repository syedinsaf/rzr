//! Runtime SIMD acceleration and adaptive RAM streaming budget helpers.

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;
use std::sync::{LazyLock, Mutex, OnceLock};

/// Copies at least this large use non-temporal (streaming) stores on x86_64 AVX2/AVX-512.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) const NT_THRESHOLD: usize = 1_048_576;

#[cfg(target_arch = "x86_64")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CpuSimd {
    None,
    Sse2,
    Sse41,
    Avx2,
    Avx512,
}

#[cfg(not(target_arch = "x86_64"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CpuSimd {
    None,
}

impl CpuSimd {
    #[cfg(target_arch = "x86_64")]
    fn detect() -> Self {
        if is_x86_feature_detected!("avx512f") && is_x86_feature_detected!("avx512bw") {
            Self::Avx512
        } else if is_x86_feature_detected!("avx2") {
            Self::Avx2
        } else if is_x86_feature_detected!("sse4.1") {
            Self::Sse41
        } else if is_x86_feature_detected!("sse2") {
            Self::Sse2
        } else {
            Self::None
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn detect() -> Self {
        Self::None
    }

    pub(crate) fn get() -> Self {
        static DETECTED: LazyLock<CpuSimd> = LazyLock::new(CpuSimd::detect);
        *DETECTED
    }
}

/// Copies `src` into `dst`, using non-temporal streaming SIMD stores when `src.len() >= NT_THRESHOLD`.
#[inline]
pub(crate) fn simd_copy_large(simd: CpuSimd, src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    #[cfg(target_arch = "x86_64")]
    if src.len() >= NT_THRESHOLD {
        match simd {
            // SAFETY: Avx512 is only selected when runtime avx512f+avx512bw detection succeeds.
            CpuSimd::Avx512 => unsafe {
                simd_copy_avx512_stream(src, dst);
                return;
            },
            // SAFETY: Avx2 is only selected when runtime avx2 detection succeeds.
            CpuSimd::Avx2 => unsafe {
                simd_copy_avx2_stream(src, dst);
                return;
            },
            CpuSimd::Sse41 | CpuSimd::Sse2 | CpuSimd::None => {}
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = simd;
    dst.copy_from_slice(src);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f")]
unsafe fn simd_copy_avx512_stream(src: &[u8], dst: &mut [u8]) {
    let src_ptr = src.as_ptr();
    let dst_ptr = dst.as_mut_ptr();

    let misalign = (dst_ptr as usize) & 63;
    let head = if misalign == 0 { 0 } else { 64 - misalign };
    if head > 0 {
        dst[..head].copy_from_slice(&src[..head]);
    }

    let mut i = head;
    let unroll_end = head + ((src.len() - head) & !255);
    while i < unroll_end {
        // SAFETY: `i..i+256` is in bounds of `src` and `dst`, and `dst_ptr.add(i)` is 64-byte aligned.
        unsafe {
            let d0 = _mm512_loadu_si512(src_ptr.add(i) as *const __m512i);
            let d1 = _mm512_loadu_si512(src_ptr.add(i + 64) as *const __m512i);
            let d2 = _mm512_loadu_si512(src_ptr.add(i + 128) as *const __m512i);
            let d3 = _mm512_loadu_si512(src_ptr.add(i + 192) as *const __m512i);
            _mm512_stream_si512(dst_ptr.add(i) as *mut __m512i, d0);
            _mm512_stream_si512(dst_ptr.add(i + 64) as *mut __m512i, d1);
            _mm512_stream_si512(dst_ptr.add(i + 128) as *mut __m512i, d2);
            _mm512_stream_si512(dst_ptr.add(i + 192) as *mut __m512i, d3);
        }
        i += 256;
    }

    let simd_end = head + ((src.len() - head) & !63);
    while i < simd_end {
        // SAFETY: `i..i+64` is in bounds and `dst_ptr.add(i)` is 64-byte aligned.
        unsafe {
            let d = _mm512_loadu_si512(src_ptr.add(i) as *const __m512i);
            _mm512_stream_si512(dst_ptr.add(i) as *mut __m512i, d);
        }
        i += 64;
    }

    _mm_sfence();
    if i < src.len() {
        dst[i..].copy_from_slice(&src[i..]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn simd_copy_avx2_stream(src: &[u8], dst: &mut [u8]) {
    let src_ptr = src.as_ptr();
    let dst_ptr = dst.as_mut_ptr();

    let misalign = (dst_ptr as usize) & 31;
    let head = if misalign == 0 { 0 } else { 32 - misalign };
    if head > 0 {
        dst[..head].copy_from_slice(&src[..head]);
    }

    let mut i = head;
    let unroll_end = head + ((src.len() - head) & !127);
    while i < unroll_end {
        // SAFETY: `i..i+128` is in bounds of `src` and `dst`, and `dst_ptr.add(i)` is 32-byte aligned.
        unsafe {
            let d0 = _mm256_loadu_si256(src_ptr.add(i) as *const __m256i);
            let d1 = _mm256_loadu_si256(src_ptr.add(i + 32) as *const __m256i);
            let d2 = _mm256_loadu_si256(src_ptr.add(i + 64) as *const __m256i);
            let d3 = _mm256_loadu_si256(src_ptr.add(i + 96) as *const __m256i);
            _mm256_stream_si256(dst_ptr.add(i) as *mut __m256i, d0);
            _mm256_stream_si256(dst_ptr.add(i + 32) as *mut __m256i, d1);
            _mm256_stream_si256(dst_ptr.add(i + 64) as *mut __m256i, d2);
            _mm256_stream_si256(dst_ptr.add(i + 96) as *mut __m256i, d3);
        }
        i += 128;
    }

    let simd_end = head + ((src.len() - head) & !31);
    while i < simd_end {
        // SAFETY: `i..i+32` is in bounds and `dst_ptr.add(i)` is 32-byte aligned.
        unsafe {
            let d = _mm256_loadu_si256(src_ptr.add(i) as *const __m256i);
            _mm256_stream_si256(dst_ptr.add(i) as *mut __m256i, d);
        }
        i += 32;
    }

    _mm_sfence();
    if i < src.len() {
        dst[i..].copy_from_slice(&src[i..]);
    }
}

/// Fast chunked XOR for equal-length slices (auto-vectorizes cleanly to SSE2/AVX2/NEON).
#[inline]
pub(crate) fn xor_in_place(dst: &mut [u8], key: &[u8]) {
    debug_assert_eq!(dst.len(), key.len());
    let (d_chunks, d_rem) = dst.as_chunks_mut::<16>();
    let (k_chunks, k_rem) = key.as_chunks::<16>();
    for (d, k) in d_chunks.iter_mut().zip(k_chunks.iter()) {
        let v = u128::from_ne_bytes(*d) ^ u128::from_ne_bytes(*k);
        *d = v.to_ne_bytes();
    }
    for (d, k) in d_rem.iter_mut().zip(k_rem.iter()) {
        *d ^= *k;
    }
}

/// Returns an estimate of currently available physical RAM in bytes.
pub(crate) fn available_ram_bytes() -> u64 {
    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }

        unsafe extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }

        let mut st = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        // SAFETY: `st` has `dw_length` initialized to its exact struct size and is valid writable storage.
        let ok = unsafe { GlobalMemoryStatusEx(&raw mut st) };
        if ok != 0 && st.ull_avail_phys > 0 {
            return st.ull_avail_phys;
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(info) = std::fs::read_to_string("/proc/meminfo") {
            let mut mem_free = None;
            for line in info.lines() {
                if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        return kb.saturating_mul(1024);
                    }
                } else if let Some(rest) = line.strip_prefix("MemFree:") {
                    mem_free = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .map(|kb| kb.saturating_mul(1024));
                }
            }
            if let Some(bytes) = mem_free {
                return bytes;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        // SAFETY: `sysconf` with `_SC_PHYS_PAGES` and `_SC_PAGESIZE` is thread-safe and reads OS constants.
        unsafe {
            let pages = libc::sysconf(libc::_SC_PHYS_PAGES);
            let page_size = libc::sysconf(libc::_SC_PAGESIZE);
            if pages > 0 && page_size > 0 {
                return (pages as u64).saturating_mul(page_size as u64) / 2;
            }
        }
    }

    512 << 20
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamBudget {
    pub readahead_slots: usize,
    pub write_buf_size: usize,
    pub write_pool_count: usize,
}

impl StreamBudget {
    /// Compute adaptive RAM buffer sizes for read-ahead and write-behind streaming.
    /// Automatically shrinks to minimal buffers when free RAM is low so streaming stays SSD-friendly.
    pub(crate) fn compute(
        chunk_size: usize,
        available_ram: u64,
        override_budget: Option<u64>,
    ) -> Self {
        let total_budget = match override_budget {
            Some(b) => b.clamp(16 << 20, 4 << 30),
            None => {
                if available_ram < (1 << 30) {
                    // Low RAM (< 1 GiB free): keep minimal footprint and stream directly to SSD.
                    16 << 20
                } else {
                    // Use up to 25% of available RAM, capped at 512 MiB by default.
                    (available_ram / 4).clamp(32 << 20, 512 << 20)
                }
            }
        };

        // Allocate up to half the budget to write-behind ring, half to async read-ahead.
        // The caps below must track the *budget*, not stay fixed: a 256-buffer
        // pool at 4 MiB and 8 read-ahead slots let a 4 GiB --ram-budget actually
        // use ~1 GiB of write buffers instead of silently capping at 256 MiB.
        let write_budget = (total_budget / 2).max(8 << 20);
        let write_buf_size = if write_budget >= (64 << 20) {
            4 << 20
        } else {
            2 << 20
        };
        let write_pool_count = (write_budget as usize / write_buf_size).clamp(4, 256);

        let read_budget = total_budget / 2;
        let max_slots = (read_budget as usize / chunk_size.max(1)).clamp(1, 8);
        let readahead_slots = if total_budget <= (16 << 20) {
            1
        } else {
            max_slots
        };

        Self {
            readahead_slots,
            write_buf_size,
            write_pool_count,
        }
    }

    pub(crate) fn auto(chunk_size: usize, override_budget: Option<u64>) -> Self {
        Self::compute(chunk_size, available_ram_bytes(), override_budget)
    }
}

static STREAM_BUDGET: OnceLock<Mutex<StreamBudget>> = OnceLock::new();

/// The budget every caller sees before `init_stream_budget` runs (default
/// 64 MiB chunk, auto RAM). `stream_budget()` installs this lazily so a
/// plain `OnceLock` placeholder is never needed.
fn default_budget() -> StreamBudget {
    StreamBudget::auto(64 << 20, None)
}

fn budget_mutex() -> &'static Mutex<StreamBudget> {
    STREAM_BUDGET.get_or_init(|| Mutex::new(default_budget()))
}

pub(crate) fn init_stream_budget(chunk_size: usize, override_budget: Option<u64>) -> StreamBudget {
    // Compute fresh on every call: a process that extracts twice (GUI
    // re-runs, library consumers) must see the second run's chunk/budget,
    // not a frozen first-run value.
    let budget = StreamBudget::auto(chunk_size, override_budget);
    *budget_mutex().lock().unwrap_or_else(|e| e.into_inner()) = budget;
    budget
}

pub(crate) fn stream_budget() -> StreamBudget {
    *budget_mutex().lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_copy_roundtrip() {
        let simd = CpuSimd::get();
        let mut src = vec![0u8; NT_THRESHOLD + 4099];
        for (i, b) in src.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) ^ (i >> 3)) as u8;
        }
        let mut dst = vec![0u8; src.len()];
        // Test unaligned destination head as well.
        simd_copy_large(
            simd,
            &src[..NT_THRESHOLD + 4098],
            &mut dst[1..NT_THRESHOLD + 4099],
        );
        assert_eq!(&dst[1..NT_THRESHOLD + 4099], &src[..NT_THRESHOLD + 4098]);
    }

    #[test]
    fn xor_in_place_matches_scalar() {
        let mut buf: Vec<u8> = (0..137).map(|i| (i * 7) as u8).collect();
        let key: Vec<u8> = (0..137).map(|i| (i * 13 + 5) as u8).collect();
        let expected: Vec<u8> = buf.iter().zip(&key).map(|(a, b)| a ^ b).collect();
        xor_in_place(&mut buf, &key);
        assert_eq!(buf, expected);
    }

    #[test]
    fn budget_scales_with_ram() {
        let low = StreamBudget::compute(64 << 20, 512 << 20, None);
        assert_eq!(low.readahead_slots, 1);
        assert_eq!(low.write_pool_count, 4);

        let high = StreamBudget::compute(64 << 20, 16 << 30, None);
        assert_eq!(high.readahead_slots, 4);
        assert_eq!(high.write_buf_size, 4 << 20);
        assert_eq!(high.write_pool_count, 64);
    }

    #[test]
    fn budget_init_is_refreshable() {
        // A second init must replace the first run's budget, not keep it frozen.
        let first = init_stream_budget(64 << 20, Some(16 << 20));
        assert_eq!(first.readahead_slots, 1);
        let second = init_stream_budget(64 << 20, Some(512 << 20));
        assert_eq!(second.readahead_slots, 4);
        assert_eq!(stream_budget(), second);
    }
}
