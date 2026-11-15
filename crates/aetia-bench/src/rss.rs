//! Peak resident set size, with no dependency.
//!
//! `GetProcessMemoryInfo` would normally come from a bindings crate. Declaring
//! it directly costs about thirty lines and keeps the no-new-dependency rule.

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn K32GetProcessMemoryInfo(
        process: isize,
        counters: *mut ProcessMemoryCounters,
        cb: u32,
    ) -> i32;
    fn GetCurrentProcess() -> isize;
}

/// Peak resident set size in bytes, or `None` on a platform with no shim.
///
/// Absent rather than zero: a missing measurement must not read as a good one.
#[cfg(windows)]
pub fn peak_rss_bytes() -> Option<u64> {
    let mut c = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        ..Default::default()
    };
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
    (ok != 0).then_some(c.peak_working_set_size as u64)
}

#[cfg(target_os = "linux")]
pub fn peak_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|kb| kb.parse::<u64>().ok())
        .map(|kb| kb * 1024)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn peak_rss_bytes() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Peak RSS is monotonic by definition, so `after >= before` is always
    /// safe. Asserting it rose by roughly the amount allocated would be flaky.
    #[test]
    #[cfg(any(windows, target_os = "linux"))]
    fn peak_rss_is_present_and_never_decreases() {
        let before = peak_rss_bytes().expect("supported platform reports a figure");
        assert!(before > 0, "a live process has a non-zero peak working set");

        let mut big: Vec<u8> = vec![0u8; 128 * 1024 * 1024];
        let mut acc = 0u64;
        for i in (0..big.len()).step_by(4096) {
            unsafe { std::ptr::write_volatile(big.as_mut_ptr().add(i), 1) };
            acc += unsafe { std::ptr::read_volatile(big.as_ptr().add(i)) } as u64;
        }
        assert!(acc > 0, "the allocation was genuinely touched");

        let after = peak_rss_bytes().expect("still supported");
        assert!(after >= before, "peak is monotonic: {after} < {before}");
    }
}
