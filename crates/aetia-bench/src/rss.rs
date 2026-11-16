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

    /// Asserting the rise was *roughly* the amount allocated would be flaky,
    /// but a loose floor is not: peak working set and `VmHWM` are monotonic
    /// and must include pages just written, so touching 128 MiB has to move
    /// the figure by at least 64 MiB on both supported platforms.
    ///
    /// Monotonicity alone asserted nothing about the shim: `after >= before`
    /// survived both returning a constant `Some(1)` and reading
    /// `working_set_size` instead of `peak_working_set_size` — the adjacent
    /// field in a hand-declared `#[repr(C)]` struct, and so the likeliest real
    /// bug here.
    ///
    /// It takes both assertions below to kill both mutations, which was
    /// measured rather than assumed. The floor catches the constant but NOT
    /// the wrong field, because the live working set also rises by 128 MiB.
    /// Only releasing the allocation separates them: a high-water mark keeps
    /// the figure, while the live set falls back (observed: 6.1 MB -> 140.7 MB
    /// -> 6.5 MB under the mutation). So the 128 MiB buys the struct offset
    /// only in combination with the `drop`.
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
        assert!(
            after >= before + 64 * 1024 * 1024,
            "touching 128 MiB must raise the peak by at least 64 MiB: \
             {before} -> {after}"
        );

        // Release it and look again. A high-water mark retains the figure; the
        // *live* working set does not have to, which is what separates
        // `peak_working_set_size` from the `working_set_size` sitting next to
        // it in the struct. Without this, reading the adjacent field passes
        // every assertion above, since the live set also rose by 128 MiB.
        drop(big);
        let settled = peak_rss_bytes().expect("still supported");
        assert!(
            settled >= before + 64 * 1024 * 1024,
            "a peak must survive the allocation being freed, or it is not a \
             peak: {before} -> {after} -> {settled}"
        );
    }
}
