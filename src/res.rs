//! How much of the machine a scan may use (`--resources min|standard|max`): worker threads, CPU
//! and disk priority, and a memory limit that a guard thread watches. The level changes how fast
//! a scan runs, never what it finds.

use anyhow::{bail, Result};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Min,
    Standard,
    Max,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        match s.trim().to_ascii_lowercase().as_str() {
            "min" | "minimum" | "low" => Some(Level::Min),
            "standard" | "std" | "default" | "normal" => Some(Level::Standard),
            "max" | "maximum" | "full" => Some(Level::Max),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Level::Min => "min",
            Level::Standard => "standard",
            Level::Max => "max",
        }
    }
    /// Share of the RAM free at start that the scan may use.
    fn share(self) -> (u64, &'static str) {
        match self {
            Level::Min => (25, "a quarter"),
            Level::Standard => (50, "half"),
            Level::Max => (90, "90%"),
        }
    }
}

/// What a scan may use, worked out once at the start.
#[derive(Clone, Debug)]
pub struct Plan {
    pub level: Level,
    pub threads: usize,
    pub cores: usize,
    /// bytes; None when the RAM could not be read and no --max-memory was given
    pub limit: Option<u64>,
    /// how the limit was chosen, for the start line and audit.log
    pub limit_why: String,
    /// bytes; the scan also stops when the free RAM of the machine falls under this (not with
    /// --max-memory, which is the user's own choice)
    pub floor: Option<u64>,
    /// RAM free and installed when the scan started (inside a container: its own limit)
    pub avail: Option<u64>,
    pub total: Option<u64>,
    /// what the priority was set to
    pub priority: String,
}

impl Plan {
    /// One line for the console, the summary and audit.log.
    pub fn describe(&self) -> String {
        format!(
            "{}: {} of {} {}, {} priority, memory limit {}",
            self.level.name(),
            self.threads,
            self.cores,
            if self.cores == 1 { "core" } else { "cores" },
            self.priority,
            match self.limit {
                Some(l) => format!("{} ({})", gib(l), self.limit_why),
                None => "none (the free RAM could not be read)".into(),
            }
        ) + &self.floor.map(|f| format!(", or when the free RAM falls under {}", gib(f))).unwrap_or_default()
    }
}

/// "6.0 GB" (GiB, as task managers show memory).
pub fn gib(b: u64) -> String {
    let g = b as f64 / (1u64 << 30) as f64;
    if g >= 10.0 {
        format!("{g:.0} GB")
    } else if g >= 1.0 {
        format!("{g:.1} GB")
    } else {
        format!("{} MB", b >> 20)
    }
}

/// "4G", "512M", "1.5GB", "800mb", "2T", or plain bytes.
pub fn parse_size(s: &str) -> Result<u64> {
    let t = s.trim().to_ascii_lowercase();
    let t = t.strip_suffix("ib").or_else(|| t.strip_suffix('b')).unwrap_or(&t);
    let (num, mul) = match t.chars().last() {
        Some('k') => (&t[..t.len() - 1], 1u64 << 10),
        Some('m') => (&t[..t.len() - 1], 1u64 << 20),
        Some('g') => (&t[..t.len() - 1], 1u64 << 30),
        Some('t') => (&t[..t.len() - 1], 1u64 << 40),
        _ => (t, 1u64),
    };
    let v: f64 = num.trim().parse().map_err(|_| anyhow::anyhow!("not a size: {s} (examples: 4G, 512M, 1.5GB)"))?;
    if !v.is_finite() || v <= 0.0 {
        bail!("not a size: {s}");
    }
    let b = (v * mul as f64) as u64;
    if b < (64 << 20) {
        bail!("--max-memory {s} is too small: IRTEX needs at least 64 MB (its rules alone take more)");
    }
    Ok(b)
}

/// Threads, priority and memory limit for a level; `threads` and `max_memory` override the level.
/// Sets the priority: call it before the scan starts any thread (on Linux a thread keeps the
/// priority it was started with).
pub fn plan(level: Level, threads: Option<usize>, max_memory: Option<u64>) -> Plan {
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let threads = threads.unwrap_or(match level {
        Level::Min => 1,
        Level::Standard => (cores / 2).max(1),
        Level::Max => cores,
    });
    let (total, avail) = match ram() {
        Some((t, a)) => (Some(t), Some(a)),
        None => (None, None),
    };
    let (limit, limit_why) = match (max_memory, avail) {
        (Some(m), _) => (Some(m), "--max-memory".to_string()),
        (None, Some(a)) => {
            let (pct, words) = level.share();
            (Some(a / 100 * pct), format!("{words} of the {} free at start", gib(a)))
        }
        (None, None) => (None, String::new()),
    };
    let floor = match (max_memory, total, avail) {
        (None, Some(t), Some(a)) => Some(floor_for(t, a)),
        _ => None,
    };
    let priority = set_priority(level);
    Plan { level, threads: threads.max(1), cores, limit, limit_why, floor, avail, total, priority }
}

/// The free RAM a scan leaves to the other programs whatever its limit: 3% of the RAM, between
/// 256 MB and 1 GB, and never more than half of what was free at the start. It stops a scan when
/// other programs take memory during it, or when the system takes pages away from IRTEX (which
/// then no longer count as its own).
fn floor_for(total: u64, avail: u64) -> u64 {
    (total / 100 * 3).clamp(256 << 20, 1 << 30).min(avail / 2)
}

// ------------------------------------------------------------------ priority ----

#[cfg(unix)]
fn set_priority(level: Level) -> String {
    let nice = match level {
        Level::Min => 19,
        Level::Standard => 10,
        Level::Max => return "normal".into(),
    };
    // nice is per thread on Linux; threads started later inherit it
    let ok = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) } == 0;
    let io = io_priority(level);
    match (ok, level) {
        (true, Level::Min) => format!("lowest CPU{io}"),
        (true, _) => format!("below-normal CPU{io}"),
        (false, _) => "normal (could not lower it)".into(),
    }
}

#[cfg(target_os = "linux")]
fn io_priority(level: Level) -> &'static str {
    // ioprio_set(IOPRIO_WHO_PROCESS, 0 = this thread, class << 13 | data)
    let (class, data, words) = match level {
        Level::Min => (3i64, 0i64, " and idle disk"),
        _ => (2, 7, " and low disk"),
    };
    let r = unsafe { libc::syscall(libc::SYS_ioprio_set, 1, 0, (class << 13) | data) };
    if r == 0 {
        words
    } else {
        ""
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn io_priority(_: Level) -> &'static str {
    ""
}

#[cfg(windows)]
fn set_priority(level: Level) -> String {
    use windows_sys::Win32::System::Threading::*;
    // not PROCESS_MODE_BACKGROUND_BEGIN: it also trims the working set to a few MB, and a scan
    // that pages its own data in and out is slower and no kinder to the server
    let class = match level {
        Level::Min => IDLE_PRIORITY_CLASS,
        Level::Standard => BELOW_NORMAL_PRIORITY_CLASS,
        Level::Max => return "normal".into(),
    };
    let ok = unsafe { SetPriorityClass(GetCurrentProcess(), class) } != 0;
    if !ok {
        return "normal (could not lower it)".into();
    }
    // memory pages of a low-priority process are the first the system takes back
    let mp = MEMORY_PRIORITY_INFORMATION { MemoryPriority: MEMORY_PRIORITY_LOW };
    let mem = unsafe { SetProcessInformation(GetCurrentProcess(), ProcessMemoryPriority, &mp as *const _ as *const core::ffi::c_void, std::mem::size_of::<MEMORY_PRIORITY_INFORMATION>() as u32) } != 0;
    match level {
        Level::Min => format!("idle CPU{}", if mem { " and low memory" } else { "" }),
        _ => format!("below-normal CPU{}", if mem { " and low memory" } else { "" }),
    }
}

#[cfg(not(any(unix, windows)))]
fn set_priority(_: Level) -> String {
    "normal".into()
}

// -------------------------------------------------------------------- memory ----

/// The memory this process holds now: resident plus swapped out (Linux), the working set
/// (Windows). Not the memory it has reserved: on Windows that runs up to twice as high, as
/// buffers are reserved whole but filled as they go, and counting it stopped scans that had
/// room to finish.
#[cfg(target_os = "linux")]
pub fn memory_used() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = |key: &str| s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok());
    Some((kb("VmRSS:")? + kb("VmSwap:").unwrap_or(0)) * 1024)
}

/// The most memory this process has held so far.
#[cfg(target_os = "linux")]
pub fn memory_peak() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()).map(|k| k * 1024)
}

/// RAM installed and RAM free (MemAvailable), lowered to a container's memory limit.
#[cfg(target_os = "linux")]
pub fn ram() -> Option<(u64, u64)> {
    let s = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb = |key: &str| s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()).map(|k| k * 1024);
    let (mut total, mut avail) = (kb("MemTotal:")?, kb("MemAvailable:").or_else(|| kb("MemFree:"))?);
    let num = |p: &str| std::fs::read_to_string(p).ok().and_then(|v| v.trim().parse::<u64>().ok());
    // cgroup v2, then v1 (a huge number means no limit)
    let cg = num("/sys/fs/cgroup/memory.max").map(|m| (m, num("/sys/fs/cgroup/memory.current").unwrap_or(0))).or_else(|| num("/sys/fs/cgroup/memory/memory.limit_in_bytes").map(|m| (m, num("/sys/fs/cgroup/memory/memory.usage_in_bytes").unwrap_or(0))));
    if let Some((max, cur)) = cg {
        if max < total {
            total = max;
            avail = avail.min(max.saturating_sub(cur));
        }
    }
    Some((total, avail))
}

#[cfg(windows)]
fn process_counters() -> Option<windows_sys::Win32::System::ProcessStatus::PROCESS_MEMORY_COUNTERS_EX> {
    use windows_sys::Win32::System::ProcessStatus::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut c = PROCESS_MEMORY_COUNTERS_EX { cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32, ..Default::default() };
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut c as *mut _ as *mut PROCESS_MEMORY_COUNTERS, c.cb) } != 0;
    ok.then_some(c)
}

#[cfg(windows)]
pub fn memory_used() -> Option<u64> {
    process_counters().map(|c| c.WorkingSetSize as u64)
}

#[cfg(windows)]
pub fn memory_peak() -> Option<u64> {
    process_counters().map(|c| c.PeakWorkingSetSize as u64)
}

/// The memory this process has reserved (committed): what it takes from the memory Windows can
/// hand out, held in RAM or not. Shown next to the memory in RAM, not used for the limit.
#[cfg(windows)]
pub fn memory_reserved() -> Option<(u64, u64)> {
    process_counters().map(|c| (c.PrivateUsage as u64, c.PeakPagefileUsage as u64))
}

#[cfg(not(windows))]
pub fn memory_reserved() -> Option<(u64, u64)> {
    None
}

/// What Windows can still hand out (RAM and page file together), and how much that is in all.
/// When it runs out, any program that asks for memory fails, so the guard stops IRTEX before.
#[cfg(windows)]
fn commit_left() -> Option<(u64, u64)> {
    use windows_sys::Win32::System::SystemInformation::*;
    let mut m = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    let ok = unsafe { GlobalMemoryStatusEx(&mut m) } != 0;
    ok.then_some((m.ullAvailPageFile, m.ullTotalPageFile))
}

#[cfg(not(windows))]
fn commit_left() -> Option<(u64, u64)> {
    None
}

#[cfg(windows)]
pub fn ram() -> Option<(u64, u64)> {
    use windows_sys::Win32::System::SystemInformation::*;
    let mut m = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    let ok = unsafe { GlobalMemoryStatusEx(&mut m) } != 0;
    ok.then_some((m.ullTotalPhys, m.ullAvailPhys))
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn memory_used() -> Option<u64> {
    None
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn memory_peak() -> Option<u64> {
    None
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn ram() -> Option<(u64, u64)> {
    None
}

/// Free space on the disk that holds `p` (an existing folder).
#[cfg(unix)]
pub fn disk_free(p: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut s) } == 0).then(|| s.f_bavail as u64 * s.f_frsize as u64)
}

#[cfg(windows)]
pub fn disk_free(p: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let w: Vec<u16> = p.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut free = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) } != 0;
    ok.then_some(free)
}

#[cfg(not(any(unix, windows)))]
pub fn disk_free(_: &Path) -> Option<u64> {
    None
}

/// Gives memory that was freed back to the system (glibc keeps freed memory for later use; the
/// other allocators return large blocks at once).
pub fn release_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

// --------------------------------------------------------------------- guard ----

/// Set when the guard saw the memory limit passed; the scan stops at its next check.
static OVER: AtomicBool = AtomicBool::new(false);
static OVER_AT: AtomicU64 = AtomicU64::new(0);
static LIMIT: AtomicU64 = AtomicU64::new(u64::MAX);
/// Why the guard stopped the scan, and what was left on the machine then.
static WHY: AtomicU64 = AtomicU64::new(WHY_LIMIT);
static LEFT_AT: AtomicU64 = AtomicU64::new(0);
/// Windows: the memory reserved by IRTEX, and all the memory the system could hand out, then.
static RESERVED_AT: AtomicU64 = AtomicU64::new(0);
static COMMIT_ALL_AT: AtomicU64 = AtomicU64::new(0);
const WHY_LIMIT: u64 = 0;
const WHY_RAM: u64 = 1;
const WHY_COMMIT: u64 = 2;
/// Windows memory (RAM and page file) the guard always leaves.
const COMMIT_FLOOR: u64 = 512 << 20;
/// The highest memory use the guard saw.
static SEEN_PEAK: AtomicU64 = AtomicU64::new(0);

/// Watches the memory of this process every 100 ms while it lives.
pub struct Guard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn start_guard(limit: Option<u64>, floor: Option<u64>) -> Guard {
    let stop = Arc::new(AtomicBool::new(false));
    LIMIT.store(limit.unwrap_or(u64::MAX), Ordering::Relaxed);
    OVER.store(false, Ordering::Relaxed);
    let s = stop.clone();
    let handle = std::thread::Builder::new()
        .name("irtex-memory".into())
        .spawn(move || {
            while !s.load(Ordering::Relaxed) {
                if let Some(m) = memory_used() {
                    SEEN_PEAK.fetch_max(m, Ordering::Relaxed);
                    let free = floor.and_then(|_| ram()).map(|r| r.1);
                    let why = if m > LIMIT.load(Ordering::Relaxed) {
                        Some((WHY_LIMIT, 0))
                    } else if let (Some(f), Some(fl)) = (free, floor) {
                        (f < fl).then_some((WHY_RAM, f))
                    } else {
                        None
                    };
                    let commit = commit_left();
                    let why = why.or_else(|| commit.filter(|c| c.0 < COMMIT_FLOOR).map(|c| (WHY_COMMIT, c.0)));
                    if let Some((w, left)) = why {
                        if !OVER.swap(true, Ordering::Relaxed) {
                            OVER_AT.store(m, Ordering::Relaxed);
                            WHY.store(w, Ordering::Relaxed);
                            LEFT_AT.store(left, Ordering::Relaxed);
                            RESERVED_AT.store(memory_reserved().map(|r| r.0).unwrap_or(0), Ordering::Relaxed);
                            COMMIT_ALL_AT.store(commit.map(|c| c.1).unwrap_or(0), Ordering::Relaxed);
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })
        .ok();
    Guard { stop, handle }
}

/// Whether the memory limit was passed (cheap: call it in loops).
#[inline]
pub fn over() -> bool {
    OVER.load(Ordering::Relaxed)
}

/// The memory limit in force, if any.
pub fn limit() -> Option<u64> {
    let l = LIMIT.load(Ordering::Relaxed);
    (l != u64::MAX).then_some(l)
}

/// Memory use when the limit was passed.
pub fn over_at() -> u64 {
    OVER_AT.load(Ordering::Relaxed)
}

/// Memory use when all the logs were read (full scan), 0 before.
static READ_END: AtomicU64 = AtomicU64::new(0);

/// Notes the memory in use now that all the logs are read: what a later stop estimates from.
pub fn mark_read_end() {
    READ_END.store(memory_used().unwrap_or(0), Ordering::Relaxed);
}

/// About how much memory the whole scan needs, when it stopped at its limit. Stopped while
/// reading: from the share of the logs read, times 1.5 for the later stages. Stopped later: the
/// memory at the end of reading times 1.7 (at the end of reading the parts of the logs are
/// already put together and freed; on 8.6 million requests 1.1 GB then, 1.7 to 1.9 GB at the
/// peak, at every level). Always more than it had when it stopped. None when too little was
/// read to tell.
pub fn need_estimate(reading: Option<f64>) -> Option<u64> {
    let at = over_at() as f64;
    let est = match reading {
        Some(f) if f > 0.02 => at / f * 1.5,
        Some(_) => return None,
        None => match READ_END.load(Ordering::Relaxed) {
            0 => return None,
            r => r as f64 * 1.7,
        },
    };
    Some(est.max(at * 1.1) as u64)
}

/// The highest memory use seen: the system's own peak counter where there is one.
pub fn peak() -> u64 {
    memory_peak().unwrap_or(0).max(SEEN_PEAK.load(Ordering::Relaxed))
}

/// "2.6 GB", and on Windows "2.6 GB in RAM, 3.1 GB reserved": the peaks, for the summary.
pub fn peak_text() -> String {
    match memory_reserved() {
        Some((_, r)) => format!("{} in RAM, {} reserved", gib(peak()), gib(r)),
        None => gib(peak()),
    }
}

/// " (4.4 GB in RAM, 8.9 GB reserved, limit 4.4 GB)" when the guard stopped the scan.
fn stop_numbers(lim: &str) -> String {
    match RESERVED_AT.load(Ordering::Relaxed) {
        0 => format!("{} used, limit {lim}", gib(over_at())),
        r => format!("{} used in RAM, {} reserved, limit {lim}", gib(over_at()), gib(r)),
    }
}

/// The error a scan stops with when it passed its memory limit.
#[derive(Debug)]
pub struct OverLimit {
    pub stage: String,
}

impl std::fmt::Display for OverLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lim = limit().map(gib).unwrap_or_else(|| "-".into());
        let left = gib(LEFT_AT.load(Ordering::Relaxed));
        let n = stop_numbers(&lim);
        match WHY.load(Ordering::Relaxed) {
            WHY_RAM => write!(f, "IRTEX stopped while {}: the free RAM of this machine fell to {left} (IRTEX: {n})", self.stage),
            WHY_COMMIT => write!(f, "IRTEX stopped while {}: Windows had only {left} of its {} of memory (RAM and page file) left to give out (IRTEX: {n})", self.stage, gib(COMMIT_ALL_AT.load(Ordering::Relaxed))),
            _ => write!(f, "IRTEX stopped while {}: it reached its memory limit ({n})", self.stage),
        }
    }
}

impl std::error::Error for OverLimit {}

/// Stops the scan (an `OverLimit` error) when the memory limit was passed.
pub fn check(stage: &str) -> Result<()> {
    if over() {
        return Err(OverLimit { stage: stage.to_string() }.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("4G").unwrap(), 4 << 30);
        assert_eq!(parse_size("512m").unwrap(), 512 << 20);
        assert_eq!(parse_size("1.5GB").unwrap(), 3 << 29);
        assert_eq!(parse_size("2gib").unwrap(), 2 << 30);
        assert_eq!(parse_size("100000000").unwrap(), 100_000_000);
        assert!(parse_size("10M").is_err());
        assert!(parse_size("lots").is_err());
        assert!(parse_size("-1G").is_err());
    }

    #[test]
    fn levels() {
        assert_eq!(Level::parse("MIN"), Some(Level::Min));
        assert_eq!(Level::parse("standard"), Some(Level::Standard));
        assert_eq!(Level::parse("max"), Some(Level::Max));
        assert_eq!(Level::parse("turbo"), None);
    }

    #[test]
    fn free_ram_floor() {
        const G: u64 = 1 << 30;
        assert_eq!(floor_for(16 * G, 9 * G), 16 * G / 100 * 3); // about 490 MB on a 16 GB laptop
        assert_eq!(floor_for(4 * G, 3 * G), 256 << 20);
        assert_eq!(floor_for(128 * G, 100 * G), G);
        assert_eq!(floor_for(16 * G, 300 << 20), 150 << 20); // little free at the start
        // the floor sits below what each level leaves free, so the limit is reached first
        for pct in [25, 50, 90] {
            let avail = 9 * G;
            assert!(avail - avail / 100 * pct > floor_for(16 * G, avail));
        }
    }

    #[test]
    fn need_estimates() {
        const G: u64 = 1 << 30;
        OVER_AT.store(2 * G, Ordering::Relaxed);
        // stopped a quarter through reading: 2 GB / 0.25 * 1.5
        assert_eq!(need_estimate(Some(0.25)), Some(12 * G));
        assert_eq!(need_estimate(Some(0.01)), None);
        // stopped after reading, before the end of reading was noted
        assert_eq!(need_estimate(None), None);
        READ_END.store(G, Ordering::Relaxed);
        // 1 GB at the end of reading * 1.7, but more than the 2 GB it had at the stop
        assert_eq!(need_estimate(None), Some((2.0 * G as f64 * 1.1) as u64));
        READ_END.store(2 * G, Ordering::Relaxed);
        assert_eq!(need_estimate(None), Some((2.0 * G as f64 * 1.7) as u64));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_memory_and_ram() {
        let used = memory_used().unwrap();
        assert!(used > 1 << 20);
        let (total, avail) = ram().unwrap();
        assert!(total >= avail && avail > 0);
        assert!(disk_free(Path::new(".")).is_some());
    }
}
