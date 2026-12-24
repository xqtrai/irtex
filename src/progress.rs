//! The status line: what the scan is doing, how far it got, the memory it holds and about how
//! long it still needs. On a terminal one line updates in place under the normal messages; when
//! the output goes to a file, a plain progress line is printed every 30 seconds instead.
//!
//! The time left is the rest of the current stage plus the stages still to come. The stages to
//! come are estimated from what reading has seen (requests, distinct URLs, IPs and other values),
//! what parsing a request cost this machine, and the number of threads.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// one line updated in place (stderr is a terminal)
    Live,
    /// a plain line every 30 seconds (stderr goes to a file or a pipe)
    Plain,
    Off,
}

/// The stages of a scan, in order. Each has a unit of work for its counter.
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Stage {
    Reading,
    Rules,
    Analysis,
    Intel,
    Writing,
    /// rules-only: reading and rules in one pass
    Streaming,
    Finishing,
}

impl Stage {
    fn label(self) -> &'static str {
        match self {
            Stage::Reading => "reading",
            Stage::Rules => "rules",
            Stage::Analysis => "behaviour checks",
            Stage::Intel => "threat intel",
            Stage::Writing => "writing reports",
            Stage::Streaming => "reading",
            Stage::Finishing => "writing reports",
        }
    }
}

/// What reading has seen so far, for the estimate of the stages to come.
#[derive(Default, Clone, Copy, Debug)]
pub struct Seen {
    pub requests: u64,
    /// distinct strings (every field), distinct URLs and distinct client IPs
    pub distinct: u64,
    pub urls: u64,
    pub ips: u64,
    /// seconds the parser threads spent, added up over the threads (in a rules-only scan the
    /// rules run there too)
    pub parse_secs: f64,
    /// rules-only scan: the requests kept (a rule or keyword matched, or a watched IP), and
    /// those of them that go to the timeline
    pub kept: u64,
    pub rows: u64,
}

/// The whole input, estimated from the part read so far (exact once reading is done), and the
/// speed of this machine: what parsing one request costs one thread, in seconds.
#[derive(Default, Clone, Copy, Debug)]
struct Work {
    n: f64,
    distinct: f64,
    urls: f64,
    ips: f64,
    /// rules-only: the requests kept
    kept: f64,
    /// timeline rows, and the requests a rule matched (about)
    rows: f64,
    hits: f64,
    p: f64,
    threads: f64,
}

/// What the scan writes, for the time of the writing stage.
#[derive(Default, Clone, Copy, Debug)]
pub struct Output {
    /// every request in the timeline
    pub full: bool,
    pub brief: bool,
    pub json: bool,
    /// the SHA-256 of the input files
    pub hash: bool,
    /// bytes the longest-running thread hashes (the files are hashed in parallel)
    pub hash_bytes: u64,
}

impl Output {
    /// Microseconds to hash the input files.
    fn hash_us(&self) -> f64 {
        if self.hash {
            0.0005 * self.hash_bytes as f64
        } else {
            0.0
        }
    }
}

/// The bytes the longest-running thread hashes when `sizes` are hashed in parallel on `threads`.
pub fn hash_bytes(sizes: &[u64], threads: usize) -> u64 {
    let total: u64 = sizes.iter().sum();
    let largest = sizes.iter().copied().max().unwrap_or(0);
    largest.max(total / (threads.min(sizes.len()).max(1) as u64))
}

/// The steps of the writing stage in the order the scan runs them, each in microseconds as
/// measured with 4 threads on the IRTEX test sets: the timeline; the IP table; rule and response
/// tables; four stacking parts (user agents; methods, hosts, referrers; paths; hours, rare
/// scripts, top talkers); clusters, affected endpoints and activity; input hashes; IP reports;
/// the summary; JSON and the audit log (it hashes every output).
/// `rows` are the timeline rows, `hits` the requests a rule matched (the IP table has at most one
/// row per such request).
pub fn writing_steps(n: f64, rows: f64, hits: f64, ips: f64, o: &Output) -> [f64; 12] {
    let st = if o.brief { 0.0 } else { 1.0 };
    [
        1.15 * rows + 0.01 * n + if o.json { 2.6 * rows } else { 0.0 },
        5.0 * ips.min(hits),
        0.018 * n,
        st * 0.004 * n,
        st * 0.15 * n,
        st * 0.058 * n,
        st * (0.04 * n + 1.3 * ips),
        0.045 * n,
        o.hash_us(),
        0.002 * n,
        0.01 * n,
        0.25 * rows + 0.015 * n,
    ]
}

/// Each writing step's share of the stage's time (see `writing_steps`).
pub fn writing_shares(n: usize, rows: usize, hits: usize, ips: usize, o: &Output) -> Vec<f64> {
    norm(&writing_steps(n as f64, rows as f64, hits as f64, ips as f64, o))
}

/// Shares that add up to 1 (equal shares when all are 0).
fn norm(raw: &[f64]) -> Vec<f64> {
    let t: f64 = raw.iter().sum();
    if t > 0.0 {
        raw.iter().map(|x| x / t).collect()
    } else {
        vec![1.0 / raw.len() as f64; raw.len()]
    }
}

/// The parse cost per request with 4 threads on the machine `writing_steps` was measured on.
const P_REF: f64 = 3.4e-6;
/// The same for a rules-only scan, where the rules run while reading.
const P_STREAM_REF: f64 = 4.8e-6;

struct State {
    mode: Mode,
    stage: Option<Stage>,
    stage_start: Instant,
    started: Instant,
    rules_only: bool,
    threads: usize,
    seen: Seen,
    /// what reading had seen at earlier moments: how fast each count grows
    hist: Vec<Seen>,
    work: Work,
    output: Output,
    /// timeline rows, once the rules have run
    rows: Option<u64>,
    /// estimated seconds for each later stage, from what reading saw
    plan: Vec<(Stage, f64)>,
    /// (seconds into the stage, units done) at each update of the line
    pace: Vec<(f64, u64)>,
    last_plain: Instant,
    shown: bool,
    width: usize,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static DONE: AtomicU64 = AtomicU64::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);
static RUNNING: AtomicBool = AtomicBool::new(false);
static OUT: Mutex<()> = Mutex::new(());

fn state() -> Option<std::sync::MutexGuard<'static, State>> {
    STATE.get().map(|m| m.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Starts the status line (and its thread) in `mode`, for a scan with `threads` worker threads.
pub fn start(mode: Mode, rules_only: bool, threads: usize) {
    let now = Instant::now();
    let fresh = || State { mode, stage: None, stage_start: now, started: now, rules_only, threads: threads.max(1), seen: Seen::default(), hist: Vec::new(), work: Work::default(), output: Output::default(), rows: None, plan: Vec::new(), pace: Vec::new(), last_plain: now, shown: false, width: 0 };
    if STATE.set(Mutex::new(fresh())).is_err() {
        if let Some(mut s) = state() {
            *s = fresh();
        }
    }
    if mode == Mode::Off || RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = std::thread::Builder::new().name("irtex-progress".into()).spawn(|| {
        while RUNNING.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(250));
            draw(false);
        }
    });
}

/// Ends the status line: clears it from the terminal.
pub fn stop() {
    RUNNING.store(false, Ordering::SeqCst);
    let _g = OUT.lock();
    if let Some(mut s) = state() {
        if s.shown {
            clear(&mut s);
        }
        s.stage = None;
    }
}

/// Begins a stage with `total` units of work (0 when not known yet).
pub fn stage(st: Stage, total: u64) {
    let Some(mut s) = state() else { return };
    let now = Instant::now();
    if matches!(s.stage, Some(Stage::Reading | Stage::Streaming)) {
        // reading is done: the counts are exact now
        estimate(&mut s, 1.0);
    }
    if s.stage == Some(Stage::Rules) && st > Stage::Rules {
        // the behaviour checks run as much faster or slower than planned as the rules did
        let el = now.duration_since(s.stage_start).as_secs_f64();
        let planned = s.plan.iter().find(|(x, _)| *x == Stage::Rules).map(|(_, t)| *t).unwrap_or(0.0);
        let r = learned(planned, el);
        for (x, t) in s.plan.iter_mut() {
            if *x == Stage::Analysis {
                *t *= r;
            }
        }
    }
    s.stage = Some(st);
    s.stage_start = now;
    s.pace.clear();
    s.plan.retain(|(x, _)| *x >= st);
    DONE.store(0, Ordering::Relaxed);
    TOTAL.store(total, Ordering::Relaxed);
}

/// The share of the current stage done so far (0 to 1), and the stage.
pub fn fraction() -> (Option<Stage>, f64) {
    let st = state().and_then(|s| s.stage);
    let (d, t) = (DONE.load(Ordering::Relaxed), TOTAL.load(Ordering::Relaxed));
    (st, if t > 0 { (d as f64 / t as f64).min(1.0) } else { 0.0 })
}

pub fn set_total(total: u64) {
    TOTAL.store(total, Ordering::Relaxed);
}

#[inline]
pub fn add(n: u64) {
    DONE.fetch_add(n, Ordering::Relaxed);
}

/// The unit of a stage whose steps add their share of the stage's time (`add_share`).
pub const SHARE_UNITS: u64 = 1 << 30;

/// Adds `x`, a share of the current stage's time (0 to 1); the stage's total is SHARE_UNITS.
#[inline]
pub fn add_share(x: f64) {
    add((x.max(0.0) * SHARE_UNITS as f64) as u64);
}

/// The steps of a stage and the share of the stage's time each one takes, from what reading saw
/// (equal shares when nothing was seen). Rules: the fields each string is in, testing the
/// distinct values, then each request.
/// Behaviour checks: URL facts, soft 404, hit levels, grouping by IP, who else, usual sizes, each
/// IP, extra findings and default pages, labels.
pub fn shares(st: Stage) -> Vec<f64> {
    let w = state().map(|s| s.work).unwrap_or_default();
    let other = (w.distinct - w.urls).max(0.0);
    let raw: Vec<f64> = match st {
        Stage::Rules => vec![0.04 * w.n, 1.6 * w.urls + 0.45 * other, 0.1 * w.n],
        Stage::Analysis => vec![0.9 * w.urls, 0.17 * w.n, 0.005 * w.n, 0.09 * w.n, 0.03 * w.n, 0.025 * w.n, 0.27 * w.n + 0.55 * w.ips, 0.01 * w.n + 0.25 * w.ips, 0.003 * w.n],
        _ => vec![1.0],
    };
    norm(&raw)
}

/// What the scan will write (the writing stage's time depends on it).
pub fn output(o: Output) {
    if let Some(mut s) = state() {
        s.output = o;
    }
}

/// The timeline rows to come, once the rules have run (about: the requests a rule matched).
pub fn rows(n: u64) {
    if let Some(mut s) = state() {
        s.rows = Some(n);
        let w = s.work;
        let o = s.output;
        s.work.rows = if o.full { w.n } else { n as f64 };
        s.work.hits = n as f64;
        let ws = s.work;
        for (st, t) in s.plan.iter_mut() {
            if *st == Stage::Writing {
                *t = stage_secs(Stage::Writing, &ws, &o);
            }
        }
    }
}

/// What reading has seen so far, for the estimate of the later stages.
pub fn seen(x: Seen) {
    if let Some(mut s) = state() {
        s.seen = x;
        s.hist.push(x);
    }
}

/// Prints a message line above the status line.
pub fn say(msg: &str) {
    let _g = OUT.lock();
    let mut err = std::io::stderr().lock();
    if let Some(mut s) = state() {
        if s.shown {
            clear(&mut s);
        }
    }
    let _ = writeln!(err, "{msg}");
}

fn clear(s: &mut State) {
    let mut err = std::io::stderr().lock();
    let _ = write!(err, "\r{}\r", " ".repeat(s.width));
    let _ = err.flush();
    s.shown = false;
    s.width = 0;
}

/// The whole input from the part read so far (`frac` of the bytes), and the plan of the later
/// stages from it.
fn estimate(s: &mut State, frac: f64) {
    let x = s.seen;
    if x.requests == 0 || frac <= 0.0 {
        return;
    }
    let now = x.requests as f64;
    let n = now / frac.min(1.0);
    // how fast each count grew since reading had seen half as many requests: all IPs may show
    // up early (a few clients) or a new one may come with almost every request (a scan)
    let half = s.hist.iter().rev().find(|h| h.requests > 0 && h.requests * 2 <= x.requests).copied();
    let ext = |c_now: u64, c_half: Option<u64>| -> f64 {
        let c = c_now as f64;
        if frac >= 1.0 || c_now == 0 {
            return c;
        }
        let g = match (half, c_half) {
            (Some(h), Some(ch)) if ch > 0 => ((c / ch as f64).ln() / (now / h.requests as f64).ln()).clamp(0.0, 1.0),
            _ => 1.0,
        };
        c * (n / now).powf(g)
    };
    let kept = x.kept as f64 * n / now;
    // the requests a rule matched: known once the rules ran (rules-only: those kept for the
    // timeline so far); until then a share typical of the test sets. The timeline has them, or
    // every request with --full-timeline.
    let hits = if s.rules_only { x.rows as f64 * n / now } else { s.rows.map(|r| r as f64).unwrap_or(0.05 * n) };
    let rows = if s.output.full { n } else { hits };
    s.work = Work {
        n,
        distinct: ext(x.distinct, half.map(|h| h.distinct)),
        urls: ext(x.urls, half.map(|h| h.urls)),
        ips: ext(x.ips, half.map(|h| h.ips)),
        kept,
        rows,
        hits,
        p: x.parse_secs / now,
        threads: s.threads as f64,
    };
    let stages: &[Stage] = if s.rules_only { &[Stage::Finishing] } else { &[Stage::Rules, Stage::Analysis, Stage::Intel, Stage::Writing] };
    let (w, o) = (s.work, s.output);
    s.plan = stages.iter().map(|st| (*st, stage_secs(*st, &w, &o))).collect();
}

/// Seconds a later stage takes on this machine: (what parsing one request costs one thread) x
/// (the stage's work, in requests' worth of parsing) x (its share that does not run in
/// parallel, plus the rest spread over the threads). The constants were measured on the IRTEX
/// test sets at 1, 2 and 4 threads.
fn stage_secs(st: Stage, w: &Work, o: &Output) -> f64 {
    let spread = |serial: f64| serial + (1.0 - serial) / w.threads.max(1.0);
    match st {
        // work per request, per distinct URL, per client IP
        Stage::Rules => w.p * (0.14 * w.n + 1.95 * w.urls) * spread(0.05),
        Stage::Analysis => w.p * (0.65 * w.n + 1.05 * w.urls) * spread(0.05),
        // the ASN data, then each IP on one thread: ranked, its ASN and IOCs, the clusters
        Stage::Intel => 0.25 + w.p * 0.5 * w.ips,
        Stage::Writing => {
            let us: f64 = writing_steps(w.n, w.rows, w.hits, w.ips, o).iter().sum();
            us * 1e-6 * (w.p / P_REF) * spread(0.1) / spread_ref(0.1)
        }
        // rules-only: the matches of the kept requests; the ASN data and the IOCs of every IP;
        // the timeline, the rule table, the hashes, the summary and the audit log
        Stage::Finishing => {
            let us = 0.15 * w.kept + 1.8 * w.ips + (1.4 + if o.json { 2.6 } else { 0.0 }) * w.rows + o.hash_us() + 350_000.0;
            us * 1e-6 * (w.p / P_STREAM_REF) * spread(0.2) / spread_ref(0.2)
        }
        Stage::Reading | Stage::Streaming => 0.0,
    }
}

/// `spread` with the 4 threads the writing constants were measured with.
fn spread_ref(serial: f64) -> f64 {
    serial + (1.0 - serial) / 4.0
}

/// The parts of the status line: the bar, the share of the scan done, the stage and its counter,
/// the memory in use (with and without the limit) and the time left.
struct Parts {
    bar: String,
    pct: String,
    what: String,
    mem: String,
    mem_short: String,
    eta: String,
}

impl Parts {
    /// The line in at most `width` characters. The time left always shows: the memory limit goes
    /// first, then the bar, then the memory.
    fn fit(&self, width: usize) -> String {
        let join = |xs: &[&str]| xs.iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join("  ");
        let head = format!("{} {}", self.bar, self.pct);
        for t in [
            join(&[&head, &self.what, &self.mem, &self.eta]),
            join(&[&head, &self.what, &self.mem_short, &self.eta]),
            join(&[&self.pct, &self.what, &self.mem_short, &self.eta]),
            join(&[&self.pct, &self.what, &self.eta]),
        ] {
            if t.chars().count() <= width {
                return t;
            }
        }
        join(&[&self.pct, &self.what, &self.eta]).chars().take(width).collect()
    }

    /// The line without the bar, for a log file.
    fn plain(&self) -> String {
        [self.pct.trim(), &self.what, &self.mem, &self.eta].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join("  ")
    }
}

/// The parts of the status line.
fn line(s: &mut State) -> Option<Parts> {
    let st = s.stage?;
    let done = DONE.load(Ordering::Relaxed);
    let total = TOTAL.load(Ordering::Relaxed);
    let el = s.stage_start.elapsed().as_secs_f64();
    let frac = if total > 0 { (done as f64 / total as f64).min(1.0) } else { 0.0 };
    // while reading: the rest of reading at its speed so far, plus the stages to come estimated
    // from what was read; later: the rest of the stage, plus the stages after it
    let reading = matches!(st, Stage::Reading | Stage::Streaming);
    let left = if reading {
        if frac > 0.0 && el > 0.5 {
            estimate(s, frac);
        }
        let future: f64 = s.plan.iter().map(|(_, t)| *t).sum();
        // the rest of reading at the speed of the second half of the time so far: the first
        // seconds are slower (the regex caches fill up), and the files may differ
        s.pace.push((el, done));
        let k = s.pace.partition_point(|x| x.0 <= el / 2.0);
        let rest = match k.checked_sub(1).map(|i| s.pace[i]) {
            Some((t, d)) if el - t >= 1.0 && done > d => total.saturating_sub(done) as f64 * (el - t) / (done - d) as f64,
            _ => el * (1.0 - frac) / frac.max(1e-9),
        };
        (frac > 0.01 && el > 1.0 && s.seen.requests > 0).then_some(rest + future)
    } else {
        let planned = s.plan.iter().find(|(x, _)| *x == st).map(|(_, t)| *t).unwrap_or(0.0);
        let rest = stage_left(planned, el, frac);
        // during the rules: the behaviour checks as much faster or slower as the rules so far
        let r = if st == Stage::Rules { learned(planned, el + rest) } else { 1.0 };
        let future: f64 = s.plan.iter().filter(|(x, _)| *x > st).map(|(x, t)| if *x == Stage::Analysis { t * r } else { *t }).sum();
        Some(rest + future)
    };
    // overall fraction for the bar: time spent over time spent plus time left
    let spent = s.started.elapsed().as_secs_f64();
    let bar_frac = left.map(|l| spent / (spent + l)).unwrap_or(0.0);
    let filled = ((bar_frac * 12.0).round() as usize).min(12);
    let bar = format!("[{}{}]", "#".repeat(filled), ".".repeat(12 - filled));
    let what = if reading && total > 0 {
        format!("{} {} of {}", st.label(), size(done), size(total))
    } else if total > 0 {
        format!("{} {:.0}%", st.label(), frac * 100.0)
    } else {
        st.label().to_string()
    };
    let used = crate::res::memory_used();
    let mem_short = used.map(|m| format!("RAM {}", crate::res::gib(m))).unwrap_or_default();
    let mem = match (used, crate::res::limit()) {
        (Some(m), Some(l)) => format!("RAM {} of {}", crate::res::gib(m), crate::res::gib(l)),
        _ => mem_short.clone(),
    };
    let eta = match left {
        Some(l) => format!("about {} left", dur(l)),
        None => "estimating time".to_string(),
    };
    let pct = format!("{:>3.0}%", bar_frac * 100.0);
    Some(Parts { bar, pct, what, mem, mem_short, eta })
}

/// How much longer than planned the rules take (`secs` of `planned`), for the plan of the
/// behaviour checks: on the test sets both are faster or slower than planned by about the same
/// factor (the later stages depend less on the input format than parsing does).
fn learned(planned: f64, secs: f64) -> f64 {
    if planned < 0.5 {
        return 1.0;
    }
    (secs / planned).clamp(0.4, 2.5)
}

/// Seconds left in a stage that was planned to take `planned` seconds, is `el` seconds in and
/// `frac` done. The plan counts at first; the speed measured in the stage takes over as the stage
/// goes on, and fully by the time the stage has run as long as planned. (The first seconds of a
/// stage are slower: the regex caches fill up, so its early speed alone would be too low.)
fn stage_left(planned: f64, el: f64, frac: f64) -> f64 {
    let by_plan = (planned - el).max(1.0);
    if frac <= 0.01 || el < 1.0 {
        return by_plan;
    }
    let by_speed = el * (1.0 - frac) / frac;
    let w = if planned > 0.0 { frac.max((el / planned - 0.3) / 0.7).clamp(0.0, 1.0) } else { 1.0 };
    w * by_speed + (1.0 - w) * by_plan
}

/// "1.2 GB", "350 MB"
fn size(b: u64) -> String {
    if b >= 1 << 30 {
        format!("{:.1} GB", b as f64 / (1u64 << 30) as f64)
    } else {
        format!("{} MB", b >> 20)
    }
}

/// "40 s", "4 min", "1 h 10 min"
pub fn dur(s: f64) -> String {
    let s = s.max(0.0);
    if s < 60.0 {
        format!("{} s", ((s / 5.0).ceil() * 5.0).max(5.0) as u64)
    } else if s < 3600.0 {
        format!("{} min", (s / 60.0).round().max(1.0) as u64)
    } else {
        format!("{} h {} min", (s / 3600.0) as u64, ((s % 3600.0) / 60.0).round() as u64)
    }
}

fn draw(force: bool) {
    let _g = OUT.lock();
    let Some(mut s) = state() else { return };
    if s.mode == Mode::Off {
        return;
    }
    let Some(parts) = line(&mut s) else { return };
    match s.mode {
        Mode::Live => {
            // one column less than the terminal, so the cursor does not wrap to a new line
            let cols = console::Term::stderr().size_checked().map(|(_, c)| c as usize).unwrap_or(80);
            let text = parts.fit(cols.clamp(20, 200) - 1);
            let pad = s.width.saturating_sub(text.chars().count());
            let mut err = std::io::stderr().lock();
            let _ = write!(err, "\r{text}{}", " ".repeat(pad));
            let _ = err.flush();
            s.width = text.chars().count();
            s.shown = true;
        }
        Mode::Plain => {
            if force || s.last_plain.elapsed() >= Duration::from_secs(30) {
                s.last_plain = Instant::now();
                let mut err = std::io::stderr().lock();
                let _ = writeln!(err, "  progress: {}", parts.plain());
            }
        }
        Mode::Off => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_fits() {
        let p = Parts {
            bar: "[#####.......]".into(),
            pct: " 41%".into(),
            what: "reading 4.1 GB of 10.0 GB".into(),
            mem: "RAM 2.3 GB of 7.5 GB".into(),
            mem_short: "RAM 2.3 GB".into(),
            eta: "about 3 min left".into(),
        };
        assert_eq!(p.fit(100), "[#####.......]  41%  reading 4.1 GB of 10.0 GB  RAM 2.3 GB of 7.5 GB  about 3 min left");
        assert_eq!(p.fit(79), "[#####.......]  41%  reading 4.1 GB of 10.0 GB  RAM 2.3 GB  about 3 min left");
        assert_eq!(p.fit(70), " 41%  reading 4.1 GB of 10.0 GB  RAM 2.3 GB  about 3 min left");
        assert_eq!(p.fit(50), " 41%  reading 4.1 GB of 10.0 GB  about 3 min left");
        assert_eq!(p.fit(30).chars().count(), 30);
        assert_eq!(p.plain(), "41%  reading 4.1 GB of 10.0 GB  RAM 2.3 GB of 7.5 GB  about 3 min left");
    }

    #[test]
    fn durations() {
        assert_eq!(dur(3.0), "5 s");
        assert_eq!(dur(42.0), "45 s");
        assert_eq!(dur(150.0), "3 min");
        assert_eq!(dur(4000.0), "1 h 7 min");
    }
}
