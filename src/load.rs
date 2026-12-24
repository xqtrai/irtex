//! Reads every log file in parallel: reader threads cut files into chunks, parser threads turn
//! chunks into events.

use crate::event::*;
use crate::input;
use crate::parse::{self, ClientField, LineParser};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

pub struct FileInfo {
    pub path: PathBuf,
    pub lines: u64,
    /// lines read as requests (inside and outside the time window)
    pub parsed: u64,
    /// requests left out by --from / --to
    pub outside: u64,
    pub formats: [u64; NFMT],
    /// first and last request time in the file (seconds), i64::MAX / i64::MIN when none
    pub first: i64,
    pub last: i64,
    pub error: Option<String>,
    /// what reading noticed: zip members not read, several copies of one file in a zip
    pub notes: Vec<String>,
    /// IIS requests whose URL held line breaks, so the log split them over several lines; put
    /// back together
    pub joined: u64,
    /// the members of a zip archive, with their SHA-256
    pub members: Vec<input::Member>,
    /// the first lines that could not be read: line number and the start of the line
    pub unreadable: Vec<(u32, String)>,
}

pub struct Loaded {
    pub events: Vec<Event>,
    pub files: Vec<FileInfo>,
    pub bytes_read: u64,
}

struct ChunkOut {
    file: u32,
    first_line: u32,
    events: Vec<Event>,
    lines: u64,
    outside: u64,
    first: i64,
    last: i64,
    formats: [u64; NFMT],
    joined: u64,
    unreadable: Vec<(u32, String)>,
    /// seconds the parser spent on the chunk (for the time-left estimate)
    secs: f64,
    /// requests read and left out of `events` by the rules-only scan (no rule matched them)
    dropped: u64,
}

/// Distinct values of one field, counted while reading (a bit per string id).
#[derive(Default)]
struct Distinct {
    bits: Vec<u64>,
    n: u64,
}

impl Distinct {
    #[inline]
    fn mark(&mut self, s: Sym) {
        let i = sym_idx(s);
        let w = i >> 6;
        if w >= self.bits.len() {
            self.bits.resize((w + 1).next_power_of_two(), 0);
        }
        let b = 1u64 << (i & 63);
        if self.bits[w] & b == 0 {
            self.bits[w] |= b;
            self.n += 1;
        }
    }
}

/// What to keep: requests inside [from, to] (seconds, inclusive), read with these custom formats.
#[derive(Clone)]
pub struct Opts {
    pub client: ClientField,
    pub from: i64,
    pub to: i64,
    pub custom: Arc<Vec<parse::Delim>>,
}

/// What reading all files gave besides the requests: per file what was read, and the bytes.
struct ReadAll {
    infos: Vec<FileInfo>,
    bytes: u64,
}

/// The reading shared by `load` and `stream`: reader threads cut the files into chunks, `threads`
/// parser threads run `parse` on each chunk, and `take` gets each result on this thread, in the
/// order they are done. Stops early when the scan reached its memory limit.
fn read_all<T: Send>(files: Vec<PathBuf>, threads: usize, parse: impl Fn(input::Chunk) -> (ChunkOut, T) + Sync, mut take: impl FnMut(ChunkOut, T)) -> ReadAll {
    let nfiles = files.len();
    let (tx, rx) = mpsc::sync_channel::<input::Chunk>(threads * 2);
    let rx = Arc::new(Mutex::new(rx));
    let (otx, orx) = mpsc::channel::<(ChunkOut, T)>();
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let errors: Arc<Mutex<Vec<(usize, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let members: Arc<Mutex<Vec<(usize, Vec<input::Member>)>>> = Arc::new(Mutex::new(Vec::new()));
    let notes_of: Arc<Mutex<Vec<(usize, Vec<String>)>>> = Arc::new(Mutex::new(Vec::new()));
    let bytes = Arc::new(AtomicU64::new(0));
    let files = Arc::new(files);
    let readers = threads.min(nfiles).clamp(1, 4);
    let parse = &parse;

    let mut infos: Vec<FileInfo> = files.iter().map(|p| FileInfo { path: p.clone(), lines: 0, parsed: 0, outside: 0, formats: [0; NFMT], first: i64::MAX, last: i64::MIN, error: None, notes: Vec::new(), joined: 0, members: Vec::new(), unreadable: Vec::new() }).collect();

    std::thread::scope(|sc| {
        for _ in 0..readers {
            let tx = tx.clone();
            let next = next.clone();
            let files = files.clone();
            let errors = errors.clone();
            let members = members.clone();
            let notes_of = notes_of.clone();
            let bytes = bytes.clone();
            sc.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= files.len() || crate::res::over() {
                    break;
                }
                match input::read_chunks(i as u32, &files[i], |c| {
                    let _ = tx.send(c);
                }) {
                    Ok(r) => {
                        bytes.fetch_add(r.bytes, Ordering::Relaxed);
                        let notes = r.notes;
                        if !notes.is_empty() {
                            for x in notes.iter().take(5) {
                                crate::progress::say(&format!("warning: {}: {x}", files[i].display()));
                            }
                            if notes.len() > 5 {
                                crate::progress::say(&format!("warning: {}: {} more (audit.log lists them)", files[i].display(), notes.len() - 5));
                            }
                            notes_of.lock().unwrap().push((i, notes));
                        }
                        if !r.members.is_empty() {
                            members.lock().unwrap().push((i, r.members));
                        }
                    }
                    Err(e) => {
                        crate::progress::say(&format!("warning: {}: {e:#}", files[i].display()));
                        errors.lock().unwrap().push((i, format!("{e:#}")));
                    }
                }
            });
        }
        drop(tx);
        for _ in 0..threads {
            let rx = rx.clone();
            let otx = otx.clone();
            sc.spawn(move || loop {
                let c = { rx.lock().unwrap().recv() };
                let Ok(c) = c else { break };
                let t = std::time::Instant::now();
                let (mut o, x) = parse(c);
                o.secs = t.elapsed().as_secs_f64();
                let _ = otx.send((o, x));
            });
        }
        drop(otx);
        for (mut o, x) in orx {
            let fi = &mut infos[o.file as usize];
            fi.lines += o.lines;
            fi.parsed += o.events.len() as u64 + o.outside + o.dropped;
            fi.outside += o.outside;
            fi.first = fi.first.min(o.first);
            fi.last = fi.last.max(o.last);
            fi.joined += o.joined;
            fi.unreadable.extend(std::mem::take(&mut o.unreadable));
            for k in 0..NFMT {
                fi.formats[k] += o.formats[k];
            }
            take(o, x);
            if crate::res::over() {
                // the readers see it too and stop; what was read is returned, the caller stops
                break;
            }
        }
    });
    for (i, e) in errors.lock().unwrap().drain(..) {
        infos[i].error = Some(e);
    }
    for (i, m) in members.lock().unwrap().drain(..) {
        infos[i].members = m;
    }
    for (i, n) in notes_of.lock().unwrap().drain(..) {
        infos[i].notes = n;
    }
    for f in infos.iter_mut() {
        f.unreadable.sort();
        f.unreadable.truncate(UNREADABLE_SAMPLES);
    }
    ReadAll { infos, bytes: bytes.load(Ordering::Relaxed) }
}

/// Reads `files` with `threads` parser threads. With `progress`, reports to the status line what
/// was read so far. Stops early, with what it read, when the scan reached its memory limit
/// (the caller then stops with `res::check`).
pub fn load(files: Vec<PathBuf>, strings: &Strings, opts: &Opts, threads: usize, progress: bool) -> Loaded {
    // the requests of each chunk, put in file and line order at the end
    let mut blocks: Vec<(u32, u32, Vec<Event>)> = Vec::new();
    let mut nev = 0usize;
    let mut done_chunks = 0u64;
    // for the time-left estimate: distinct URLs and client IPs, and the parsing time
    let (mut urls, mut ips, mut parse_secs) = (Distinct::default(), Distinct::default(), 0.0f64);
    let seen = |nev: usize, urls: &Distinct, ips: &Distinct, parse_secs: f64| crate::progress::Seen { requests: nev as u64, distinct: strings.rodeo.len() as u64, urls: urls.n, ips: ips.n, parse_secs, kept: 0, rows: 0 };
    let r = read_all(files, threads, |c| (parse_chunk(c, strings, opts), ()), |o, ()| {
        nev += o.events.len();
        if progress {
            for e in &o.events {
                urls.mark(e.url);
                ips.mark(e.ip);
            }
            parse_secs += o.secs;
        }
        blocks.push((o.file, o.first_line, o.events));
        done_chunks += 1;
        if progress && done_chunks % 8 == 0 {
            crate::progress::seen(seen(nev, &urls, &ips, parse_secs));
        }
    });
    if progress {
        crate::progress::seen(seen(nev, &urls, &ips, parse_secs));
    }
    Loaded { events: in_order(blocks, nev), files: r.infos, bytes_read: r.bytes }
}

/// The requests of the chunks as one list of exactly the right size, in file and line order:
/// the same order in every run, whatever order the threads finished in. Each chunk is freed once
/// it is copied, so the list never needs room for twice the requests (a growing list would,
/// while it moves). When the scan reached its memory limit no list is built: it stops.
fn in_order(mut blocks: Vec<(u32, u32, Vec<Event>)>, nev: usize) -> Vec<Event> {
    let nev = if crate::res::over() {
        blocks.clear();
        0
    } else {
        nev
    };
    blocks.sort_unstable_by_key(|b| (b.0, b.1));
    let mut events: Vec<Event> = Vec::with_capacity(nev);
    let mut freed = 0usize;
    for (_, _, ev) in blocks {
        events.extend_from_slice(&ev);
        freed += ev.capacity() * std::mem::size_of::<Event>();
        drop(ev);
        if freed >= 256 << 20 {
            crate::res::release_memory();
            freed = 0;
        }
    }
    crate::res::release_memory();
    events
}

/// What the rules-only scan keeps of each chunk, and what it needs to decide.
pub struct StreamCfg<'a> {
    pub engine: &'a crate::engine::Engine,
    pub keywords: Option<&'a crate::hunt::Keywords>,
    /// keep every request of this client IP: an IP asked for with --ip, or a known IOC IP
    pub keep_ip: &'a (dyn Fn(&str) -> bool + Sync),
    /// keep every request (--full-timeline)
    pub keep_all: bool,
    /// the timeline level: a request whose rules cannot reach it is kept without its texts (URL,
    /// user agent, referrer, user, XFF, extra fields), for the rule table only
    pub min_level: crate::rules::Level,
    pub th: &'a crate::config::Thresholds,
}

/// One client IP over every request read (24 bytes: a case can have millions of IPs).
#[derive(Clone, Copy, Debug)]
pub struct IpTotal {
    pub n: u64,
    pub first: i64,
    pub last: i64,
}

impl IpTotal {
    fn new() -> Self {
        IpTotal { n: 0, first: i64::MAX, last: i64::MIN }
    }
    fn merge(&mut self, o: &IpTotal) {
        self.n += o.n;
        self.first = self.first.min(o.first);
        self.last = self.last.max(o.last);
    }
}

/// What the rules-only scan read: the requests it kept, with their rule hits and keyword marks,
/// and what it counted over every request.
pub struct Streamed {
    /// the requests kept, in file and line order, and the files read
    pub loaded: Loaded,
    pub hits: crate::engine::Hits,
    pub kw: Vec<u16>,
    /// per kept request: the length of its URL's path as logged (for the soft 404 test; a request
    /// kept without its texts has no URL left)
    pub rawlen: Vec<u32>,
    /// the catch-all page sizes (soft 404), from every 2xx answer
    pub soft: crate::analyze::SoftSets,
    /// every client IP
    pub ips: ahash::AHashMap<Sym, IpTotal>,
    /// requests read (inside the time window), and how many got each status code
    pub requests: u64,
    pub answers: ahash::AHashMap<u16, u64>,
}

/// What one chunk gives the rules-only scan besides the requests it keeps.
struct Digest {
    /// per kept request: its number of rule hits, then all the hits; its keyword mark
    hits_n: Vec<u32>,
    hits: Vec<u32>,
    kw: Vec<u16>,
    rawlen: Vec<u32>,
    soft: Vec<crate::analyze::SoftSeen>,
    ips: Vec<(Sym, IpTotal)>,
    answers: Vec<(u16, u64)>,
    requests: u64,
    /// kept requests with all their strings (those that can reach the timeline)
    whole: u64,
}

/// The highest level rule `r` can give request `e` once it is known whether the answer was a
/// catch-all page (soft 404).
fn reach(rules: &[crate::rules::Rule], r: u32, e: &Event) -> crate::rules::Level {
    let ru = &rules[r as usize];
    let l = ru.effective(crate::rules::resp_of(e.status, false));
    if (200..300).contains(&e.status) && e.bytes >= 0 {
        l.max(ru.effective(crate::rules::resp_of(e.status, true)))
    } else {
        l
    }
}

/// Runs the rules on one parsed chunk (its strings are its own) and keeps what the rules-only
/// scan needs: the requests a rule or keyword matched or that come from a kept IP, with their
/// strings moved to `global` (only the IP, method and host when no rule can bring the request
/// to the timeline level); and the counts over every request.
fn digest(o: &mut ChunkOut, local: &Strings, global: &Strings, cfg: &StreamCfg) -> Digest {
    use ahash::AHashMap;
    let ev = std::mem::take(&mut o.events);
    let hits = cfg.engine.detect_chunk(&ev, local);
    let kw = match cfg.keywords {
        Some(k) => k.marks_chunk(&ev, local),
        None => Vec::new(),
    };
    // the global string of each local one, made when first needed
    let mut map: Vec<Option<Sym>> = vec![None; local.rodeo.len()];
    let mut g = |s: Sym| -> Sym { *map[sym_idx(s)].get_or_insert_with(|| global.intern(local.get(s))) };
    let key = |k: u32| -> Sym { lasso::Key::try_from_usize(k as usize).unwrap() };
    // client IPs and answers over every request
    let mut ipt: AHashMap<u32, (IpTotal, bool)> = AHashMap::new();
    let mut answers: AHashMap<u16, u64> = AHashMap::new();
    // 2xx answers with a logged size (not HEAD), for the soft 404 test: (host, size, URL) -> count
    let mut soft: AHashMap<(u32, i64, u32), u32> = AHashMap::new();
    let head = local.rodeo.get("HEAD");
    for e in &ev {
        let t = ipt.entry(sym_idx(e.ip) as u32).or_insert_with(|| (IpTotal::new(), (cfg.keep_ip)(local.get(e.ip))));
        t.0.n += 1;
        t.0.first = t.0.first.min(e.ts);
        t.0.last = t.0.last.max(e.ts);
        *answers.entry(e.status).or_default() += 1;
        if (200..300).contains(&e.status) && e.bytes >= 0 && Some(e.method) != head {
            *soft.entry((sym_idx(e.host) as u32, e.bytes, sym_idx(e.url) as u32)).or_default() += 1;
        }
    }
    let mut paths: AHashMap<u32, (u64, u64, u32, u32)> = AHashMap::new();
    let mut soft_seen = Vec::with_capacity(soft.len());
    for ((h, b, u), n) in soft {
        let (path, topdir, len, rawlen) = *paths.entry(u).or_insert_with(|| {
            let (p, rawlen) = crate::analyze::soft_path(local.get(key(u)));
            (crate::analyze::path_key(&p), crate::analyze::top_dir(&p), p.len() as u32, rawlen)
        });
        soft_seen.push(crate::analyze::SoftSeen { host: sym_idx(g(key(h))) as u32, bytes: b, rawlen, path, topdir, len, n });
    }
    // the requests kept
    let rules = &cfg.engine.rules;
    let dash = global.dash;
    let mut kept = Vec::new();
    let (mut hits_n, mut hdata, mut kwk, mut rawlen) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut nwhole = 0u64;
    for (j, e) in ev.iter().enumerate() {
        let h = hits.of(j);
        let k = kw.get(j).copied().unwrap_or(crate::hunt::NO_KW);
        let whole = cfg.keep_all || k != crate::hunt::NO_KW || ipt[&(sym_idx(e.ip) as u32)].1 || h.iter().any(|r| reach(rules, *r, e) >= cfg.min_level);
        if whole || !h.is_empty() {
            let raw = local.get(e.url);
            rawlen.push(raw.find('?').unwrap_or(raw.len()) as u32);
            nwhole += whole as u64;
            kept.push(if whole {
                Event { ip: g(e.ip), method: g(e.method), url: g(e.url), ua: g(e.ua), referer: g(e.referer), host: g(e.host), user: g(e.user), xff: g(e.xff), extra: g(e.extra), ..*e }
            } else {
                Event { ip: g(e.ip), method: g(e.method), url: dash, ua: dash, referer: dash, host: g(e.host), user: dash, xff: dash, extra: dash, ..*e }
            });
            hits_n.push(h.len() as u32);
            hdata.extend_from_slice(h);
            kwk.push(k);
        }
    }
    let requests = ev.len() as u64;
    o.dropped = requests - kept.len() as u64;
    o.events = kept;
    let ips = ipt.into_iter().map(|(k, (t, _))| (g(key(k)), t)).collect();
    Digest { hits_n, hits: hdata, kw: kwk, rawlen, soft: soft_seen, ips, answers: answers.into_iter().collect(), requests, whole: nwhole }
}

/// The rules-only scan: reads `files` like `load`, runs the rules on each chunk as it is read
/// and keeps only what `cfg` asks for, so that the memory it needs grows with the matches, not
/// with the logs. Stops early when the scan reached its memory limit (the caller then stops).
pub fn stream(files: Vec<PathBuf>, strings: &Strings, opts: &Opts, threads: usize, cfg: &StreamCfg) -> Streamed {
    type Block = (u32, u32, Vec<Event>, Vec<u32>, Vec<u32>, Vec<u16>, Vec<u32>);
    let mut blocks: Vec<Block> = Vec::new();
    let mut soft = crate::analyze::SoftStats::default();
    let mut ips: ahash::AHashMap<Sym, IpTotal> = ahash::AHashMap::new();
    let mut answers: ahash::AHashMap<u16, u64> = ahash::AHashMap::new();
    let (mut requests, mut nkept, mut nwhole, mut parse_secs, mut done_chunks) = (0u64, 0usize, 0u64, 0.0f64, 0u64);
    let r = read_all(
        files,
        threads,
        |c| {
            let local = Strings::new();
            let mut o = parse_chunk(c, &local, opts);
            let d = digest(&mut o, &local, strings, cfg);
            (o, d)
        },
        |o, d| {
            requests += d.requests;
            for x in &d.soft {
                soft.add(x, cfg.th);
            }
            for (s, t) in &d.ips {
                ips.entry(*s).or_insert_with(IpTotal::new).merge(t);
            }
            for (s, c) in d.answers {
                *answers.entry(s).or_default() += c;
            }
            nkept += o.events.len();
            nwhole += d.whole;
            parse_secs += o.secs;
            blocks.push((o.file, o.first_line, o.events, d.hits_n, d.hits, d.kw, d.rawlen));
            done_chunks += 1;
            if done_chunks % 8 == 0 {
                crate::progress::seen(crate::progress::Seen { requests, distinct: 0, urls: 0, ips: ips.len() as u64, parse_secs, kept: nkept as u64, rows: nwhole });
            }
            // each chunk's strings were freed after its rules ran: give that memory back to the
            // system now and then, or the allocator keeps it for later
            if done_chunks % 64 == 0 {
                crate::res::release_memory();
            }
        },
    );
    crate::progress::seen(crate::progress::Seen { requests, distinct: 0, urls: 0, ips: ips.len() as u64, parse_secs, kept: nkept as u64, rows: nwhole });
    if std::env::var_os("IRTEX_TIMES").is_some() {
        crate::progress::say(&format!("  streamed: {requests} requests, {nkept} kept, {} IPs, {} strings, {} soft 404 groups", ips.len(), strings.rodeo.len(), soft.groups()));
    }
    if crate::res::over() {
        blocks.clear();
    }
    // in file and line order, as `load` gives them
    blocks.sort_unstable_by_key(|b| (b.0, b.1));
    let n: usize = blocks.iter().map(|b| b.2.len()).sum();
    let mut events: Vec<Event> = Vec::with_capacity(n);
    let mut off = Vec::with_capacity(n + 1);
    off.push(0u32);
    let mut data = Vec::new();
    let mut kw = Vec::with_capacity(n);
    let mut rawlen = Vec::with_capacity(n);
    for (_, _, ev, hn, hd, k, rl) in blocks {
        events.extend_from_slice(&ev);
        rawlen.extend_from_slice(&rl);
        let mut pos = 0usize;
        for c in hn {
            data.extend_from_slice(&hd[pos..pos + c as usize]);
            pos += c as usize;
            off.push(data.len() as u32);
        }
        kw.extend_from_slice(&k);
    }
    crate::res::release_memory();
    let soft = soft.finish(cfg.th);
    Streamed { loaded: Loaded { events, files: r.infos, bytes_read: r.bytes }, hits: crate::engine::Hits { off, data }, kw, rawlen, soft, ips, requests, answers }
}

/// A W3C (IIS) record starts with the date and time: `2026-12-10 16:25:41`.
pub(crate) fn w3c_record_start(b: &[u8]) -> bool {
    b.len() >= 19
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
        && b[11..13].iter().all(u8::is_ascii_digit)
}

/// A raw line break (LF or CR LF) inside a URL splits one request over several lines. Lines are
/// joined onto a W3C record that does not parse until it does, at most this many lines or bytes.
const MAX_JOIN_LINES: u32 = 256;
const MAX_JOIN_BYTES: usize = 1 << 20;
/// Lines that could not be read are listed in audit.log, this many per file.
const UNREADABLE_SAMPLES: usize = 20;

/// Lines whose parsing panicked (a parser bug). Each is skipped, kept as an unreadable line in
/// audit.log, and the scan goes on.
pub static PARSER_ERRORS: AtomicU64 = AtomicU64::new(0);
/// The first parser panic message, for the warning at the end of the run.
pub static FIRST_PARSER_ERROR: Mutex<Option<String>> = Mutex::new(None);

thread_local! {
    static GUARDED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs the parser on one line; a panic in it is caught and counted instead of ending the scan.
fn guard<T>(f: impl FnOnce() -> T) -> Option<T> {
    GUARDED.with(|g| g.set(true));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    GUARDED.with(|g| g.set(false));
    match r {
        Ok(v) => Some(v),
        Err(_) => {
            PARSER_ERRORS.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

/// Keeps panics inside the line parser quiet (they are counted and reported once at the end);
/// any other panic is printed as usual.
pub fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if GUARDED.with(|g| g.get()) {
            let mut first = FIRST_PARSER_ERROR.lock().unwrap_or_else(|e| e.into_inner());
            if first.is_none() {
                *first = Some(info.to_string());
            }
        } else {
            default(info);
        }
    }));
}

/// Keeps the start of a line that could not be read, for audit.log.
fn note_unreadable(o: &mut ChunkOut, line_no: u32, text: &str) {
    if o.unreadable.len() < UNREADABLE_SAMPLES {
        let cut: String = text.chars().take(300).collect();
        o.unreadable.push((line_no, cut.replace('\r', "\\r").replace('\n', "\\n")));
    }
}

fn parse_chunk(c: input::Chunk, strings: &Strings, opts: &Opts) -> ChunkOut {
    let text = String::from_utf8_lossy(&c.data);
    let mut p = LineParser::new(c.fields.as_deref().map(|s| s.as_str()), opts.custom.clone());
    let mut o = ChunkOut { file: c.file, first_line: c.first_line, events: Vec::with_capacity(text.len() / 200 + 16), lines: 0, outside: 0, first: i64::MAX, last: i64::MIN, formats: [0u64; NFMT], joined: 0, unreadable: Vec::new(), secs: 0.0, dropped: 0 };
    let take = |o: &mut ChunkOut, r: &parse::Raw, line_no: u32| {
        o.formats[r.fmt as usize] += 1;
        o.first = o.first.min(r.ts);
        o.last = o.last.max(r.ts);
        if r.ts < opts.from || r.ts > opts.to {
            o.outside += 1;
        } else {
            o.events.push(parse::to_event(r, strings, opts.client, c.file, line_no));
        }
    };
    // a W3C record that did not parse, waiting for the lines that complete it: text, line, parts
    let mut pending: Option<(String, u32, u32)> = None;
    for (i, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let line_no = c.first_line + i as u32;
        if let Some((buf, at, parts)) = pending.as_mut() {
            if !w3c_record_start(line.as_bytes()) && *parts < MAX_JOIN_LINES && buf.len() + line.len() < MAX_JOIN_BYTES {
                buf.push('\n');
                buf.push_str(line);
                *parts += 1;
                let at = *at;
                match guard(|| p.parse(buf).map(|r| take(&mut o, &r, at)).is_some()) {
                    Some(true) => {
                        o.joined += 1;
                        pending = None;
                    }
                    Some(false) => {}
                    None => {
                        let b = format!("[parser error] {buf}");
                        note_unreadable(&mut o, at, &b);
                        pending = None;
                    }
                }
                continue;
            }
            // not completed: the record and the lines joined to it stay unreadable
            o.lines += (*parts - 1) as u64;
            let (b, a) = (std::mem::take(buf), *at);
            note_unreadable(&mut o, a, &b);
            pending = None;
        }
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            p.directive(line);
            continue;
        }
        o.lines += 1;
        match guard(|| p.parse(line).map(|r| take(&mut o, &r, line_no)).is_some()) {
            Some(true) => {}
            None => note_unreadable(&mut o, line_no, &format!("[parser error] {line}")),
            Some(false) => {
                // a line naming the columns of a delimited file is a layout, not a request
                if p.header(line) {
                    o.lines -= 1;
                } else if p.w3c.is_some() && w3c_record_start(line.as_bytes()) {
                    pending = Some((line.to_string(), line_no, 1));
                } else {
                    note_unreadable(&mut o, line_no, line);
                }
            }
        }
    }
    if let Some((b, at, parts)) = pending {
        o.lines += (parts - 1) as u64;
        note_unreadable(&mut o, at, &b);
    }
    // the list was sized for short lines: give back the room it did not use, which a full scan
    // would otherwise hold until the end of reading (about 30% more on IIS logs; on Windows it
    // counts against the memory the system can hand out)
    o.events.shrink_to_fit();
    o
}

/// Parses raw bytes the way a log file chunk is parsed, for the fuzz tests (`fuzz/`).
#[doc(hidden)]
pub fn parse_for_fuzz(data: &[u8], strings: &Strings) -> Vec<Event> {
    let opts = Opts { client: ClientField::CIp, from: i64::MIN, to: i64::MAX, custom: Arc::new(Vec::new()) };
    parse_chunk(input::Chunk { file: 0, first_line: 1, data: data.to_vec(), fields: None }, strings, &opts).events
}

/// For the fuzz targets: reads `data` as one chunk the way the full scan does (`detect` on every
/// request) and the way the rules-only scan does (`digest`), and panics where the two disagree:
/// the rules matched, the keyword marks, the requests kept and their texts, and the counts over
/// every request.
#[doc(hidden)]
pub fn rules_only_check_for_fuzz(data: &[u8], engine: &crate::engine::Engine, min_level: crate::rules::Level) {
    use crate::hunt::NO_KW;
    let opts = Opts { client: ClientField::CIp, from: i64::MIN, to: i64::MAX, custom: Arc::new(Vec::new()) };
    let chunk = || input::Chunk { file: 0, first_line: 1, data: data.to_vec(), fields: None };
    // the full scan: every request in memory, the rules on all of them at once
    let fs = Strings::new();
    let full = parse_chunk(chunk(), &fs, &opts).events;
    let hits = engine.detect(&full, &fs);
    let one = engine.detect_chunk(&full, &fs);
    for (j, f) in full.iter().enumerate() {
        assert_eq!(hits.of(j), one.of(j), "detect and detect_chunk differ on line {}", f.line);
    }
    let words: Vec<String> = ["passwd", "wp-admin", "../", "union select"].iter().map(|w| w.to_string()).collect();
    let marks = crate::hunt::keyword_marks(&full, &fs, &words);
    let kw = crate::hunt::Keywords::new(&words).unwrap();
    let keep_ip = |ip: &str| ip.ends_with('7');
    // the rules-only scan of the same bytes, with strings of its own
    let (local, global) = (Strings::new(), Strings::new());
    let mut o = parse_chunk(chunk(), &local, &opts);
    let th = crate::config::Thresholds::default();
    let cfg = StreamCfg { engine, keywords: Some(&kw), keep_ip: &keep_ip, keep_all: false, min_level, th: &th };
    let d = digest(&mut o, &local, &global, &cfg);
    // kept: every request a rule or a keyword matched or from a kept IP, in order, with its hits;
    // with all its texts when it can reach the timeline, else only its IP, method and host
    let same = |a: Sym, b: Sym| global.get(a) == fs.get(b);
    let mut kept = o.events.iter().enumerate();
    let (mut at, mut whole) = (0usize, 0u64);
    for (j, f) in full.iter().enumerate() {
        let (h, mark, ip_kept) = (hits.of(j), marks[j], keep_ip(fs.get(f.ip)));
        if h.is_empty() && mark == NO_KW && !ip_kept {
            continue;
        }
        let (i, k) = kept.next().unwrap_or_else(|| panic!("line {} not kept", f.line));
        assert_eq!((k.line, k.ts, k.status, k.bytes), (f.line, f.ts, f.status, f.bytes));
        let n = d.hits_n[i] as usize;
        assert_eq!(&d.hits[at..at + n], h, "hits of line {}", f.line);
        at += n;
        assert_eq!(d.kw[i], mark, "keyword mark of line {}", f.line);
        assert!(same(k.ip, f.ip) && same(k.method, f.method) && same(k.host, f.host), "IP, method or host of line {}", f.line);
        let texts = [(k.url, f.url), (k.ua, f.ua), (k.referer, f.referer), (k.user, f.user), (k.xff, f.xff), (k.extra, f.extra)];
        if mark != NO_KW || ip_kept || h.iter().any(|r| reach(&engine.rules, *r, f) >= min_level) {
            whole += 1;
            assert!(texts.iter().all(|&(a, b)| same(a, b)), "texts of line {}", f.line);
        } else {
            assert!(texts.iter().all(|&(a, _)| a == global.dash), "line {} kept with its texts", f.line);
        }
        let url = fs.get(f.url);
        assert_eq!(d.rawlen[i] as usize, url.find('?').unwrap_or(url.len()), "path length of line {}", f.line);
    }
    assert!(kept.next().is_none(), "a request kept that nothing matched");
    assert_eq!((at, whole), (d.hits.len(), d.whole));
    // the counts over every request
    assert_eq!((d.requests, o.dropped), (full.len() as u64, (full.len() - o.events.len()) as u64));
    let mut ips: ahash::AHashMap<&str, IpTotal> = ahash::AHashMap::new();
    let mut answers: ahash::AHashMap<u16, u64> = ahash::AHashMap::new();
    for f in &full {
        let t = ips.entry(fs.get(f.ip)).or_insert_with(IpTotal::new);
        t.n += 1;
        t.first = t.first.min(f.ts);
        t.last = t.last.max(f.ts);
        *answers.entry(f.status).or_default() += 1;
    }
    assert_eq!(d.ips.len(), ips.len());
    for (s, t) in &d.ips {
        let w = ips[global.get(*s)];
        assert_eq!((t.n, t.first, t.last), (w.n, w.first, w.last), "IP {}", global.get(*s));
    }
    assert_eq!(d.answers.iter().copied().collect::<ahash::AHashMap<u16, u64>>(), answers);
    let head = fs.rodeo.get("HEAD");
    let soft = full.iter().filter(|f| (200..300).contains(&f.status) && f.bytes >= 0 && Some(f.method) != head).count() as u64;
    assert_eq!(d.soft.iter().map(|x| x.n as u64).sum::<u64>(), soft, "2xx answers counted for the soft 404 test");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_catches_a_panic_and_counts_it() {
        let before = PARSER_ERRORS.load(Ordering::Relaxed);
        assert_eq!(guard(|| 7), Some(7));
        assert_eq!(guard(|| -> u32 { panic!("test") }), None);
        assert!(PARSER_ERRORS.load(Ordering::Relaxed) > before);
    }

    /// Inputs that once crashed the parser (found by `fuzz/`): they must parse without a panic.
    #[test]
    fn fuzz_regressions_parse() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz-regressions/parse");
        let mut n = 0;
        for f in std::fs::read_dir(&dir).unwrap() {
            let data = std::fs::read(f.unwrap().path()).unwrap();
            let strings = Strings::new();
            let _ = parse_for_fuzz(&data, &strings);
            n += 1;
        }
        assert!(n >= 2);
    }

    #[test]
    fn joins_iis_records_split_by_line_breaks() {
        let fields = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";
        let log = format!(
            "{fields}\r\n\
             2026-12-10 16:25:41 10.0.0.5 GET /a:\u{201d},1)\n#If+P=0\r\nEnd+Sub\n#EndIf\n'a/default.aspx x 80 - 203.0.113.7 UA - 200 0 0 5\r\n\
             2026-12-10 16:25:42 10.0.0.5 GET /cut\n#If+P=0\r\n\
             2026-12-10 16:25:43 10.0.0.5 GET /ok.aspx - 80 - 203.0.113.8 UA - 200 0 0 5\r\n"
        );
        let strings = Strings::new();
        let opts = Opts { client: parse::ClientField::CIp, from: i64::MIN, to: i64::MAX, custom: Arc::new(Vec::new()) };
        let o = parse_chunk(input::Chunk { file: 0, first_line: 1, data: log.into_bytes(), fields: None }, &strings, &opts);
        assert_eq!(o.events.len(), 2);
        assert_eq!(o.joined, 1);
        assert_eq!(o.events[0].line, 2);
        assert!(strings.get(o.events[0].url).contains("#If+P=0"));
        // the record that never completes: its two lines are counted, not read
        assert_eq!(o.lines, 4);
    }
}
