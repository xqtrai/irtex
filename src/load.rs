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
}

pub struct Loaded {
    pub events: Vec<Event>,
    pub files: Vec<FileInfo>,
    pub bytes_read: u64,
}

struct ChunkOut {
    file: u32,
    events: Vec<Event>,
    lines: u64,
    outside: u64,
    first: i64,
    last: i64,
    formats: [u64; NFMT],
}

/// What to keep: requests inside [from, to] (seconds, inclusive), read with these custom formats.
#[derive(Clone)]
pub struct Opts {
    pub client: ClientField,
    pub from: i64,
    pub to: i64,
    pub custom: Arc<Vec<parse::Delim>>,
}

pub fn load(files: Vec<PathBuf>, strings: &Strings, opts: &Opts, threads: usize, progress: bool) -> Loaded {
    let nfiles = files.len();
    let (tx, rx) = mpsc::sync_channel::<input::Chunk>(threads * 2);
    let rx = Arc::new(Mutex::new(rx));
    let (otx, orx) = mpsc::channel::<ChunkOut>();
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let errors: Arc<Mutex<Vec<(usize, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let bytes = Arc::new(AtomicU64::new(0));
    let files = Arc::new(files);
    let readers = threads.min(nfiles).clamp(1, 4);

    let mut infos: Vec<FileInfo> = files.iter().map(|p| FileInfo { path: p.clone(), lines: 0, parsed: 0, outside: 0, formats: [0; NFMT], first: i64::MAX, last: i64::MIN, error: None }).collect();
    let mut events: Vec<Event> = Vec::new();

    std::thread::scope(|sc| {
        for _ in 0..readers {
            let tx = tx.clone();
            let next = next.clone();
            let files = files.clone();
            let errors = errors.clone();
            let bytes = bytes.clone();
            sc.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= files.len() {
                    break;
                }
                match input::read_chunks(i as u32, &files[i], |c| {
                    let _ = tx.send(c);
                }) {
                    Ok(n) => {
                        bytes.fetch_add(n, Ordering::Relaxed);
                    }
                    Err(e) => errors.lock().unwrap().push((i, e.to_string())),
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
                let _ = otx.send(parse_chunk(c, strings, opts));
            });
        }
        drop(otx);
        let mut done_chunks = 0u64;
        for o in orx {
            let fi = &mut infos[o.file as usize];
            fi.lines += o.lines;
            fi.parsed += o.events.len() as u64 + o.outside;
            fi.outside += o.outside;
            fi.first = fi.first.min(o.first);
            fi.last = fi.last.max(o.last);
            for k in 0..NFMT {
                fi.formats[k] += o.formats[k];
            }
            events.extend_from_slice(&o.events);
            done_chunks += 1;
            if progress && done_chunks % 25 == 0 {
                eprint!("\r  read {} MB, {} requests   ", bytes.load(Ordering::Relaxed) >> 20, events.len());
            }
        }
    });
    if progress {
        eprintln!("\r  read {} MB, {} requests   ", bytes.load(Ordering::Relaxed) >> 20, events.len());
    }
    for (i, e) in errors.lock().unwrap().drain(..) {
        infos[i].error = Some(e);
    }
    Loaded { events, files: infos, bytes_read: bytes.load(Ordering::Relaxed) }
}

fn parse_chunk(c: input::Chunk, strings: &Strings, opts: &Opts) -> ChunkOut {
    let text = String::from_utf8_lossy(&c.data);
    let mut p = LineParser::new(c.fields.as_deref().map(|s| s.as_str()), opts.custom.clone());
    let mut out = Vec::with_capacity(text.len() / 200 + 16);
    let mut formats = [0u64; NFMT];
    let (mut lines, mut outside, mut first, mut last) = (0u64, 0u64, i64::MAX, i64::MIN);
    for (i, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            p.directive(line);
            continue;
        }
        lines += 1;
        let Some(r) = p.parse(line) else {
            // a line naming the columns of a delimited file is a layout, not a request
            if p.header(line) {
                lines -= 1;
            }
            continue;
        };
        {
            formats[r.fmt as usize] += 1;
            first = first.min(r.ts);
            last = last.max(r.ts);
            if r.ts < opts.from || r.ts > opts.to {
                outside += 1;
                continue;
            }
            out.push(parse::to_event(&r, strings, opts.client, c.file, c.first_line + i as u32));
        }
    }
    ChunkOut { file: c.file, events: out, lines, outside, first, last, formats }
}
