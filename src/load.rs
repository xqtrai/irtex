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
    events: Vec<Event>,
    lines: u64,
    outside: u64,
    first: i64,
    last: i64,
    formats: [u64; NFMT],
    joined: u64,
    unreadable: Vec<(u32, String)>,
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
    let members: Arc<Mutex<Vec<(usize, Vec<input::Member>)>>> = Arc::new(Mutex::new(Vec::new()));
    let notes_of: Arc<Mutex<Vec<(usize, Vec<String>)>>> = Arc::new(Mutex::new(Vec::new()));
    let bytes = Arc::new(AtomicU64::new(0));
    let files = Arc::new(files);
    let readers = threads.min(nfiles).clamp(1, 4);

    let mut infos: Vec<FileInfo> = files.iter().map(|p| FileInfo { path: p.clone(), lines: 0, parsed: 0, outside: 0, formats: [0; NFMT], first: i64::MAX, last: i64::MIN, error: None, notes: Vec::new(), joined: 0, members: Vec::new(), unreadable: Vec::new() }).collect();
    let mut events: Vec<Event> = Vec::new();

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
                if i >= files.len() {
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
                                eprintln!("warning: {}: {x}", files[i].display());
                            }
                            if notes.len() > 5 {
                                eprintln!("warning: {}: {} more (audit.log lists them)", files[i].display(), notes.len() - 5);
                            }
                            notes_of.lock().unwrap().push((i, notes));
                        }
                        if !r.members.is_empty() {
                            members.lock().unwrap().push((i, r.members));
                        }
                    }
                    Err(e) => {
                        eprintln!("warning: {}: {e:#}", files[i].display());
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
            fi.joined += o.joined;
            fi.unreadable.extend(o.unreadable);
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
    Loaded { events, files: infos, bytes_read: bytes.load(Ordering::Relaxed) }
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
    let mut o = ChunkOut { file: c.file, events: Vec::with_capacity(text.len() / 200 + 16), lines: 0, outside: 0, first: i64::MAX, last: i64::MIN, formats: [0u64; NFMT], joined: 0, unreadable: Vec::new() };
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
                if let Some(r) = p.parse(buf) {
                    take(&mut o, &r, *at);
                    o.joined += 1;
                    pending = None;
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
        match p.parse(line) {
            Some(r) => take(&mut o, &r, line_no),
            None => {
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
    o
}

#[cfg(test)]
mod tests {
    use super::*;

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
