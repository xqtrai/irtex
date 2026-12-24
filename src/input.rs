//! Finding log files and reading them (plain, rotated, gz, bz2, xz, zst, zip) in chunks that the
//! parser threads take in parallel.

use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const OUR_OUTPUT: [&str; 6] = ["timeline", "ip_summary", "irtex_", "_report.txt", "summary.txt", "detections_by_rule"];

fn looks_like_log(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if OUR_OUTPUT.iter().any(|p| n.contains(p)) {
        return false;
    }
    n.ends_with(".log")
        || n.contains(".log.")
        || n.contains(".log-")
        || n.ends_with("_log")
        || n.contains("_log.")
        || n.contains("_log-")
        || n.starts_with("access")
        || n.starts_with("u_ex")
        || n.starts_with("ex")
            && n.chars().nth(2).map(|c| c.is_ascii_digit()).unwrap_or(false)
        || n.starts_with("httperr")
        || n.ends_with(".json")
        || n.ends_with(".jsonl")
        || n.ends_with(".ndjson")
        || n.ends_with(".zip")
        || n.ends_with(".gz") && (n.contains("log") || n.contains("access") || n.contains("elasticloadbalancing") || n.contains("cloudfront"))
        || n.contains("elasticloadbalancing")
}

fn glob_match(pat: &str, name: &str) -> bool {
    // * and ? only, case-insensitive
    let p: Vec<char> = pat.to_ascii_lowercase().chars().collect();
    let s: Vec<char> = name.to_ascii_lowercase().chars().collect();
    let (mut pi, mut si, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Every log file under the given paths. A path naming a file is read whatever its name.
pub fn find_files(paths: &[PathBuf], extra: &[String]) -> Vec<PathBuf> {
    find_files_all(paths, extra).0
}

/// The log files under the given paths, and the other files found there (not read; listed in the
/// audit log so nobody wonders whether they were looked at).
pub fn find_files_all(paths: &[PathBuf], extra: &[String]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    for p in paths {
        if p.is_file() {
            out.push(p.clone());
            continue;
        }
        // links inside the folder are not followed: one could point out of the evidence (another
        // case, /proc, /dev/stdin) or loop. They are listed as not read; a path given on the
        // command line is read whatever it is.
        for e in WalkDir::new(p).follow_links(false).into_iter().filter_map(|e| e.ok()) {
            if e.path_is_symlink() && e.depth() > 0 {
                skipped.push(e.path().to_path_buf());
                continue;
            }
            if !e.file_type().is_file() {
                continue;
            }
            let name = e.file_name().to_string_lossy();
            if looks_like_log(&name) || extra.iter().any(|g| glob_match(g, &name)) {
                out.push(e.path().to_path_buf());
            } else {
                skipped.push(e.path().to_path_buf());
            }
        }
    }
    out.sort();
    out.dedup();
    skipped.sort();
    skipped.dedup();
    (out, skipped)
}

fn magic(path: &Path) -> Result<Vec<u8>> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut m = [0u8; 6];
    let n = f.read(&mut m)?;
    Ok(m[..n].to_vec())
}

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

/// What the first bytes say the data is compressed with, if anything.
fn packed_as(m: &[u8]) -> Option<&'static str> {
    if m.starts_with(&[0x1f, 0x8b]) {
        Some("gzip")
    } else if m.starts_with(b"BZh") {
        Some("bzip2")
    } else if m.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Some("xz")
    } else if m.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some("zstd")
    } else {
        None
    }
}

/// Wraps `r` in the decompressor its first bytes `m` call for (none for plain text).
fn decoder<'a, R: Read + 'a>(m: &[u8], r: R) -> std::io::Result<Box<dyn Read + 'a>> {
    Ok(match packed_as(m) {
        Some("gzip") => Box::new(flate2::read::MultiGzDecoder::new(r)),
        Some("bzip2") => Box::new(bzip2::read::MultiBzDecoder::new(r)),
        Some("xz") => Box::new(xz2::read::XzDecoder::new_multi_decoder(r)),
        Some(_) => Box::new(zstd::stream::read::Decoder::new(r)?),
        None => Box::new(r),
    })
}

/// A reader that decompresses by the file's magic bytes (not its name). Zip archives are read by
/// `read_chunks`, one member at a time. The bytes read from the disk go to the status line.
pub fn open(path: &Path) -> Result<Box<dyn Read>> {
    let m = magic(path)?;
    Ok(decoder(&m, BufReader::with_capacity(1 << 20, Counted::new(File::open(path)?, 1.0)))?)
}

thread_local! {
    /// What this reader thread counted for the status line in the file it is reading.
    static COUNTED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts the bytes read through it for the status line, as bytes on disk: `scale` turns the
/// bytes of a zip member into its compressed size. A scale of 0 counts nothing (the members of a
/// zip inside a zip, counted when the outer member was read).
struct Counted<R> {
    inner: R,
    scale: f64,
    acc: f64,
}

impl<R> Counted<R> {
    fn new(inner: R, scale: f64) -> Self {
        Counted { inner, scale, acc: 0.0 }
    }
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.inner.read(buf)?;
        if self.scale > 0.0 {
            self.acc += k as f64 * self.scale;
            if self.acc >= 262144.0 {
                let n = self.acc as u64;
                self.acc -= n as f64;
                crate::progress::add(n);
                COUNTED.with(|c| c.set(c.get() + n));
            }
        }
        Ok(k)
    }
}

/// The scale of a zip member for the status line: its compressed size over its size.
fn member_scale(depth: u8, compressed: u64, size: u64) -> f64 {
    if depth > 0 || size == 0 {
        0.0
    } else {
        compressed as f64 / size as f64
    }
}

/// Free disk space that a temporary copy of `size` bytes leaves room for: 2 GB stay free for the
/// system, the reports and other programs. True when the free space cannot be read.
fn room_for(size: u64) -> bool {
    match crate::res::disk_free(&std::env::temp_dir()) {
        Some(free) => size.saturating_add(2 << 30) <= free,
        None => true,
    }
}

fn no_room(size: u64) -> String {
    format!(
        "not enough free disk space in {} for a temporary copy ({} needed, {} free, 2 GB kept free)",
        std::env::temp_dir().display(),
        crate::res::gib(size),
        crate::res::disk_free(&std::env::temp_dir()).map(crate::res::gib).unwrap_or_else(|| "?".into())
    )
}

/// A piece of a file that ends at a line boundary.
pub struct Chunk {
    pub file: u32,
    pub first_line: u32,
    pub data: Vec<u8>,
    /// The W3C "#Fields:" line in force at the start of the chunk, if any.
    pub fields: Option<std::sync::Arc<String>>,
}

pub const CHUNK: usize = 4 << 20;
/// No log line is this long: longer runs without a newline (a corrupt file or a decompression
/// bomb) are dropped instead of growing in memory.
pub const MAX_LINE: usize = 16 << 20;
/// How far back a chunk cut looks for the start of a W3C record (one record split over lines).
const MAX_JOIN_BACK: usize = 1 << 20;

/// Turns a stream of bytes into chunks that end at line boundaries.
struct Chunker<'a, F: FnMut(Chunk)> {
    file: u32,
    send: &'a mut F,
    carry: Vec<u8>,
    line_no: u32,
    fields: Option<std::sync::Arc<String>>,
    total: u64,
    dropped: u64,
    buf: Vec<u8>,
    /// the size a chunk reaches before it is cut at a line boundary (CHUNK; smaller when fuzzing)
    chunk: usize,
    /// the first `clean` bytes of `carry` hold no line break: searched already, not again
    clean: usize,
    /// the next bytes start a stream (a file or an archive member): look for a header line
    at_start: bool,
}

impl<'a, F: FnMut(Chunk)> Chunker<'a, F> {
    fn feed(&mut self, r: &mut dyn Read) -> std::io::Result<()> {
        // layout lines that later chunks must know: W3C "#Fields:" and Zeek "#fields"
        let finders = [memchr::memmem::FinderRev::new(b"#Fields:"), memchr::memmem::FinderRev::new(b"#fields\t")];
        self.at_start = true;
        loop {
            if crate::res::over() {
                // the scan stops at its memory limit: no need to read further
                return Ok(());
            }
            let n = r.read(&mut self.buf)?;
            if n == 0 {
                return Ok(());
            }
            self.total += n as u64;
            self.carry.extend_from_slice(&self.buf[..n]);
            if self.at_start {
                // a delimited file whose first line names its columns (until its end is found the
                // carry holds no line break, so only the bytes just read are searched)
                let new = self.carry.len() - n;
                if let Some(e) = memchr::memchr(b'\n', &self.carry[new..]).map(|i| new + i) {
                    let first = String::from_utf8_lossy(&self.carry[..e]);
                    let first = first.trim_end_matches('\r');
                    if !first.starts_with('#') && crate::parse::header_layout(first).is_some() {
                        self.fields = Some(std::sync::Arc::new(format!("#irtex-header {first}")));
                    }
                    self.at_start = false;
                }
            }
            if self.carry.len() < self.chunk {
                continue;
            }
            // the last line break, searched for only in the bytes not searched before: a long run
            // without one is read in many small reads, and searching it all again each time is slow
            let mut cut = match memchr::memrchr(b'\n', &self.carry[self.clean..]) {
                Some(i) => self.clean + i + 1,
                None if self.carry.len() >= MAX_LINE => {
                    self.dropped += self.carry.len() as u64;
                    self.carry.clear();
                    self.clean = 0;
                    continue;
                }
                None => {
                    self.clean = self.carry.len();
                    continue;
                }
            };
            // a request whose URL holds a raw line break spans several lines: when the next chunk
            // would not start at a W3C record, cut before the last record start instead
            if !crate::load::w3c_record_start(&self.carry[cut..]) {
                let from = cut.saturating_sub(MAX_JOIN_BACK);
                let mut end = cut.saturating_sub(1);
                while let Some(j) = memchr::memrchr(b'\n', &self.carry[from..end]) {
                    let at = from + j + 1;
                    if crate::load::w3c_record_start(&self.carry[at..]) {
                        if at > 0 {
                            cut = at;
                        }
                        break;
                    }
                    end = from + j;
                }
            }
            let rest = self.carry.split_off(cut);
            let data = std::mem::replace(&mut self.carry, rest);
            self.clean = 0;
            let lines = memchr::memchr_iter(b'\n', &data).count() as u32;
            let start_fields = self.fields.clone();
            if let Some(pos) = finders.iter().filter_map(|f| f.rfind(&data)).filter(|p| *p == 0 || data[*p - 1] == b'\n').max() {
                let end = memchr::memchr(b'\n', &data[pos..]).map(|e| pos + e).unwrap_or(data.len());
                self.fields = Some(std::sync::Arc::new(String::from_utf8_lossy(&data[pos..end]).trim_end().to_string()));
            }
            (self.send)(Chunk { file: self.file, first_line: self.line_no, data, fields: start_fields });
            self.line_no = self.line_no.saturating_add(lines);
        }
    }

    /// Starts a new archive member: it is a file of its own, so the layout of the member before
    /// does not carry over.
    fn new_member(&mut self) {
        self.end_stream();
        self.fields = None;
    }

    /// Ends the current stream (a file, or one member of an archive) at a line boundary.
    fn end_stream(&mut self) {
        if self.carry.is_empty() {
            return;
        }
        if self.carry.last() != Some(&b'\n') {
            self.carry.push(b'\n');
        }
        let data = std::mem::take(&mut self.carry);
        self.clean = 0;
        let lines = memchr::memchr_iter(b'\n', &data).count() as u32;
        (self.send)(Chunk { file: self.file, first_line: self.line_no, data, fields: self.fields.clone() });
        self.line_no = self.line_no.saturating_add(lines);
    }
}

/// One file inside a zip archive, as unzipping it would write it.
#[derive(Clone, Debug, Default)]
pub struct Member {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// What reading a file gave besides its chunks.
#[derive(Default)]
pub struct ReadOut {
    /// bytes read (decompressed)
    pub bytes: u64,
    /// archive members or parts that could not be read, and copies of one file in a zip
    pub notes: Vec<String>,
    /// the members of a zip archive, with the SHA-256 of their content
    pub members: Vec<Member>,
}

/// Counts and hashes the bytes read through it.
struct Hashing<R> {
    inner: R,
    h: sha2::Sha256,
    n: u64,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.inner.read(buf)?;
        sha2::Digest::update(&mut self.h, &buf[..k]);
        self.n += k as u64;
        Ok(k)
    }
}

impl<R> Hashing<R> {
    fn new(inner: R) -> Self {
        Hashing { inner, h: <sha2::Sha256 as sha2::Digest>::new(), n: 0 }
    }
    fn member(self, name: String) -> Member {
        let d = sha2::Digest::finalize(self.h);
        Member { name, size: self.n, sha256: d.iter().map(|b| format!("{b:02x}")).collect() }
    }
}

/// Reads a file and hands out chunks through `send`. Tracks W3C #Fields lines so every chunk
/// knows the field layout it starts with. Zip archives are streamed member by member, so neither
/// a large archive nor a zip bomb is held in memory. Returns the bytes read and a note for each
/// archive member that could not be read (the other members are read all the same).
pub fn read_chunks<F: FnMut(Chunk)>(file_id: u32, path: &Path, send: F) -> Result<ReadOut> {
    COUNTED.with(|c| c.set(0));
    let r = read_file(file_id, path, send);
    // the whole file counts as read for the status line, whatever was counted on the way (not
    // when reading stopped at the memory limit: the share read tells what the scan would need)
    if !crate::res::over() {
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        crate::progress::add(size.saturating_sub(COUNTED.with(|c| c.get())));
    }
    r
}

fn read_file<F: FnMut(Chunk)>(file_id: u32, path: &Path, send: F) -> Result<ReadOut> {
    let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    read_from(file_id, f, &path.display().to_string(), CHUNK, send)
}

/// For the fuzz targets: `data` read the way a file is read (a zip archive, a compressed log or a
/// plain one), its chunks cut at about `chunk` bytes and handed to `send`.
#[doc(hidden)]
pub fn read_for_fuzz(data: &[u8], chunk: usize, send: impl FnMut(Chunk)) -> Result<ReadOut> {
    read_from(0, std::io::Cursor::new(data), "input", chunk.max(1), send)
}

/// Reads one file's bytes from `r` (see `read_chunks`); `what` names the file in errors.
fn read_from<R: Read + Seek, F: FnMut(Chunk)>(file_id: u32, mut r: R, what: &str, chunk: usize, mut send: F) -> Result<ReadOut> {
    let mut m = Vec::with_capacity(6);
    (&mut r).take(6).read_to_end(&mut m)?;
    r.seek(SeekFrom::Start(0))?;
    let mut c = Chunker { file: file_id, send: &mut send, carry: Vec::new(), line_no: 1, fields: None, total: 0, dropped: 0, buf: vec![0u8; chunk], chunk, clean: 0, at_start: true };
    let mut out = ReadOut::default();
    if m.starts_with(ZIP_MAGIC) {
        read_zip(&mut c, BufReader::with_capacity(1 << 20, r), "", 0, &mut out).with_context(|| format!("{what} is not a readable zip archive"))?;
    } else {
        let mut d = decoder(&m, BufReader::with_capacity(1 << 20, Counted::new(r, 1.0)))?;
        c.feed(&mut d)?;
        c.end_stream();
    }
    if c.dropped > 0 {
        out.notes.push(format!("{} MB without a line break skipped (corrupt or not a log)", c.dropped >> 20));
    }
    out.bytes = c.total;
    Ok(out)
}

/// Archives inside archives are opened this deep, no deeper.
const MAX_NEST: u8 = 3;

/// Reads every member of a zip archive: plain logs, compressed logs (gz, bz2, xz, zst) and zip
/// archives inside it. A member that cannot be read is noted and skipped; the rest are read.
fn read_zip<R: Read + Seek, F: FnMut(Chunk)>(c: &mut Chunker<'_, F>, mut r: R, prefix: &str, depth: u8, out: &mut ReadOut) -> Result<()> {
    // 1. the central directory, and the bytes its entries take up
    struct Listed {
        idx: usize,
        name: String,
        dir: bool,
    }
    let mut listed = Vec::new();
    let mut covered: Vec<(u64, u64)> = Vec::new();
    {
        let mut z = zip::ZipArchive::new(&mut r)?;
        let base = z.offset();
        let mut spans = Vec::new();
        for i in 0..z.len() {
            let name = format!("{prefix}{}", z.name_for_index(i).and_then(|n| n.ok()).map(|n| n.to_string()).unwrap_or_else(|| format!("member {}", i + 1)));
            match z.by_index_raw(i) {
                Ok(f) => {
                    spans.push((f.header_start(), f.compressed_size()));
                    listed.push(Listed { idx: i, name, dir: f.is_dir() });
                }
                Err(e) => out.notes.push(format!("{name}: not read: {}", zip_reason(&e))),
            }
        }
        drop(z);
        for (hs, cs) in spans {
            // offsets and sizes come from the file itself: a crafted zip can make the sums overflow
            for at in [base.saturating_add(hs), hs] {
                if let Some(h) = local_header(&mut r, at) {
                    covered.push((at, h.data_start.saturating_add(cs)));
                    break;
                }
            }
        }
    }
    // 2. entries that only a local header names: an older copy left in an updated zip, a second
    //    entry of the same name, or a zip appended to another. Tools that unzip such a file give one
    //    copy or another, depending on how they read it; IRTEX reads them all.
    let mut extras: Vec<Spooled> = Vec::new();
    // only the bytes no listed entry covers can hold such a header (a signature inside an entry's
    // data is part of that data): the gaps between entries, and before and after them
    let len = r.seek(SeekFrom::End(0))?;
    for at in find_local_headers(&mut r, &gaps(&covered, len))? {
        if covered.iter().any(|(s, e)| at >= *s && at < *e) {
            continue;
        }
        let Some(h) = local_header(&mut r, at) else { continue };
        covered.push((at, h.data_start.saturating_add(h.compressed)));
        if h.name.ends_with('/') {
            continue;
        }
        let res = (|| -> Result<Option<Spooled>> {
            r.seek(SeekFrom::Start(at))?;
            let mut br = BufReader::new(&mut r);
            let Some(f) = zip::read::read_zipfile_from_stream(&mut br)? else { return Ok(None) };
            let (sc, size) = (member_scale(depth, f.compressed_size(), f.size()), f.size());
            let name = format!("{prefix}{}", h.name);
            if !room_for(size) {
                // no room to keep a copy for comparing it with others of its name: read it now
                out.notes.push(format!("{name} (entry at byte {at}, not in the zip's directory): read without comparing it with other copies of the same name, {}; the same requests may be counted twice", no_room(size)));
                feed_member(c, Hashing::new(Counted::new(f, sc)), name, size, depth, out);
                return Ok(None);
            }
            let (file, size, sha256) = spool(Counted::new(f, sc))?;
            Ok(Some(Spooled { name, file, size, sha256 }))
        })();
        match res {
            Ok(Some(x)) => extras.push(x),
            Ok(None) => {}
            // a stray PK signature inside compressed data fails here; say so only when it names a log
            Err(e) if looks_like_log(h.name.rsplit('/').next().unwrap_or(&h.name)) => out.notes.push(format!("{prefix}{} (entry at byte {at}, not in the zip's directory): not read: {e:#}", h.name)),
            Err(_) => {}
        }
    }
    // 3. read: a name held once is streamed; a name held more than once is compared first
    let mut count: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for l in listed.iter().filter(|l| !l.dir) {
        *count.entry(l.name.clone()).or_default() += 1;
    }
    for x in &extras {
        *count.entry(x.name.clone()).or_default() += 1;
    }
    let mut groups: Vec<(String, Vec<Spooled>)> = Vec::new();
    let add = |groups: &mut Vec<(String, Vec<Spooled>)>, x: Spooled| match groups.iter_mut().find(|g| g.0 == x.name) {
        Some(g) => g.1.push(x),
        None => groups.push((x.name.clone(), vec![x])),
    };
    let mut z = zip::ZipArchive::new(&mut r)?;
    for l in listed.iter().filter(|l| !l.dir) {
        match z.by_index(l.idx) {
            Ok(m) => {
                let (sc, size) = (member_scale(depth, m.compressed_size(), m.size()), m.size());
                if count[&l.name] == 1 {
                    feed_member(c, Hashing::new(Counted::new(m, sc)), l.name.clone(), size, depth, out);
                } else if !room_for(size) {
                    out.notes.push(format!("{}: read without comparing it with the other files of this name in the zip, {}; the same requests may be counted twice", l.name, no_room(size)));
                    feed_member(c, Hashing::new(Counted::new(m, sc)), l.name.clone(), size, depth, out);
                } else {
                    match spool(Counted::new(m, sc)) {
                        Ok((file, size, sha256)) => add(&mut groups, Spooled { name: l.name.clone(), file, size, sha256 }),
                        Err(e) => out.notes.push(format!("{}: not read: {}", l.name, io_reason(&e))),
                    }
                }
            }
            Err(e) => out.notes.push(format!("{}: not read: {}", l.name, zip_reason(&e))),
        }
    }
    drop(z);
    for x in extras {
        if count[&x.name] == 1 {
            let name = x.name.clone();
            feed_member(c, Hashing::new(x.file), name, x.size, depth, out);
        } else {
            add(&mut groups, x);
        }
    }
    for (name, copies) in groups {
        if let Err(e) = read_copies(c, &name, copies, depth, out) {
            out.notes.push(format!("{name}: not read: {e:#}"));
        }
    }
    Ok(())
}

/// One copy of a zip member, decompressed to a temporary file (deleted on drop).
struct Spooled {
    name: String,
    file: File,
    size: u64,
    sha256: String,
}

fn spool<Rd: Read>(r: Rd) -> std::io::Result<(File, u64, String)> {
    let mut h = Hashing::new(r);
    let mut t = tempfile::tempfile()?;
    std::io::copy(&mut h, &mut t)?;
    t.seek(SeekFrom::Start(0))?;
    let m = h.member(String::new());
    Ok((t, m.size, m.sha256))
}

/// SHA-256 of the first `len` bytes of a file.
fn prefix_sha256(f: &mut File, len: u64) -> std::io::Result<String> {
    f.seek(SeekFrom::Start(0))?;
    let mut h = Hashing::new(f.take(len));
    std::io::copy(&mut h, &mut std::io::sink())?;
    Ok(h.member(String::new()).sha256)
}

/// Several copies of one file in a zip: identical copies are read once, a copy that is the start of
/// a larger one (an earlier snapshot of a growing log) is not read again, and copies that differ
/// are each read. A note says what the zip held and what was read.
fn read_copies<F: FnMut(Chunk)>(c: &mut Chunker<'_, F>, name: &str, mut copies: Vec<Spooled>, depth: u8, out: &mut ReadOut) -> Result<()> {
    let n = copies.len();
    copies.sort_by(|a, b| b.size.cmp(&a.size));
    let sizes = copies.iter().map(|x| x.size.to_string()).collect::<Vec<_>>().join(", ");
    let mut chosen: Vec<Spooled> = Vec::new();
    let mut skipped: Vec<Skip> = Vec::new();
    for x in copies {
        if let Some(k) = chosen.iter().position(|ch| ch.sha256 == x.sha256) {
            skipped.push(Skip { sha256: x.sha256, size: x.size, why: format!("identical to copy {}", k + 1) });
            continue;
        }
        let mut inside = None;
        for (k, ch) in chosen.iter_mut().enumerate() {
            if ch.size > x.size && prefix_sha256(&mut ch.file, x.size)? == x.sha256 {
                inside = Some(k);
                break;
            }
        }
        match inside {
            Some(k) => skipped.push(Skip { sha256: x.sha256, size: x.size, why: format!("the first {} bytes of copy {}", x.size, k + 1) }),
            None => chosen.push(x),
        }
    }
    let rest = if skipped.is_empty() { String::new() } else { format!("; {} identical to one of them or its first part (an earlier copy of the same log), not read again", skipped.len()) };
    let what = if chosen.len() == 1 {
        "the largest was read; the others are identical to it or its first part (an earlier copy of the same log)".to_string()
    } else {
        format!("{} of them are different logs and all were read{rest}. Often the same day's log of several IIS sites, zipped without their folders (Compress-Archive with a wildcard); audit.log lists each with its SHA-256", chosen.len())
    };
    out.notes.push(format!("{name}: the zip holds {n} files of this name ({sizes} bytes) and unzip tools give only one of them: {what}"));
    let k_all = chosen.len();
    for (k, mut ch) in chosen.into_iter().enumerate() {
        ch.file.seek(SeekFrom::Start(0))?;
        feed_member(c, Hashing::new(ch.file), format!("{name} (copy {} of {n})", k + 1), ch.size, depth, out);
    }
    for (j, s) in skipped.into_iter().enumerate() {
        out.members.push(Member { name: format!("{name} (copy {} of {n}, not read: {})", k_all + j + 1, s.why), size: s.size, sha256: s.sha256 });
    }
    Ok(())
}

/// A copy of a zip member that was not read again, and why.
struct Skip {
    sha256: String,
    size: u64,
    why: String,
}

/// Reads one zip member of `size` bytes: a plain log, a compressed log (gz, bz2, xz, zst) or a zip
/// archive.
fn feed_member<Rd: Read, F: FnMut(Chunk)>(c: &mut Chunker<'_, F>, mut m: Hashing<Rd>, name: String, size: u64, depth: u8, out: &mut ReadOut) {
    let mut head = Vec::with_capacity(6);
    if let Err(e) = (&mut m).take(6).read_to_end(&mut head) {
        out.notes.push(format!("{name}: not read: {}", io_reason(&e)));
        return;
    }
    c.new_member();
    if head.starts_with(ZIP_MAGIC) {
        if depth + 1 >= MAX_NEST {
            out.notes.push(format!("{name}: a zip archive nested more than {MAX_NEST} deep, not read: unpack it first"));
            return;
        }
        if !room_for(size) {
            out.notes.push(format!("{name}: a zip archive inside the zip, not read: {}: unpack it first", no_room(size)));
            return;
        }
        // a zip needs to seek: copy the inner archive to a temporary file (deleted on drop)
        let res = (|| -> Result<()> {
            let mut t = tempfile::tempfile()?;
            t.write_all(&head)?;
            std::io::copy(&mut m, &mut t)?;
            t.seek(SeekFrom::Start(0))?;
            out.members.push(m.member(name.clone()));
            read_zip(c, BufReader::with_capacity(1 << 20, t), &format!("{name}!"), depth + 1, out)
        })();
        if let Err(e) = res {
            out.notes.push(format!("{name}: not read: {e:#}"));
        }
        return;
    }
    let res = decoder(&head, std::io::Cursor::new(head.clone()).chain(&mut m)).and_then(|mut d| c.feed(&mut d));
    c.end_stream();
    if let Err(e) = res {
        let how = packed_as(&head).map(|p| format!(" ({p} inside the zip)")).unwrap_or_default();
        out.notes.push(format!("{name}: read only in part{how}: {e}"));
    }
    out.members.push(m.member(name));
}

/// A zip local file header that looks real.
struct LocalHeader {
    name: String,
    data_start: u64,
    /// as the local header gives it (0 when a data descriptor follows the data)
    compressed: u64,
}

fn local_header<R: Read + Seek>(r: &mut R, at: u64) -> Option<LocalHeader> {
    let mut h = [0u8; 30];
    r.seek(SeekFrom::Start(at)).ok()?;
    r.read_exact(&mut h).ok()?;
    let u16_at = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]);
    let method = u16_at(8);
    let (nlen, xlen) = (u16_at(26) as usize, u16_at(28) as u64);
    if &h[..4] != ZIP_MAGIC || u16_at(4) > 100 || ![0, 8, 9, 12, 14, 93, 95, 98, 99].contains(&method) || nlen == 0 || nlen > 4096 {
        return None;
    }
    let mut name = vec![0u8; nlen];
    r.read_exact(&mut name).ok()?;
    if name.contains(&0) {
        return None;
    }
    let compressed = u32::from_le_bytes([h[18], h[19], h[20], h[21]]);
    Some(LocalHeader {
        name: String::from_utf8_lossy(&name).into_owned(),
        data_start: at.saturating_add(30 + nlen as u64 + xlen),
        compressed: if compressed == u32::MAX { 0 } else { compressed as u64 },
    })
}

/// The parts of a file of `len` bytes outside the `covered` ranges (start, end).
fn gaps(covered: &[(u64, u64)], len: u64) -> Vec<(u64, u64)> {
    let mut c: Vec<(u64, u64)> = covered.iter().map(|&(s, e)| (s.min(len), e.min(len))).filter(|(s, e)| s < e).collect();
    c.sort_unstable();
    let mut out = Vec::new();
    let mut at = 0u64;
    for (s, e) in c {
        if s > at {
            out.push((at, s));
        }
        at = at.max(e);
    }
    if at < len {
        out.push((at, len));
    }
    out
}

/// Offsets of local file header signatures that start inside one of the `gaps` (start, end).
fn find_local_headers<R: Read + Seek>(r: &mut R, gaps: &[(u64, u64)]) -> std::io::Result<Vec<u64>> {
    let finder = memchr::memmem::Finder::new(ZIP_MAGIC);
    let mut buf = vec![0u8; 1 << 20];
    let mut out = Vec::new();
    for &(start, end) in gaps {
        r.seek(SeekFrom::Start(start))?;
        let mut keep = 0usize; // bytes carried over from the last block
        let mut base = start; // file offset of buf[0]
        // a signature that starts in the gap may end up to 3 bytes after it
        let mut left = end - start + 3;
        while left > 0 {
            let want = (buf.len() - keep).min(left as usize);
            let n = r.read(&mut buf[keep..keep + want])?;
            if n == 0 || crate::res::over() {
                break;
            }
            left -= n as u64;
            let len = keep + n;
            for i in finder.find_iter(&buf[..len]) {
                if base + (i as u64) < end {
                    out.push(base + i as u64);
                }
            }
            // keep the last 3 bytes: a signature may straddle two blocks
            let k = len.min(3);
            buf.copy_within(len - k..len, 0);
            base += (len - k) as u64;
            keep = k;
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn io_reason(e: &std::io::Error) -> String {
    // the zip crate reports an unsupported method or a password only once the data is read
    e.get_ref().and_then(|x| x.downcast_ref::<zip::result::ZipError>()).map(zip_reason).unwrap_or_else(|| e.to_string())
}

/// A plain-language reason for a zip member that cannot be opened.
fn zip_reason(e: &zip::result::ZipError) -> String {
    use zip::result::ZipError as Z;
    match e {
        Z::UnsupportedArchive(m) if *m == Z::PASSWORD_REQUIRED => "the archive is password-protected: unpack it first".to_string(),
        Z::UnsupportedArchive(m) => format!("{m}: unpack it first"),
        Z::CompressionMethodNotSupported(m) => format!("compression method {m} is not supported: unpack it first"),
        e => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn globs() {
        assert!(glob_match("*.txt", "a.TXT"));
        assert!(glob_match("mysite-*", "mysite-2026.x"));
        assert!(!glob_match("*.txt", "a.log"));
        assert!(looks_like_log("u_ex261207.log"));
        assert!(looks_like_log("access.log.2.gz"));
        assert!(!looks_like_log("timeline.csv"));
    }

    fn zip_of(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (n, d) in members {
            w.start_file(*n, zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn zip_members_of_every_kind() {
        use std::io::Write;
        let log = |n: u32| (0..n).map(|i| format!("line {i}\n")).collect::<String>().into_bytes();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&log(5)).unwrap();
        let inner = zip_of(&[("deep.log", log(7))]);
        let outer = zip_of(&[("a.log", log(3)), ("b.log.gz", gz.finish().unwrap()), ("c.zip", inner)]);
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(&outer).unwrap();
        let mut lines = 0;
        let r = read_chunks(0, f.path(), |c| lines += memchr::memchr_iter(b'\n', &c.data).count()).unwrap();
        assert!(r.notes.is_empty(), "{:?}", r.notes);
        assert_eq!(lines, 3 + 5 + 7);
        // a.log, the gz member as stored, the inner zip and its member
        let names: Vec<&str> = r.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["a.log", "b.log.gz", "c.zip", "c.zip!deep.log"]);
        assert_eq!(r.members[0].size, 3 * 7);
    }

    #[test]
    fn long_run_without_line_breaks_in_small_reads() {
        // each read searches only the bytes it added for a line break: searching the whole run
        // again after every read made this take minutes (found by fuzzing, with a bzip2 stream)
        let data = vec![b'A'; 4 << 20];
        let t = std::time::Instant::now();
        let mut got = Vec::new();
        read_for_fuzz(&data, 64, |c| got.extend_from_slice(&c.data)).unwrap();
        assert_eq!(got.len(), data.len() + 1);
        assert!(t.elapsed().as_secs() < 10, "took {:?}", t.elapsed());
    }

    #[test]
    fn fuzz_regressions_read() {
        // inputs of the zip_input fuzz target: the first byte sets the chunk size
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz-regressions/read");
        let mut n = 0;
        for f in std::fs::read_dir(&dir).unwrap() {
            let data = std::fs::read(f.unwrap().path()).unwrap();
            let Some((&b, file)) = data.split_first() else { continue };
            let mut line = 1u32;
            let _ = read_for_fuzz(file, 8 + 4 * b as usize, |c| {
                assert!(c.data.ends_with(b"\n"));
                assert_eq!(c.first_line, line);
                line += c.data.iter().filter(|&&x| x == b'\n').count() as u32;
            });
            n += 1;
        }
        assert!(n >= 1);
    }

    #[test]
    fn gaps_between_ranges() {
        assert_eq!(gaps(&[(10, 20), (15, 30), (40, 50)], 60), vec![(0, 10), (30, 40), (50, 60)]);
        assert_eq!(gaps(&[], 5), vec![(0, 5)]);
        assert_eq!(gaps(&[(0, 5)], 5), vec![]);
        assert_eq!(gaps(&[(3, 99)], 10), vec![(0, 3)]);
    }

    #[test]
    fn zip_with_two_copies_of_a_file() {
        use std::io::Write;
        let log = |n: u32| (0..n).map(|i| format!("line {i}\n")).collect::<String>().into_bytes();
        // two zips joined: the directory at the end names only the short, older copy
        let mut both = zip_of(&[("u_ex.log", log(9))]);
        both.extend(zip_of(&[("u_ex.log", log(4))]));
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(&both).unwrap();
        let mut lines = 0;
        let r = read_chunks(0, f.path(), |c| lines += memchr::memchr_iter(b'\n', &c.data).count()).unwrap();
        // the longer copy is read; the shorter is its first part, so it is not read again
        assert_eq!(lines, 9);
        assert_eq!(r.members.len(), 2);
        assert!(r.notes.iter().any(|n| n.contains("2 files of this name")), "{:?}", r.notes);
    }
}
