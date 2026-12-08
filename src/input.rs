//! Finding log files and reading them (plain, rotated, gz, bz2, xz, zst, zip) in chunks that the
//! parser threads take in parallel.

use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufReader, Read};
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
        for e in WalkDir::new(p).follow_links(true).into_iter().filter_map(|e| e.ok()) {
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

/// A reader that decompresses by the file's magic bytes (not its name). Zip archives are read by
/// `read_chunks`, one member at a time.
pub fn open(path: &Path) -> Result<Box<dyn Read + Send>> {
    let m = magic(path)?;
    let f = BufReader::with_capacity(1 << 20, File::open(path)?);
    Ok(if m.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::MultiGzDecoder::new(f))
    } else if m.starts_with(b"BZh") {
        Box::new(bzip2::read::MultiBzDecoder::new(f))
    } else if m.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Box::new(xz2::read::XzDecoder::new_multi_decoder(f))
    } else if m.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Box::new(zstd::stream::read::Decoder::new(f)?)
    } else {
        Box::new(f)
    })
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
    /// the next bytes start a stream (a file or an archive member): look for a header line
    at_start: bool,
}

impl<'a, F: FnMut(Chunk)> Chunker<'a, F> {
    fn feed(&mut self, r: &mut dyn Read) -> std::io::Result<()> {
        // layout lines that later chunks must know: W3C "#Fields:" and Zeek "#fields"
        let finders = [memchr::memmem::FinderRev::new(b"#Fields:"), memchr::memmem::FinderRev::new(b"#fields\t")];
        self.at_start = true;
        loop {
            let n = r.read(&mut self.buf)?;
            if n == 0 {
                return Ok(());
            }
            self.total += n as u64;
            self.carry.extend_from_slice(&self.buf[..n]);
            if self.at_start {
                // a delimited file whose first line names its columns
                if let Some(e) = memchr::memchr(b'\n', &self.carry) {
                    let first = String::from_utf8_lossy(&self.carry[..e]);
                    let first = first.trim_end_matches('\r');
                    if !first.starts_with('#') && crate::parse::header_layout(first).is_some() {
                        self.fields = Some(std::sync::Arc::new(format!("#irtex-header {first}")));
                    }
                    self.at_start = false;
                }
            }
            if self.carry.len() < CHUNK {
                continue;
            }
            let cut = match memchr::memrchr(b'\n', &self.carry) {
                Some(i) => i + 1,
                None if self.carry.len() >= MAX_LINE => {
                    self.dropped += self.carry.len() as u64;
                    self.carry.clear();
                    continue;
                }
                None => continue,
            };
            let rest = self.carry.split_off(cut);
            let data = std::mem::replace(&mut self.carry, rest);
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

    /// Ends the current stream (a file, or one member of an archive) at a line boundary.
    fn end_stream(&mut self) {
        if self.carry.is_empty() {
            return;
        }
        if self.carry.last() != Some(&b'\n') {
            self.carry.push(b'\n');
        }
        let data = std::mem::take(&mut self.carry);
        let lines = memchr::memchr_iter(b'\n', &data).count() as u32;
        (self.send)(Chunk { file: self.file, first_line: self.line_no, data, fields: self.fields.clone() });
        self.line_no = self.line_no.saturating_add(lines);
    }
}

/// Reads a file and hands out chunks through `send`. Tracks W3C #Fields lines so every chunk
/// knows the field layout it starts with. Zip archives are streamed member by member, so neither
/// a large archive nor a zip bomb is held in memory.
pub fn read_chunks<F: FnMut(Chunk)>(file_id: u32, path: &Path, mut send: F) -> Result<u64> {
    let mut c = Chunker { file: file_id, send: &mut send, carry: Vec::new(), line_no: 1, fields: None, total: 0, dropped: 0, buf: vec![0u8; CHUNK], at_start: true };
    if magic(path)?.starts_with(b"PK\x03\x04") {
        let mut z = zip::ZipArchive::new(BufReader::with_capacity(1 << 20, File::open(path)?))?;
        for i in 0..z.len() {
            let mut m = z.by_index(i)?;
            if m.is_dir() {
                continue;
            }
            c.feed(&mut m)?;
            c.end_stream();
        }
    } else {
        let mut r = open(path)?;
        c.feed(&mut r)?;
        c.end_stream();
    }
    if c.dropped > 0 {
        eprintln!("warning: {}: {} MB without a line break skipped (corrupt or not a log)", path.display(), c.dropped >> 20);
    }
    Ok(c.total)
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
}
