//! The audit trail of a run: what was read (paths, sizes, times, SHA-256, formats, lines), with which
//! options, rules and intelligence, and what was written (with SHA-256), so the result can be
//! checked and repeated.

use crate::event::{FORMAT_NAMES, NFMT};
use crate::load::FileInfo;
use crate::util::fmt_ts;
use anyhow::Result;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};

/// SHA-256 of a file, as lower-case hex.
pub fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One digest over a set of files (path relative to `root`, then content), in path order: what a
/// rules or IOC folder held at scan time.
pub fn digest_dir(root: &Path, files: &[PathBuf]) -> String {
    let mut v: Vec<&PathBuf> = files.iter().collect();
    v.sort();
    let mut h = Sha256::new();
    for f in v {
        h.update(f.strip_prefix(root).unwrap_or(f).to_string_lossy().replace('\\', "/").as_bytes());
        h.update([0u8]);
        if let Ok(b) = std::fs::read(f) {
            h.update(&b);
        }
        h.update([0u8]);
    }
    hex(&h.finalize())
}

/// Size, modification time and (unless `no_hash`) SHA-256 of each file, in parallel.
pub struct FileFacts {
    pub size: u64,
    pub modified: Option<i64>,
    pub sha256: Option<String>,
}

pub fn facts(files: &[PathBuf], no_hash: bool) -> Vec<FileFacts> {
    files
        .par_iter()
        .map(|p| {
            let md = std::fs::metadata(p).ok();
            FileFacts {
                size: md.as_ref().map(|m| m.len()).unwrap_or(0),
                modified: md.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64),
                sha256: if no_hash { None } else { sha256_file(p).ok() },
            }
        })
        .collect()
}

fn abs(p: &Path) -> String {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()).display().to_string()
}

fn formats_of(f: &FileInfo) -> String {
    (0..NFMT).filter(|k| f.formats[*k] > 0).map(|k| format!("{} {}", FORMAT_NAMES[k], f.formats[k])).collect::<Vec<_>>().join("; ")
}

/// files.csv: one row per file read.
pub fn write_files_csv(dir: &Path, files: &[FileInfo], facts: &[FileFacts]) -> Result<()> {
    let mut w = csv::Writer::from_path(dir.join("files.csv"))?;
    w.write_record(["File", "Size", "Modified", "SHA256", "Lines", "Requests", "OutsideWindow", "NotReadable", "First", "Last", "Formats", "Error"])?;
    for (f, x) in files.iter().zip(facts) {
        w.write_record(&[
            abs(&f.path),
            x.size.to_string(),
            x.modified.map(fmt_ts).unwrap_or_default(),
            x.sha256.clone().unwrap_or_else(|| "(not computed)".into()),
            f.lines.to_string(),
            (f.parsed - f.outside).to_string(),
            f.outside.to_string(),
            f.lines.saturating_sub(f.parsed).to_string(),
            if f.first == i64::MAX { String::new() } else { fmt_ts(f.first) },
            if f.last == i64::MIN { String::new() } else { fmt_ts(f.last) },
            formats_of(f),
            f.error.clone().unwrap_or_default(),
        ])?;
    }
    w.flush()?;
    Ok(())
}

/// audit.log: the run, its settings, what was read and skipped, and every output with its SHA-256.
/// `settings` are (name, value) lines. Written last, after every other output.
pub fn write_audit_log(dir: &Path, started: i64, settings: &[(String, String)], files: &[FileInfo], facts: &[FileFacts], skipped: &[PathBuf]) -> Result<()> {
    let mut s = String::new();
    let _ = writeln!(s, "IRTEX AUDIT LOG\n===============");
    let now = crate::util::now();
    let _ = writeln!(s, "Started      {} UTC", fmt_ts(started));
    let _ = writeln!(s, "Finished     {} UTC ({} s)", fmt_ts(now), now - started);
    let _ = writeln!(s, "Version      IRTEX {} (build {})", env!("CARGO_PKG_VERSION"), env!("IRTEX_BUILD"));
    let _ = writeln!(s, "Command      {}", std::env::args().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a }).collect::<Vec<_>>().join(" "));
    let _ = writeln!(s, "Working dir  {}", std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default());
    let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).ok().filter(|u| !u.is_empty()).unwrap_or_else(|| "-".into());
    let host = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).ok().or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|h| h.trim().to_string())).unwrap_or_default();
    let _ = writeln!(s, "User / host  {user} / {host}");
    let _ = writeln!(s, "Output       {}", abs(dir));
    let _ = writeln!(s, "\nSETTINGS\n--------");
    for (k, v) in settings {
        let _ = writeln!(s, "{k:<20} {v}");
    }
    let lines: u64 = files.iter().map(|f| f.lines).sum();
    let parsed: u64 = files.iter().map(|f| f.parsed).sum();
    let outside: u64 = files.iter().map(|f| f.outside).sum();
    let bytes: u64 = facts.iter().map(|f| f.size).sum();
    let _ = writeln!(s, "\nFILES READ ({}, {} bytes, {} lines, {} requests, {} outside the time window, {} lines not readable)\n----------", files.len(), bytes, lines, parsed - outside, outside, lines.saturating_sub(parsed));
    for (f, x) in files.iter().zip(facts) {
        let _ = writeln!(s, "{}", abs(&f.path));
        let _ = writeln!(
            s,
            "    size {}  modified {}  sha256 {}\n    {} lines, {} requests{}, {} not readable; {} -> {}{}{}",
            x.size,
            x.modified.map(fmt_ts).unwrap_or_else(|| "?".into()),
            x.sha256.as_deref().unwrap_or("(not computed)"),
            f.lines,
            f.parsed - f.outside,
            if f.outside > 0 { format!(" ({} outside the time window)", f.outside) } else { String::new() },
            f.lines.saturating_sub(f.parsed),
            if f.first == i64::MAX { "-".into() } else { fmt_ts(f.first) },
            if f.last == i64::MIN { "-".into() } else { fmt_ts(f.last) },
            if formats_of(f).is_empty() { String::new() } else { format!("\n    formats: {}", formats_of(f)) },
            f.error.as_ref().map(|e| format!("\n    ERROR: {e}")).unwrap_or_default(),
        );
        if f.joined > 0 {
            let _ = writeln!(s, "    {} requests spanned several lines (line breaks in the URL) and were read whole", f.joined);
        }
        for n in &f.notes {
            let _ = writeln!(s, "    NOTE: {n}");
        }
        if !f.members.is_empty() {
            let _ = writeln!(s, "    zip members (size and SHA-256 of the content, as unzipping writes it):");
            for m in &f.members {
                let _ = writeln!(s, "      {}  size {}  sha256 {}", m.name, m.size, m.sha256);
            }
        }
        if !f.unreadable.is_empty() {
            let _ = writeln!(s, "    lines not readable (first {}; line numbers count from the start of the file, or of the zip):", f.unreadable.len());
            for (n, t) in &f.unreadable {
                let _ = writeln!(s, "      {n}: {t}");
            }
        }
    }
    let _ = writeln!(s, "\nFILES FOUND BUT NOT READ ({}; not log files by name: add --glob to read them; links are not followed: give their target on the command line)\n-----------------------", skipped.len());
    for p in skipped.iter().take(500) {
        match std::fs::read_link(p) {
            Ok(to) => {
                // the link itself, not where it points (canonicalize would follow it)
                let at = p.parent().map(|d| Path::new(&abs(d)).join(p.file_name().unwrap_or_default())).unwrap_or_else(|| p.to_path_buf());
                let _ = writeln!(s, "{}  (link to {}, not followed)", at.display(), crate::util::printable(&to.to_string_lossy()));
            }
            Err(_) => {
                let _ = writeln!(s, "{}", abs(p));
            }
        }
    }
    if skipped.len() > 500 {
        let _ = writeln!(s, "... and {} more", skipped.len() - 500);
    }
    // outputs: every file written so far, with its digest
    let mut outs: Vec<PathBuf> = walkdir::WalkDir::new(dir).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()).map(|e| e.path().to_path_buf()).filter(|p| p.file_name().map(|n| n != "audit.log").unwrap_or(true)).collect();
    outs.sort();
    let digests: Vec<(u64, String)> = outs.par_iter().map(|p| (std::fs::metadata(p).map(|m| m.len()).unwrap_or(0), sha256_file(p).unwrap_or_default())).collect();
    let _ = writeln!(s, "\nOUTPUTS ({} files)\n-------", outs.len());
    for (p, (n, h)) in outs.iter().zip(digests) {
        let _ = writeln!(s, "{h}  {:>12}  {}", n, p.strip_prefix(dir).unwrap_or(p).display());
    }
    std::fs::write(dir.join("audit.log"), s)?;
    Ok(())
}
