//! Narrowing a scan: a time window, IPs or networks to focus on, and keywords to look for.

use crate::event::*;
use crate::net::Net;
use crate::util;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::{bail, Result};
use rayon::prelude::*;
use std::path::Path;

/// A time given on the command line, in UTC: "2026-12-01", "2026-12-01 10:00", "2026-12-01T10:00:00Z",
/// an epoch in seconds. A bare date means the start of that day for `--from` and its end for `--to`.
pub fn parse_time(s: &str, end: bool) -> Result<i64> {
    let t = s.trim();
    // only ASCII input takes the fixed-position paths below (byte offsets must be character boundaries)
    let date_only = t.is_ascii() && t.len() == 10 && t.as_bytes()[4] == b'-' && t.as_bytes()[7] == b'-';
    let norm = if date_only {
        format!("{t}T00:00:00Z")
    } else if t.is_ascii() && t.len() == 16 && (t.as_bytes()[10] == b' ' || t.as_bytes()[10] == b'T') {
        format!("{}T{}:00Z", &t[..10], &t[11..])
    } else if t.is_ascii() && t.len() == 19 && (t.as_bytes()[10] == b' ' || t.as_bytes()[10] == b'T') {
        format!("{}T{}Z", &t[..10], &t[11..])
    } else {
        t.to_string()
    };
    let Some(v) = util::parse_any_time(norm.as_bytes()) else {
        bail!("cannot read the time {s:?} (use 2026-12-01, \"2026-12-01 10:00\" or 2026-12-01T10:00:00Z, all UTC)")
    };
    Ok(if date_only && end { v + 86399 } else if end && t.len() == 16 { v + 59 } else { v })
}

/// IPs and networks (CIDR) from the command line and a file (one per line, # comments).
pub fn parse_ips(list: &[String], file: Option<&Path>) -> Result<Vec<Net>> {
    let mut words: Vec<String> = list.iter().flat_map(|s| s.split([',', ' ', ';']).map(|x| x.trim().to_string())).filter(|x| !x.is_empty()).collect();
    if let Some(f) = file {
        let t = util::read_text(f).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", f.display()))?;
        for l in t.lines() {
            let l = l.split('#').next().unwrap_or("").trim();
            words.extend(l.split([',', ' ', ';', '\t']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()));
        }
    }
    let mut out = Vec::new();
    for w in words {
        match Net::parse(&w) {
            Some(n) => out.push(n),
            None => bail!("not an IP address or network: {w:?}"),
        }
    }
    Ok(out)
}

/// Keywords from the command line and a file (one per line, # comments), matched case-insensitively.
pub fn parse_keywords(list: &[String], file: Option<&Path>) -> Result<Vec<String>> {
    let mut out: Vec<String> = list.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if let Some(f) = file {
        let t = util::read_text(f).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", f.display()))?;
        out.extend(t.lines().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#')).map(|l| l.to_string()));
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub const NO_KW: u16 = u16::MAX;

/// Keywords to look for, ready to test values against.
pub struct Keywords {
    ac: AhoCorasick,
}

impl Keywords {
    /// None when there are no keywords.
    pub fn new(words: &[String]) -> Option<Keywords> {
        if words.is_empty() {
            return None;
        }
        Some(Keywords { ac: AhoCorasickBuilder::new().ascii_case_insensitive(true).match_kind(MatchKind::LeftmostFirst).build(words).expect("keywords") })
    }

    /// The keyword (index) a value contains, as logged or fully decoded, or NO_KW.
    fn find(&self, s: &str) -> u16 {
        let m = self.ac.find(s).or_else(|| if s.contains('%') || s.contains('+') { self.ac.find(util::url_decode_full(s).as_str()) } else { None });
        m.map(|m| m.pattern().as_usize() as u16).unwrap_or(NO_KW)
    }

    /// Like `keyword_marks`, for one chunk of requests with its own strings, on the calling thread.
    pub fn marks_chunk(&self, events: &[Event], strings: &Strings) -> Vec<u16> {
        let mut seen: ahash::AHashMap<u32, u16> = ahash::AHashMap::new();
        events
            .iter()
            .map(|e| {
                for s in [e.url, e.ua, e.referer, e.user, e.host, e.extra] {
                    let k = *seen.entry(sym_idx(s) as u32).or_insert_with(|| self.find(strings.get(s)));
                    if k != NO_KW {
                        return k;
                    }
                }
                NO_KW
            })
            .collect()
    }
}

/// Which keyword (index) each request contains, or NO_KW. Looks in the URL (as logged and fully
/// decoded), user agent, referrer, user name, host and the extra fields. Every distinct value is
/// checked once.
pub fn keyword_marks(events: &[Event], strings: &Strings, words: &[String]) -> Vec<u16> {
    let Some(kw) = Keywords::new(words) else {
        return vec![NO_KW; events.len()];
    };
    let mut syms: Vec<u32> = events
        .par_iter()
        .flat_map_iter(|e| [e.url, e.ua, e.referer, e.user, e.host, e.extra].into_iter().map(|s| sym_idx(s) as u32))
        .collect();
    syms.par_sort_unstable();
    syms.dedup();
    let found: Vec<u16> = syms.par_iter().map(|&k| kw.find(strings.get(lasso::Key::try_from_usize(k as usize).unwrap()))).collect();
    let of = |s: Sym| -> u16 { syms.binary_search(&(sym_idx(s) as u32)).map(|p| found[p]).unwrap_or(NO_KW) };
    events.par_iter().map(|e| [e.url, e.ua, e.referer, e.user, e.host, e.extra].into_iter().map(of).find(|k| *k != NO_KW).unwrap_or(NO_KW)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn times() {
        let d = parse_time("2026-12-01", false).unwrap();
        assert_eq!(util::fmt_ts(d), "2026-12-01 00:00:00");
        assert_eq!(util::fmt_ts(parse_time("2026-12-01", true).unwrap()), "2026-12-01 23:59:59");
        assert_eq!(util::fmt_ts(parse_time("2026-12-01 10:30", false).unwrap()), "2026-12-01 10:30:00");
        assert_eq!(util::fmt_ts(parse_time("2026-12-01 10:30", true).unwrap()), "2026-12-01 10:30:59");
        assert_eq!(util::fmt_ts(parse_time("2026-12-01T10:30:05Z", false).unwrap()), "2026-12-01 10:30:05");
        assert!(parse_time("yesterday", false).is_err());
    }
    #[test]
    fn ips() {
        let v = parse_ips(&["203.0.113.5, 198.51.100.0/24".into()], None).unwrap();
        assert_eq!(v.len(), 2);
        assert!(v[1].contains(crate::net::ip_u128("198.51.100.77").unwrap()));
        assert!(parse_ips(&["nonsense".into()], None).is_err());
    }
    #[test]
    fn keywords() {
        let s = Strings::new();
        let mk = |u: &str, ua: &str| Event { ts: 0, ip: s.intern("1.2.3.4"), method: s.intern("GET"), url: s.intern(u), ua: s.intern(ua), referer: s.dash, host: s.dash, user: s.dash, xff: s.dash, extra: s.dash, bytes: 0, cs_bytes: 0, tt_ms: 0, status: 200, substatus: 0, win32: 0, file: 0, line: 0, fmt: 0 };
        let ev = vec![mk("/a?q=Invoice%2D2026", "x"), mk("/b", "SecretAgent/1"), mk("/c", "Mozilla")];
        let k = keyword_marks(&ev, &s, &["invoice-2026".into(), "secretagent".into()]);
        assert_eq!(k, vec![0, 1, NO_KW]);
    }
}
