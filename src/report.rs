//! Output files: the timeline CSV, the IP table, rule and response statistics, default
//! (soft 404) pages, long-tail stacking lists, the summary and a report and timeline per top IP.

use crate::analyze::*;
use crate::engine::Hits;
use crate::event::*;
use crate::intel::IocDb;
use crate::rules::*;
use crate::util::{self, fmt_ts, human_bytes, plural, printable};
use ahash::{AHashMap, AHashSet};
use anyhow::Result;
use rayon::prelude::*;
use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};

mod json;
pub use json::iso;
use serde_json::json;

pub struct Out<'a> {
    pub events: &'a [Event],
    pub strings: &'a Strings,
    pub rules: &'a [Rule],
    pub hits: &'a Hits,
    pub a: &'a Analysis,
    pub iocs: &'a IocDb,
    pub files: &'a [PathBuf],
    pub dir: PathBuf,
    pub beh_base: u32,
    pub min_level: Level,
    /// --ip / --ip-file: per IP index, whether it is one of the IPs asked for
    pub focus: Option<&'a [bool]>,
    /// only the essential outputs
    pub brief: bool,
    /// also write json/*.ndjson
    pub json: bool,
}

#[derive(Default)]
pub struct Affected {
    pub host: Sym,
    pub path: Option<u32>,
    pub max: i8,
    pub alerts: u64,
    pub succeeded: u64,
    pub ips: AHashMap<u32, u32>,
    pub rules: AHashMap<u32, u32>,
    pub first: i64,
    pub last: i64,
}

#[derive(Default, Clone)]
pub struct Activity {
    pub hour: i64,
    pub requests: u64,
    pub flagged: u64,
    pub medium: u64,
    pub high: u64,
    pub critical: u64,
    pub ips: u32,
    pub top_rules: String,
}

/// The tables a brief run still writes (besides the timeline, summary, IP reports and audit log).
const BRIEF_TABLES: [&str; 3] = ["ip_summary.csv", "affected.csv", "activity.csv"];

fn lvname(l: i8) -> &'static str {
    if l < 0 {
        "-"
    } else {
        Level::from_u8(l as u8).upper()
    }
}

/// Text from the logs is written as text: a cell that a spreadsheet would run as a formula (it starts
/// with = + @ tab or CR, or with - and more after it) gets a leading apostrophe.
fn cell(c: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    match c.first() {
        Some(b'=' | b'+' | b'@' | b'\t' | b'\r') => std::borrow::Cow::Owned([&b"'"[..], c].concat()),
        Some(b'-') if c.len() > 1 && !c[1..].iter().all(|x| x.is_ascii_digit() || *x == b'.') => std::borrow::Cow::Owned([&b"'"[..], c].concat()),
        _ => std::borrow::Cow::Borrowed(c),
    }
}

/// A CSV writer that applies `cell` to every field.
pub struct Csv<W: Write>(csv::Writer<W>);

impl<W: Write> Csv<W> {
    fn new(w: W, headers: bool) -> Self {
        Csv(csv::WriterBuilder::new().has_headers(headers).from_writer(w))
    }
    pub fn write_record<I, T>(&mut self, rec: I) -> csv::Result<()>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<[u8]>,
    {
        let v: Vec<T> = rec.into_iter().collect();
        self.0.write_record(v.iter().map(|c| cell(c.as_ref())))
    }
    pub fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
    pub fn into_inner(self) -> std::result::Result<W, csv::IntoInnerError<csv::Writer<W>>> {
        self.0.into_inner()
    }
}

pub(crate) fn csv_writer(p: &Path) -> Result<Csv<std::io::BufWriter<std::fs::File>>> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    // a UTF-8 BOM so spreadsheet and timeline viewers read non-ASCII text right
    let mut f = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(p)?);
    f.write_all(b"\xEF\xBB\xBF")?;
    Ok(Csv::new(f, true))
}

/// Timeline columns: what a reader needs first (when, how bad, who, what, the answer, which rule)
/// comes first; context and provenance follow.
pub const TIMELINE_HEAD: [&str; 30] = [
    "Timestamp", "Level", "ClientIP", "Method", "Host", "URL", "Status", "Response", "Bytes", "RuleTitle", "RuleID", "UserAgent", "IPLevel", "IOC", "Category", "User", "Referer", "MoreRules", "Note", "Extra", "IPFindings", "ASN", "TimeTaken", "XFF", "CVE", "OWASP", "Ruleset", "Kind", "LogFile", "Line"
];
const C_TIMESTAMP: usize = 0;
const C_LEVEL: usize = 1;
const C_CLIENTIP: usize = 2;
const C_METHOD: usize = 3;
const C_HOST: usize = 4;
const C_URL: usize = 5;
const C_STATUS: usize = 6;
const C_RESPONSE: usize = 7;
const C_BYTES: usize = 8;
const C_RULETITLE: usize = 9;
const C_RULEID: usize = 10;
const C_USERAGENT: usize = 11;
const C_IPLEVEL: usize = 12;
const C_IOC: usize = 13;
const C_CATEGORY: usize = 14;
const C_USER: usize = 15;
const C_REFERER: usize = 16;
const C_MORERULES: usize = 17;
const C_NOTE: usize = 18;
const C_EXTRA: usize = 19;
const C_IPFINDINGS: usize = 20;
const C_ASN: usize = 21;
const C_TIMETAKEN: usize = 22;
const C_XFF: usize = 23;
const C_CVE: usize = 24;
const C_OWASP: usize = 25;
const C_RULESET: usize = 26;
const C_KIND: usize = 27;
const C_LOGFILE: usize = 28;
const C_LINE: usize = 29;

impl<'a> Out<'a> {
    fn s(&self, x: Sym) -> &'a str {
        self.strings.get(x)
    }

    /// A CSV table in the output folder; a sink for tables a brief run leaves out.
    fn table(&self, rel: &str) -> Result<Csv<Box<dyn Write>>> {
        if self.brief && !BRIEF_TABLES.contains(&rel) {
            return Ok(Csv::new(Box::new(std::io::sink()), true));
        }
        let p = self.dir.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut f = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(p)?);
        f.write_all(b"\xEF\xBB\xBF")?;
        Ok(Csv::new(Box::new(f), true))
    }

    /// Whether IP index `i` is shown: every IP, or with --ip only the IPs asked for.
    fn shown(&self, i: usize) -> bool {
        self.focus.map(|f| f[i]).unwrap_or(true)
    }

    /// The IOC match in a few words (timeline and table cells).
    fn ioc_text(&self, x: &IpInfo) -> String {
        x.ioc.as_ref().map(|m| m.short.clone()).unwrap_or_default()
    }

    /// The IOC match with its context, dates and notes, at most `max` characters.
    fn ioc_detail(&self, x: &IpInfo, max: usize) -> String {
        x.ioc.as_ref().map(|m| self.iocs.detail(m, max)).unwrap_or_default()
    }

    fn asn_text(x: &IpInfo) -> String {
        x.asn.as_ref().map(|(n, o)| format!("AS{n} {o}")).unwrap_or_default()
    }

    fn ip_findings(&self, x: &IpInfo) -> String {
        let mut v: Vec<&Finding> = x.findings.iter().collect();
        v.sort_by(|a, b| b.level.cmp(&a.level));
        v.iter().map(|f| format!("{}({})", self.rules[f.rule as usize].id, f.level.short())).collect::<Vec<_>>().join(" ")
    }

    /// One timeline row for request i.
    fn row(&self, i: usize, ipcache: &AHashMap<u32, (String, String, String)>) -> Vec<String> {
        let e = &self.events[i];
        let a = self.a;
        let lab = a.label[i];
        let (title, id, cat, ow, cve, rs) = if lab == NONE {
            (String::new(), String::new(), String::new(), String::new(), String::new(), String::new())
        } else {
            let r = &self.rules[lab as usize];
            let mut cve = r.cves.join(" ");
            if let Some(k) = &r.kev {
                cve += &format!(" (KEV{})", if k.ransomware { ", ransomware" } else { "" });
            }
            (r.title.clone(), r.id.clone(), r.category.clone(), r.owasp.clone(), cve, r.ruleset.clone())
        };
        let mut more: Vec<(u8, &str)> = a.hits_of(self.hits, i).filter(|(r, _)| *r != lab).map(|(r, l)| (l, self.rules[r as usize].id.as_str())).collect();
        more.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(y.1)));
        more.dedup_by(|x, y| x.1 == y.1);
        let more = more.iter().map(|(l, id)| format!("{id}({})", Level::from_u8(*l).short())).collect::<Vec<_>>().join(" ");
        let ipx = a.ip_of[i];
        let ipi = &a.ips[ipx as usize];
        let (findings, ioc, asn) = ipcache.get(&ipx).cloned().unwrap_or_default();
        let resp = resp_of(e.status, a.soft[i]);
        let mut v = vec![String::new(); TIMELINE_HEAD.len()];
        v[C_TIMESTAMP] = fmt_ts(e.ts);
        v[C_LEVEL] = lvname(a.level[i]).into();
        v[C_CLIENTIP] = self.s(e.ip).into();
        v[C_METHOD] = self.s(e.method).into();
        v[C_HOST] = self.s(e.host).into();
        v[C_URL] = printable(self.s(e.url));
        v[C_STATUS] = if e.status == 0 { "-".into() } else { e.status.to_string() };
        v[C_RESPONSE] = RESP_LABEL[resp as usize].into();
        v[C_BYTES] = if e.bytes < 0 { "-".into() } else { e.bytes.to_string() };
        v[C_RULETITLE] = title;
        v[C_RULEID] = id;
        v[C_USERAGENT] = printable(self.s(e.ua));
        v[C_IPLEVEL] = lvname(ipi.level).into();
        v[C_IOC] = ioc;
        v[C_CATEGORY] = cat;
        v[C_USER] = printable(self.s(e.user));
        v[C_REFERER] = printable(self.s(e.referer));
        v[C_MORERULES] = more;
        v[C_NOTE] = a.notes.get(&(i as u32)).cloned().unwrap_or_default();
        v[C_EXTRA] = printable(self.s(e.extra));
        v[C_IPFINDINGS] = findings;
        v[C_ASN] = asn;
        v[C_TIMETAKEN] = if e.tt_ms < 0 { "-".into() } else { e.tt_ms.to_string() };
        v[C_XFF] = self.s(e.xff).into();
        v[C_CVE] = cve;
        v[C_OWASP] = ow;
        v[C_RULESET] = rs;
        v[C_KIND] = "request".into();
        v[C_LOGFILE] = self.files.get(e.file as usize).and_then(|p| p.file_name()).map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
        v[C_LINE] = e.line.to_string();
        v
    }

    fn finding_row(&self, ipx: usize, f: &Finding, ipcache: &AHashMap<u32, (String, String, String)>) -> Vec<String> {
        let x = &self.a.ips[ipx];
        let r = &self.rules[f.rule as usize];
        let (findings, ioc, asn) = ipcache.get(&(ipx as u32)).cloned().unwrap_or_default();
        let mut v = vec![String::new(); TIMELINE_HEAD.len()];
        v[C_TIMESTAMP] = fmt_ts(f.first);
        v[C_LEVEL] = f.level.upper().into();
        v[C_CLIENTIP] = x.ip.map(|s| self.s(s).to_string()).unwrap_or_default();
        v[C_URL] = printable(&f.detail);
        v[C_RESPONSE] = "-".into();
        v[C_RULETITLE] = r.title.clone();
        v[C_RULEID] = r.id.clone();
        v[C_IPLEVEL] = lvname(x.level).into();
        v[C_IOC] = ioc;
        v[C_CATEGORY] = r.category.clone();
        v[C_NOTE] = format!("{}; {} to {}", plural(f.count as usize, "request"), fmt_ts(f.first), fmt_ts(f.last));
        v[C_IPFINDINGS] = findings;
        v[C_ASN] = asn;
        v[C_OWASP] = r.owasp.clone();
        v[C_RULESET] = r.ruleset.clone();
        v[C_KIND] = "ip-finding".into();
        v
    }

    fn ip_cache(&self, ips: impl Iterator<Item = u32>) -> AHashMap<u32, (String, String, String)> {
        ips.map(|i| {
            let x = &self.a.ips[i as usize];
            (i, (self.ip_findings(x), self.ioc_text(x), Self::asn_text(x)))
        })
        .collect()
    }

    /// Writes a timeline of the given requests plus IP findings, in time order, formatting in parallel.
    pub fn write_timeline(&self, path: &Path, mut idx: Vec<u32>, findings: &[(usize, &Finding)]) -> Result<usize> {
        let ev = self.events;
        idx.par_sort_unstable_by_key(|&i| {
            let e = &ev[i as usize];
            (e.ts, e.file, e.line)
        });
        let mut ipset: Vec<u32> = idx.iter().map(|i| self.a.ip_of[*i as usize]).collect();
        ipset.extend(findings.iter().map(|(i, _)| *i as u32));
        ipset.par_sort_unstable();
        ipset.dedup();
        let cache = self.ip_cache(ipset.into_iter());
        let mut fr: Vec<(i64, Vec<String>)> = findings.iter().map(|(i, f)| (f.first, self.finding_row(*i, f, &cache))).collect();
        fr.sort_by(|a, b| a.0.cmp(&b.0));
        let mut w = csv_writer(path)?;
        w.write_record(TIMELINE_HEAD)?;
        w.flush()?;
        let mut f = w.into_inner().map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut k = 0;
        let n = idx.len();
        for chunk in idx.chunks(1 << 16) {
            let rows: Vec<(i64, Vec<u8>)> = chunk
                .par_chunks(2048)
                .map(|c| {
                    let mut w = Csv::new(Vec::with_capacity(c.len() * 300), false);
                    for i in c {
                        w.write_record(self.row(*i as usize, &cache)).unwrap();
                    }
                    (ev[c[0] as usize].ts, w.into_inner().unwrap())
                })
                .collect();
            // findings go before the first request at or after their time
            for (ts, buf) in rows {
                while k < fr.len() && fr[k].0 <= ts {
                    let mut w = Csv::new(Vec::new(), false);
                    w.write_record(&fr[k].1)?;
                    f.write_all(&w.into_inner()?)?;
                    k += 1;
                }
                f.write_all(&buf)?;
            }
        }
        while k < fr.len() {
            let mut w = Csv::new(Vec::new(), false);
            w.write_record(&fr[k].1)?;
            f.write_all(&w.into_inner()?)?;
            k += 1;
        }
        f.flush()?;
        Ok(n + fr.len())
    }

    /// The main timeline: requests at or above the minimum level, every request of IOC-matched
    /// IPs (exact or range), and the IP findings. With `full`, every request.
    pub fn timeline(&self, full: bool) -> Result<usize> {
        let a = self.a;
        let min = self.min_level as i8;
        let ioc_ip: Vec<bool> = a.ips.iter().map(|x| x.ioc.as_ref().map(|m| m.kind != "ASN" && m.level >= Level::High).unwrap_or(false)).collect();
        // with --ip: every request of the IPs asked for, and nothing else
        let idx: Vec<u32> = match self.focus {
            Some(fo) => (0..self.events.len() as u32).into_par_iter().filter(|i| fo[a.ip_of[*i as usize] as usize]).collect(),
            None => (0..self.events.len() as u32).into_par_iter().filter(|i| full || a.level[*i as usize] >= min || ioc_ip[a.ip_of[*i as usize] as usize]).collect(),
        };
        let fnd: Vec<(usize, &Finding)> = a.ips.iter().enumerate().filter(|(i, _)| self.shown(*i)).flat_map(|(i, x)| x.findings.iter().filter(|f| f.level as i8 >= min || self.focus.is_some()).map(move |f| (i, f))).collect();
        if self.json {
            self.events_json(idx.clone(), &fnd)?;
        }
        self.write_timeline(&self.dir.join("timeline.csv"), idx, &fnd)
    }

    pub fn ip_table(&self, ranked: &[usize], all: bool) -> Result<usize> {
        let mut w = self.table("ip_summary.csv")?;
        w.write_record([
            "Rank", "IP", "Level", "Score", "Cluster", "IOC", "IOCDetail", "ASN", "ASOrg", "Requests", "Flagged", "First", "Last", "Duration", "IPFindings", "TopRules", "Categories", "2xx", "Soft404", "3xx", "4xx", "5xx", "DataBytes", "Data", "DistinctURLs", "UserAgents", "TopUserAgent", "Methods", "Accounts", "FailedLogons", "Hosts",
        ])?;
        let mut nd = self.jtable("ips.ndjson")?;
        let mut n = 0;
        for (rank, &i) in ranked.iter().enumerate() {
            let x = &self.a.ips[i];
            if !self.shown(i) {
                continue;
            }
            let floor = if self.brief { 2 } else { 1 };
            if !all && self.focus.is_none() && x.level < floor && x.ioc.as_ref().map(|m| m.level < Level::Low || self.brief).unwrap_or(true) {
                continue;
            }
            n += 1;
            if nd.on() {
                nd.put(self.ip_json(rank, i))?;
            }
            let top: Vec<String> = x.rules.iter().filter(|r| r.max >= 1).take(6).map(|r| format!("{}({}) x{}", self.rules[r.rule as usize].id, lvname(r.max).to_lowercase(), r.hits)).collect();
            let cats: Vec<&str> = CATEGORIES.iter().enumerate().filter(|(k, _)| x.cats >> k & 1 == 1).map(|(_, c)| *c).collect();
            w.write_record(&[
                (rank + 1).to_string(),
                x.ip.map(|s| self.s(s).to_string()).unwrap_or_default(),
                lvname(x.level).into(),
                format!("{}", x.score),
                if x.cluster == 0 { String::new() } else { format!("C{}", x.cluster) },
                self.ioc_text(x),
                self.ioc_detail(x, 160),
                x.asn.as_ref().map(|a| format!("AS{}", a.0)).unwrap_or_default(),
                x.asn.as_ref().map(|a| a.1.clone()).unwrap_or_default(),
                x.n.to_string(),
                x.flagged.to_string(),
                fmt_ts(x.first),
                fmt_ts(x.last),
                util::fmt_dur(x.last - x.first),
                self.ip_findings(x),
                top.join(" "),
                cats.join(" "),
                x.status[2].to_string(),
                x.status[6].to_string(),
                x.status[3].to_string(),
                x.status[4].to_string(),
                x.status[5].to_string(),
                x.data_bytes.to_string(),
                human_bytes(x.data_bytes),
                x.nurls.to_string(),
                x.nua.to_string(),
                x.top_ua.map(|s| printable(self.s(s))).unwrap_or_default(),
                x.methods.iter().map(|(m, c)| format!("{} x{c}", self.s(*m))).collect::<Vec<_>>().join(" "),
                x.accounts.iter().map(|u| printable(self.s(*u))).collect::<Vec<_>>().join(" "),
                x.fails.to_string(),
                x.hosts.iter().take(5).map(|(h, c)| format!("{} x{c}", self.s(*h))).collect::<Vec<_>>().join(" "),
            ])?;
        }
        w.flush()?;
        nd.finish()?;
        Ok(n)
    }

    /// Per rule: requests, IPs, how the server answered.
    pub fn rule_stats(&self) -> Result<Vec<RuleStat>> {
        let nr = self.rules.len();
        let ev = self.events;
        let a = self.a;
        let resp: Vec<Vec<[u64; 8]>> = (0..ev.len())
            .into_par_iter()
            .fold(
                || vec![[0u64; 8]; nr],
                |mut m, i| {
                    let r = resp_of(ev[i].status, a.soft[i]) as usize;
                    for (rule, _) in a.hits_of(self.hits, i) {
                        m[rule as usize][r] += 1;
                    }
                    m
                },
            )
            .collect();
        let mut by = vec![[0u64; 8]; nr];
        for m in resp {
            for (r, v) in m.iter().enumerate() {
                for k in 0..8 {
                    by[r][k] += v[k];
                }
            }
        }
        let mut st: Vec<RuleStat> = (0..nr).map(|r| RuleStat { rule: r as u32, resp: by[r], ips: vec![], max: -1, first: i64::MAX, last: i64::MIN, findings: 0 }).collect();
        for (ipx, x) in a.ips.iter().enumerate() {
            for r in &x.rules {
                let s = &mut st[r.rule as usize];
                s.ips.push((ipx as u32, r.hits, r.max));
                s.max = s.max.max(r.max);
                s.first = s.first.min(r.first);
                s.last = s.last.max(r.last);
            }
            for f in &x.findings {
                let s = &mut st[f.rule as usize];
                s.ips.push((ipx as u32, f.count as u32, f.level as i8));
                s.max = s.max.max(f.level as i8);
                s.first = s.first.min(f.first);
                s.last = s.last.max(f.last);
                s.findings += 1;
            }
        }
        for s in st.iter_mut() {
            s.ips.sort_by(|a, b| b.2.cmp(&a.2).then(b.1.cmp(&a.1)));
        }
        st.retain(|s| !s.ips.is_empty());
        st.sort_by(|a, b| b.max.cmp(&a.max).then(b.ips.len().cmp(&a.ips.len())));
        let mut w = self.table("detections_by_rule.csv")?;
        let mut head = vec!["RuleID", "Title", "Ruleset", "Category", "MaxLevel", "Requests", "IPs", "IPFindings"];
        head.extend(RESP_LABEL.iter());
        head.extend(["First", "Last", "TopIPs", "OWASP", "CVE", "KEV", "ATT&CK", "Author", "RuleFile"]);
        w.write_record(&head)?;
        let mut nd = self.jtable("rules.ndjson")?;
        for s in &st {
            if nd.on() {
                nd.put(self.rule_json(s))?;
            }
            let r = &self.rules[s.rule as usize];
            let mut rec = vec![
                r.id.clone(),
                r.title.clone(),
                r.ruleset.clone(),
                r.category.clone(),
                lvname(s.max).into(),
                s.resp.iter().sum::<u64>().to_string(),
                s.ips.len().to_string(),
                s.findings.to_string(),
            ];
            rec.extend(s.resp.iter().map(|x| x.to_string()));
            rec.push(if s.first == i64::MAX { String::new() } else { fmt_ts(s.first) });
            rec.push(if s.last == i64::MIN { String::new() } else { fmt_ts(s.last) });
            rec.push(s.ips.iter().take(10).map(|(i, n, l)| format!("{}({},{n})", self.ip_name(*i as usize), lvname(*l).to_lowercase())).collect::<Vec<_>>().join(" "));
            rec.push(r.owasp.clone());
            rec.push(r.cves.join(" "));
            rec.push(r.kev.as_ref().map(|k| format!("{} {}{}", k.date_added, k.product, if k.ransomware { " (ransomware)" } else { "" })).unwrap_or_default());
            rec.push(r.attack.join(" "));
            rec.push(r.author.clone());
            rec.push(r.path.clone());
            w.write_record(&rec)?;
        }
        w.flush()?;
        nd.finish()?;
        Ok(st)
    }

    fn ip_name(&self, i: usize) -> &str {
        self.a.ips[i].ip.map(|s| self.s(s)).unwrap_or("-")
    }

    /// Answers by status code, and by answer class.
    pub fn response_stats(&self) -> Result<AHashMap<u16, (u64, i64, u64, u64)>> {
        let ev = self.events;
        let a = self.a;
        let m: AHashMap<(u16, bool), (u64, i64, u64, AHashSet<u32>)> = (0..ev.len())
            .into_par_iter()
            .fold(AHashMap::new, |mut m: AHashMap<(u16, bool), (u64, i64, u64, AHashSet<u32>)>, i| {
                let e = &ev[i];
                let x = m.entry((e.status, a.soft[i])).or_default();
                x.0 += 1;
                x.1 += e.bytes.max(0);
                if a.level[i] >= 1 {
                    x.2 += 1;
                }
                if x.3.len() < 100_000 {
                    x.3.insert(a.ip_of[i]);
                }
                m
            })
            .reduce(AHashMap::new, |mut a, b| {
                for (k, v) in b {
                    let x = a.entry(k).or_default();
                    x.0 += v.0;
                    x.1 += v.1;
                    x.2 += v.2;
                    x.3.extend(v.3);
                }
                a
            });
        let mut v: Vec<_> = m.into_iter().collect();
        v.sort_by_key(|(k, _)| *k);
        let mut w = self.table("response_stats.csv")?;
        w.write_record(["Status", "Response", "Requests", "IPs", "Bytes", "Data", "FlaggedRequests", "Percent"])?;
        let total = ev.len().max(1) as f64;
        let mut out = AHashMap::new();
        let mut nd = self.jtable("responses.ndjson")?;
        for ((st, soft), (n, b, fl, ips)) in v {
            if nd.on() {
                let mut m = serde_json::Map::new();
                if st > 0 {
                    m.insert("http.response.status_code".into(), json!(st));
                }
                m.insert("response".into(), json!(RESP_LABEL[resp_of(st, soft) as usize]));
                m.insert("requests".into(), json!(n));
                m.insert("ips".into(), json!(ips.len()));
                m.insert("bytes".into(), json!(b));
                m.insert("flagged".into(), json!(fl));
                m.insert("percent".into(), json!((n as f64 * 10000.0 / total).round() / 100.0));
                nd.put(m)?;
            }
            w.write_record(&[
                if st == 0 { "-".into() } else { st.to_string() },
                RESP_LABEL[resp_of(st, soft) as usize].into(),
                n.to_string(),
                ips.len().to_string(),
                b.to_string(),
                human_bytes(b),
                fl.to_string(),
                format!("{:.2}", n as f64 * 100.0 / total),
            ])?;
            let x = out.entry(st).or_insert((0, 0, 0, 0));
            x.0 += n;
            x.1 += b;
            x.2 += fl;
            if soft {
                x.3 += n;
            }
        }
        w.flush()?;
        nd.finish()?;
        Ok(out)
    }

    pub fn default_pages(&self) -> Result<()> {
        let mut w = self.table("default_pages.csv")?;
        w.write_record(["Host", "Bytes", "Kind", "Answers", "DistinctPaths", "TopFolders", "IPs", "Examples"])?;
        let mut nd = self.jtable("default_pages.ndjson")?;
        for s in &self.a.softpages {
            if nd.on() {
                let mut m = serde_json::Map::new();
                m.insert("url.domain".into(), json!(self.s(s.host)));
                m.insert("bytes".into(), json!(s.bytes));
                m.insert("echoes_url".into(), json!(s.echo));
                m.insert("answers".into(), json!(s.answers));
                m.insert("distinct_paths".into(), json!(s.paths));
                m.insert("top_folders".into(), json!(s.dirs));
                m.insert("ips".into(), json!(s.ips));
                m.insert("examples".into(), json!(s.examples));
                nd.put(m)?;
            }
            w.write_record(&[
                self.s(s.host).to_string(),
                if s.echo { format!("{} + URL length", s.bytes) } else { s.bytes.to_string() },
                if s.echo { "page echoing the URL" } else { "same size for every path" }.into(),
                s.answers.to_string(),
                s.paths.to_string(),
                s.dirs.to_string(),
                s.ips.to_string(),
                s.examples.join(" | "),
            ])?;
        }
        w.flush()?;
        nd.finish()?;
        Ok(())
    }

    /// Stacking: long tails and top talkers over all traffic.
    /// The stacking lists. `tick` is called after each part (user agents; methods, hosts and
    /// referers; paths and extensions; hours, rare scripts and top talkers), for the status line.
    pub fn stacking(&self, tick: &dyn Fn(&str)) -> Result<()> {
        let ev = self.events;
        let a = self.a;
        let d = self.dir.join("stacking");
        // user agents
        {
            let m: AHashMap<Sym, (u64, i64, i64, i8)> = (0..ev.len())
                .into_par_iter()
                .fold(AHashMap::new, |mut m: AHashMap<Sym, (u64, i64, i64, i8)>, i| {
                    let e = &ev[i];
                    let x = m.entry(e.ua).or_insert((0, e.ts, e.ts, -1));
                    x.0 += 1;
                    x.1 = x.1.min(e.ts);
                    x.2 = x.2.max(e.ts);
                    x.3 = x.3.max(a.level[i]);
                    m
                })
                .reduce(AHashMap::new, |mut x, y| {
                    for (k, v) in y {
                        let e = x.entry(k).or_insert((0, v.1, v.2, -1));
                        e.0 += v.0;
                        e.1 = e.1.min(v.1);
                        e.2 = e.2.max(v.2);
                        e.3 = e.3.max(v.3);
                    }
                    x
                });
            let mut v: Vec<_> = m.into_iter().collect();
            v.sort_by(|x, y| y.1 .0.cmp(&x.1 .0).then_with(|| self.s(x.0).cmp(self.s(y.0))));
            let mut w = csv_writer(&d.join("user_agents.csv"))?;
            w.write_record(["Requests", "IPs", "MaxLevel", "First", "Last", "UserAgent", "ExampleIPs"])?;
            for (ua, (n, f, l, lv)) in v {
                let (ni, list) = a.ua_ips.get(&(sym_idx(ua) as u32)).map(|x| (x.0, x.1.clone())).unwrap_or((0, vec![]));
                w.write_record(&[n.to_string(), ni.to_string(), lvname(lv).into(), fmt_ts(f), fmt_ts(l), printable(self.s(ua)), list.iter().take(5).map(|i| self.ip_name(*i as usize).to_string()).collect::<Vec<_>>().join(" ")])?;
            }
            w.flush()?;
        }
        tick("stacking user agents");
        // methods, hosts, extensions, 5xx paths, referrers, hours: counted on numeric keys. The
        // example IPs are the first five to do it (IPs are numbered by their first request), so
        // every run shows the same ones
        type Agg = (u64, AHashSet<u32>, i64, i8, Vec<u32>);
        fn first5(v: &mut Vec<u32>, more: &[u32]) {
            v.extend_from_slice(more);
            v.sort_unstable();
            v.dedup();
            v.truncate(5);
        }
        let fold = |key: &(dyn Fn(usize) -> Option<u64> + Sync)| -> Vec<(u64, Agg)> {
            let m: AHashMap<u64, Agg> = (0..ev.len())
                .into_par_iter()
                .fold(AHashMap::new, |mut m: AHashMap<u64, Agg>, i| {
                    if let Some(k) = key(i) {
                        let x = m.entry(k).or_insert((0, AHashSet::new(), ev[i].ts, -1, Vec::new()));
                        x.0 += 1;
                        let ip = a.ip_of[i];
                        if x.1.len() < 10_000 {
                            x.1.insert(ip);
                        }
                        if x.4.len() < 5 || ip < x.4[x.4.len() - 1] {
                            first5(&mut x.4, &[ip]);
                        }
                        x.2 = x.2.min(ev[i].ts);
                        x.3 = x.3.max(a.level[i]);
                    }
                    m
                })
                .reduce(AHashMap::new, |mut x, y| {
                    for (k, v) in y {
                        let e = x.entry(k).or_insert((0, AHashSet::new(), v.2, -1, Vec::new()));
                        e.0 += v.0;
                        if e.1.len() < 10_000 {
                            e.1.extend(v.1);
                        }
                        e.2 = e.2.min(v.2);
                        e.3 = e.3.max(v.3);
                        first5(&mut e.4, &v.4);
                    }
                    x
                });
            m.into_iter().collect()
        };
        let write = |name: &str, col: &str, mut v: Vec<(u64, Agg)>, show: &dyn Fn(u64) -> String| -> Result<()> {
            let mut v: Vec<(String, (u64, Agg))> = v.drain(..).map(|(k, x)| (show(k), (k, x))).collect();
            v.sort_by(|x, y| y.1 .1 .0.cmp(&x.1 .1 .0).then_with(|| x.0.cmp(&y.0)).then(x.1 .0.cmp(&y.1 .0)));
            let mut w = csv_writer(&d.join(name))?;
            w.write_record(["Requests", "IPs", "MaxLevel", "First", col, "ExampleIPs"])?;
            for (shown, (_, (n, ips, f, lv, first))) in v {
                let mut ex: Vec<&str> = first.iter().map(|i| self.ip_name(*i as usize)).collect();
                ex.sort();
                w.write_record(&[n.to_string(), if ips.len() >= 10_000 { "10000+".into() } else { ips.len().to_string() }, lvname(lv).into(), fmt_ts(f), printable(&shown), ex.join(" ")])?;
            }
            w.flush()?;
            Ok(())
        };
        let sym = |k: u64| self.s(lasso::Key::try_from_usize(k as usize).unwrap()).to_string();
        write("methods.csv", "Method", fold(&|i| Some(sym_idx(ev[i].method) as u64)), &sym)?;
        write("hosts.csv", "Host", fold(&|i| Some(sym_idx(ev[i].host) as u64)), &sym)?;
        write("referers.csv", "Referer", fold(&|i| (ev[i].referer != self.strings.dash).then(|| sym_idx(ev[i].referer) as u64)), &sym)?;
        tick("stacking methods, hosts, referers");
        let path = |k: u64| a.paths[k as usize].path.clone();
        write("errors_5xx_paths.csv", "Path", fold(&|i| (ev[i].status >= 500 && ev[i].status < 600).then(|| a.path_of[i] as u64)), &path)?;
        // paths of real 2xx answers, and their extensions
        {
            let by_path = fold(&|i| ((200..300).contains(&ev[i].status) && !a.soft[i]).then(|| a.path_of[i] as u64));
            let mut ext: AHashMap<String, (u64, AHashSet<u32>, i64, i8, Vec<u32>)> = AHashMap::new();
            for (p, (n, ips, f, lv, first)) in &by_path {
                let pth = &a.paths[*p as usize].path;
                let last = pth.rsplit('/').next().unwrap_or("");
                let e = last.rfind('.').map(|k| last[k + 1..].to_string()).unwrap_or_else(|| "(none)".into());
                let x = ext.entry(e).or_insert((0, AHashSet::new(), *f, -1, Vec::new()));
                x.0 += n;
                if x.1.len() < 10_000 {
                    x.1.extend(ips.iter().copied());
                }
                x.2 = x.2.min(*f);
                x.3 = x.3.max(*lv);
                first5(&mut x.4, first);
            }
            write("paths_2xx.csv", "Path", by_path, &path)?;
            let mut v: Vec<_> = ext.into_iter().collect();
            v.sort_by(|x, y| y.1 .0.cmp(&x.1 .0).then_with(|| x.0.cmp(&y.0)));
            let mut w = csv_writer(&d.join("extensions_2xx.csv"))?;
            w.write_record(["Requests", "IPs", "MaxLevel", "First", "Extension", "ExampleIPs"])?;
            for (k, (n, ips, f, lv, first)) in v {
                let mut ex: Vec<&str> = first.iter().map(|i| self.ip_name(*i as usize)).collect();
                ex.sort();
                w.write_record(&[n.to_string(), if ips.len() >= 10_000 { "10000+".into() } else { ips.len().to_string() }, lvname(lv).into(), fmt_ts(f), printable(&k), ex.join(" ")])?;
            }
            w.flush()?;
        }
        tick("stacking paths");
        write("hours.csv", "HourUTC", fold(&|i| Some(ev[i].ts.div_euclid(3600) as u64)), &|k| util::fmt_hour(k as i64 * 3600))?;
        // scripts answered 2xx to one or two IPs (webshells look like this)
        {
            let mut v: Vec<(&u32, &(u32, Vec<u32>))> = a.script_ips.iter().filter(|(_, (n, _))| *n <= 2).collect();
            v.sort_by(|x, y| {
                let lx = x.1 .1.iter().map(|i| a.ips[*i as usize].level).max();
                let ly = y.1 .1.iter().map(|i| a.ips[*i as usize].level).max();
                ly.cmp(&lx).then(a.paths[*x.0 as usize].path.cmp(&a.paths[*y.0 as usize].path))
            });
            let mut w = csv_writer(&d.join("rare_scripts_2xx.csv"))?;
            w.write_record(["Path", "IPs", "IPLevels"])?;
            for (p, (n, list)) in v {
                w.write_record(&[a.paths[*p as usize].path.clone(), n.to_string(), list.iter().map(|i| format!("{} ({})", self.ip_name(*i as usize), lvname(a.ips[*i as usize].level))).collect::<Vec<_>>().join(" ")])?;
            }
            w.flush()?;
        }
        // top talkers
        {
            let mut w = csv_writer(&d.join("top_talkers.csv"))?;
            w.write_record(["Metric", "Rank", "Value", "IP", "Level", "ASN"])?;
            let metrics: [(&str, Box<dyn Fn(&IpInfo) -> i64>); 6] = [
                ("requests", Box::new(|x: &IpInfo| x.n as i64)),
                ("distinct URLs", Box::new(|x: &IpInfo| x.nurls as i64)),
                ("data bytes (real 2xx)", Box::new(|x: &IpInfo| x.data_bytes)),
                ("errors (4xx, 5xx)", Box::new(|x: &IpInfo| (x.status[4] + x.status[5]) as i64)),
                ("user agents", Box::new(|x: &IpInfo| x.nua as i64)),
                ("accounts used or tried", Box::new(|x: &IpInfo| (x.accounts.len() + x.failed_users.len()) as i64)),
            ];
            for (name, f) in metrics.iter() {
                let mut v: Vec<usize> = (0..a.ips.len()).collect();
                v.sort_by_key(|i| std::cmp::Reverse(f(&a.ips[*i])));
                for (r, i) in v.iter().take(50).enumerate() {
                    let x = &a.ips[*i];
                    if f(x) <= 0 {
                        break;
                    }
                    w.write_record(&[name.to_string(), (r + 1).to_string(), f(x).to_string(), self.ip_name(*i).into(), lvname(x.level).into(), Self::asn_text(x)])?;
                }
            }
            w.flush()?;
        }
        tick("stacking hours, rare scripts, top talkers");
        Ok(())
    }

    pub fn clusters(&self) -> Result<Vec<Vec<usize>>> {
        let mut by: AHashMap<u32, Vec<usize>> = AHashMap::new();
        for (i, x) in self.a.ips.iter().enumerate() {
            if x.cluster > 0 {
                by.entry(x.cluster).or_default().push(i);
            }
        }
        let mut v: Vec<(u32, Vec<usize>)> = by.into_iter().collect();
        v.sort_by_key(|x| x.0);
        let mut w = self.table("clusters.csv")?;
        w.write_record(["Cluster", "IPs", "MaxLevel", "Requests", "First", "Last", "Members"])?;
        let mut out = Vec::new();
        let mut nd = self.jtable("clusters.ndjson")?;
        for (c, mut m) in v {
            m.sort_by(|a, b| self.a.ips[*b].level.cmp(&self.a.ips[*a].level).then(self.a.ips[*b].n.cmp(&self.a.ips[*a].n)));
            let ips = &self.a.ips;
            if nd.on() {
                let mut o = serde_json::Map::new();
                o.insert("cluster".into(), json!(format!("C{c}")));
                o.insert("ips".into(), json!(m.len()));
                o.insert("max_level".into(), json!(lvname(m.iter().map(|i| ips[*i].level).max().unwrap_or(-1)).to_lowercase()));
                o.insert("requests".into(), json!(m.iter().map(|i| ips[*i].n).sum::<usize>()));
                o.insert("first".into(), json!(iso(m.iter().map(|i| ips[*i].first).min().unwrap_or(0))));
                o.insert("last".into(), json!(iso(m.iter().map(|i| ips[*i].last).max().unwrap_or(0))));
                o.insert("members".into(), serde_json::Value::Array(m.iter().map(|i| json!({"ip": self.ip_name(*i), "level": lvname(ips[*i].level).to_lowercase()})).collect()));
                nd.put(o)?;
            }
            w.write_record(&[
                format!("C{c}"),
                m.len().to_string(),
                lvname(m.iter().map(|i| ips[*i].level).max().unwrap_or(-1)).into(),
                m.iter().map(|i| ips[*i].n).sum::<usize>().to_string(),
                fmt_ts(m.iter().map(|i| ips[*i].first).min().unwrap_or(0)),
                fmt_ts(m.iter().map(|i| ips[*i].last).max().unwrap_or(0)),
                m.iter().map(|i| format!("{}({})", self.ip_name(*i), lvname(ips[*i].level).to_lowercase())).collect::<Vec<_>>().join(" "),
            ])?;
            out.push(m);
        }
        w.flush()?;
        nd.finish()?;
        Ok(out)
    }

    // ------------------------------------------------ affected endpoints ----
    /// Hosts and endpoints (host + path) hit by requests rated MEDIUM or more: how bad, how many
    /// alerts, how many the server answered with real content, from which IPs, by which rules.
    /// Written to affected.csv; returns the rows, worst first.
    pub fn affected(&self) -> Result<Vec<Affected>> {
        let a = self.a;
        let ev = self.events;
        let mut by: AHashMap<(u32, u32), Affected> = AHashMap::new();
        for i in 0..ev.len() {
            let l = a.level[i];
            let ipx = a.ip_of[i] as usize;
            if l < 2 || !self.shown(ipx) {
                continue;
            }
            let e = &ev[i];
            for key in [(sym_idx(e.host) as u32, u32::MAX), (sym_idx(e.host) as u32, a.path_of[i])] {
                let x = by.entry(key).or_insert_with(|| Affected { host: e.host, path: if key.1 == u32::MAX { None } else { Some(key.1) }, max: -1, first: e.ts, last: e.ts, ..Default::default() });
                x.max = x.max.max(l);
                x.alerts += 1;
                if resp_of(e.status, a.soft[i]) == Resp::Success {
                    x.succeeded += 1;
                }
                x.first = x.first.min(e.ts);
                x.last = x.last.max(e.ts);
                *x.ips.entry(ipx as u32).or_default() += 1;
                if a.label[i] != NONE {
                    *x.rules.entry(a.label[i]).or_default() += 1;
                }
            }
        }
        let mut v: Vec<Affected> = by.into_values().collect();
        v.sort_by(|x, y| y.max.cmp(&x.max).then(y.succeeded.cmp(&x.succeeded)).then(y.alerts.cmp(&x.alerts)).then(self.s(x.host).cmp(self.s(y.host))).then(x.path.cmp(&y.path)));
        let mut w = self.table("affected.csv")?;
        w.write_record(["Scope", "Host", "Endpoint", "MaxLevel", "Alerts", "Succeeded", "IPs", "TopIPs", "TopRules", "First", "Last"])?;
        let mut nd = self.jtable("affected.ndjson")?;
        for x in &v {
            if nd.on() {
                nd.put(self.affected_json(x))?;
            }
            w.write_record(&[
                if x.path.is_none() { "host".to_string() } else { "endpoint".to_string() },
                self.s(x.host).to_string(),
                x.path.map(|p| self.a.paths[p as usize].path.clone()).unwrap_or_default(),
                lvname(x.max).into(),
                x.alerts.to_string(),
                x.succeeded.to_string(),
                x.ips.len().to_string(),
                self.top_ips_of(&x.ips, 5),
                self.top_rules_of(&x.rules, 5),
                fmt_ts(x.first),
                fmt_ts(x.last),
            ])?;
        }
        w.flush()?;
        nd.finish()?;
        Ok(v)
    }

    fn top_ips_of(&self, m: &AHashMap<u32, u32>, n: usize) -> String {
        let mut v: Vec<(&u32, &u32)> = m.iter().collect();
        v.sort_by(|a, b| self.a.ips[*b.0 as usize].level.cmp(&self.a.ips[*a.0 as usize].level).then(b.1.cmp(a.1)).then(self.a.ips[*a.0 as usize].addr.cmp(&self.a.ips[*b.0 as usize].addr)));
        v.iter().take(n).map(|(i, _)| self.ip_name(**i as usize).to_string()).collect::<Vec<_>>().join(" ")
    }

    fn top_rules_of(&self, m: &AHashMap<u32, u32>, n: usize) -> String {
        let mut v: Vec<(&u32, &u32)> = m.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then(self.rules[*a.0 as usize].id.cmp(&self.rules[*b.0 as usize].id)));
        v.iter().take(n).map(|(r, c)| format!("{} x{}", self.rules[**r as usize].id, c)).collect::<Vec<_>>().join(" ")
    }

    // ------------------------------------------------------------ activity ----
    /// Requests per hour with how many were flagged at each level and how many attacking IPs
    /// (MEDIUM or more) were active. Written to activity.csv.
    pub fn activity(&self) -> Result<Vec<Activity>> {
        let a = self.a;
        let ev = self.events;
        let mut by: std::collections::BTreeMap<i64, (Activity, AHashSet<u32>, AHashMap<u32, u32>)> = Default::default();
        for i in 0..ev.len() {
            let ipx = a.ip_of[i] as usize;
            if !self.shown(ipx) {
                continue;
            }
            let h = ev[i].ts.div_euclid(3600);
            let x = by.entry(h).or_insert_with(|| (Activity { hour: h * 3600, ..Default::default() }, AHashSet::new(), AHashMap::new()));
            x.0.requests += 1;
            let l = a.level[i];
            if l >= 1 {
                x.0.flagged += 1;
            }
            match l {
                2 => x.0.medium += 1,
                3 => x.0.high += 1,
                4 => x.0.critical += 1,
                _ => {}
            }
            if a.ips[ipx].level >= 2 {
                x.1.insert(ipx as u32);
            }
            if l >= 2 && a.label[i] != NONE {
                *x.2.entry(a.label[i]).or_default() += 1;
            }
        }
        let mut out = Vec::new();
        let mut w = self.table("activity.csv")?;
        w.write_record(["Hour", "Requests", "Flagged", "Medium", "High", "Critical", "AttackingIPs", "TopIPs", "TopRules"])?;
        let mut nd = self.jtable("activity.ndjson")?;
        for (_, (mut x, ips, rules)) in by {
            x.ips = ips.len() as u32;
            let m: AHashMap<u32, u32> = ips.iter().map(|i| (*i, 1)).collect();
            x.top_rules = self.top_rules_of(&rules, 3);
            if nd.on() {
                let mut rs: Vec<(&u32, &u32)> = rules.iter().collect();
                rs.sort_by(|a, b| b.1.cmp(a.1).then(self.rules[*a.0 as usize].id.cmp(&self.rules[*b.0 as usize].id)));
                nd.put(serde_json::Map::from_iter([
                    ("@timestamp".to_string(), json!(iso(x.hour))),
                    ("requests".into(), json!(x.requests)),
                    ("flagged".into(), json!(x.flagged)),
                    ("medium".into(), json!(x.medium)),
                    ("high".into(), json!(x.high)),
                    ("critical".into(), json!(x.critical)),
                    ("attacking_ips".into(), json!(x.ips)),
                    ("top_ips".into(), json!(self.top_ips_of(&m, 10).split(' ').filter(|s| !s.is_empty()).collect::<Vec<_>>())),
                    ("top_rules".into(), serde_json::Value::Array(rs.iter().take(10).map(|(r, c)| json!({"id": self.rules[**r as usize].id, "requests": c})).collect())),
                ]))?;
            }
            w.write_record(&[util::fmt_hour(x.hour), x.requests.to_string(), x.flagged.to_string(), x.medium.to_string(), x.high.to_string(), x.critical.to_string(), x.ips.to_string(), self.top_ips_of(&m, 5), x.top_rules.clone()])?;
            out.push(x);
        }
        w.flush()?;
        nd.finish()?;
        Ok(out)
    }

    /// The attack in time order: for each of the given IPs its first request, its first HIGH or
    /// CRITICAL request, the first one the server answered with real content, its HIGH and CRITICAL
    /// findings, and its last request.
    pub fn key_events(&self, ips: &[usize], max: usize) -> Vec<(i64, String)> {
        let a = self.a;
        let ev = self.events;
        let mut out: Vec<(i64, String)> = Vec::new();
        for &ipx in ips {
            let x = &a.ips[ipx];
            let name = self.ip_name(ipx);
            let idx = &a.order[x.start..x.start + x.n];
            let line = |i: usize, what: &str| -> (i64, String) {
                let e = &ev[i];
                let rule = if a.label[i] == NONE { String::new() } else { format!(" {} {}", lvname(a.level[i]), self.rules[a.label[i] as usize].id) };
                let u = printable(self.s(e.url));
                let u = if u.chars().count() > 70 { format!("{}...", u.chars().take(67).collect::<String>()) } else { u };
                let host = if self.s(e.host) == "-" { "" } else { self.s(e.host) };
                (e.ts, format!("{:<15} {what}:{rule} {} {host}{u} -> {} {}", name, self.s(e.method), if e.status == 0 { "-".to_string() } else { e.status.to_string() }, RESP_LABEL[resp_of(e.status, a.soft[i]) as usize]))
            };
            // one line per request, with every reason it is a key event
            let mut marks: Vec<(u32, Vec<&str>)> = Vec::new();
            let mut mark = |i: u32, what: &'static str| match marks.iter_mut().find(|m| m.0 == i) {
                Some(m) => m.1.push(what),
                None => marks.push((i, vec![what])),
            };
            mark(idx[0], "first request");
            if let Some(&i) = idx.iter().find(|i| a.level[**i as usize] >= 3) {
                mark(i, "first HIGH+");
            }
            if let Some(&i) = idx.iter().find(|i| a.level[**i as usize] >= 3 && resp_of(ev[**i as usize].status, a.soft[**i as usize]) == Resp::Success) {
                mark(i, "first HIGH+ answered 2xx");
            }
            if x.n > 1 {
                mark(*idx.last().unwrap(), "last request");
            }
            for (i, w) in &marks {
                out.push(line(*i as usize, &w.join(", ")));
            }
            for f in x.findings.iter().filter(|f| f.level >= Level::High) {
                let d = printable(&f.detail);
                let d = if d.chars().count() > 90 { format!("{}...", d.chars().take(87).collect::<String>()) } else { d };
                out.push((f.first, format!("{:<15} finding: {} {}: {}", name, f.level.upper(), self.rules[f.rule as usize].id, d)));
            }
        }
        // stable: at the same second, the request lines come before the findings
        out.sort_by_key(|x| x.0);
        out.dedup();
        out.truncate(max);
        out
    }

    // ------------------------------------------------------------ per IP ----
    pub fn ip_dir(&self, rank: usize, i: usize) -> PathBuf {
        // the client field of a forged log can hold anything: keep the name safe on every system
        let name: String = self.ip_name(i).chars().take(64).map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
        self.dir.join("ips").join(format!("{:03}_{}", rank + 1, name))
    }

    pub fn ip_report(&self, rank: usize, i: usize, header: &str) -> Result<PathBuf> {
        let a = self.a;
        let x = &a.ips[i];
        let dir = self.ip_dir(rank, i);
        std::fs::create_dir_all(&dir)?;
        let idx: Vec<u32> = a.order[x.start..x.start + x.n].to_vec();
        let fnd: Vec<(usize, &Finding)> = x.findings.iter().map(|f| (i, f)).collect();
        self.write_timeline(&dir.join("timeline.csv"), idx.clone(), &fnd)?;
        let ev = self.events;
        let mut o = String::new();
        let ipn = self.ip_name(i).to_string();
        let sec = |o: &mut String, t: &str| {
            let _ = write!(o, "\n{t}\n{}\n", "-".repeat(t.len()));
        };
        let _ = writeln!(o, "IRTEX WEB LOG INVESTIGATION REPORT: {ipn}\n{}", "=".repeat(78));
        o += header;

        // assessment
        sec(&mut o, "ASSESSMENT");
        let _ = writeln!(o, "  Overall: {}   (rank {} of {} IPs, score {})", lvname(x.level), rank + 1, a.ips.len(), x.score);
        if let Some(m) = &x.ioc {
            let _ = writeln!(o, "  Threat intel: {} {}: {}", m.level.upper(), m.short, self.ioc_detail(x, 400));
        }
        if let Some((n, org)) = &x.asn {
            let _ = writeln!(o, "  Network: AS{n} {org}");
        }
        if x.cluster > 0 {
            let _ = writeln!(o, "  Cluster: C{} (see clusters.csv and RELATED IPS below)", x.cluster);
        }
        let mut based: Vec<(i8, String)> = x.findings.iter().filter(|f| f.level >= Level::Medium).map(|f| (f.level as i8, format!("{} ({})", self.rules[f.rule as usize].title, f.detail))).collect();
        based.extend(x.rules.iter().filter(|r| r.max >= 2).map(|r| (r.max, format!("{} ({}, {} answered 2xx)", self.rules[r.rule as usize].title, plural(r.hits as usize, "request"), r.success))));
        based.sort_by(|a, b| b.0.cmp(&a.0));
        if !based.is_empty() {
            o += "  Based on:\n";
            for (l, t) in based.iter().take(25) {
                let _ = writeln!(o, "    {:<9} {t}", lvname(*l));
            }
            if based.len() > 25 {
                let _ = writeln!(o, "    ... {} more under ALL FINDINGS BY RULE", based.len() - 25);
            }
        }
        let _ = writeln!(o, "\n  Activity   {} -> {} ({})", fmt_ts(x.first), fmt_ts(x.last), util::fmt_dur(x.last - x.first));
        let _ = writeln!(o, "  Requests   {}, of which {} flagged LOW or above; {}", x.n, x.flagged, plural(x.nurls as usize, "distinct URL"));
        let _ = writeln!(o, "  Peak       {} in one minute ({})", plural(x.peak.1 as usize, "request"), &fmt_ts(x.peak.0)[..16]);
        if !x.hosts.is_empty() {
            let _ = writeln!(o, "  Hosts      {}", x.hosts.iter().map(|(h, c)| format!("{} ({c})", self.s(*h))).collect::<Vec<_>>().join(", "));
        }
        let _ = writeln!(o, "  Methods    {}", x.methods.iter().map(|(m, c)| format!("{} x{c}", self.s(*m))).collect::<Vec<_>>().join(", "));
        let _ = writeln!(o, "  Answers    2xx x{} (+{} catch-all/soft 404), 3xx x{}, 4xx x{}, 5xx x{}{}", x.status[2], x.status[6], x.status[3], x.status[4], x.status[5], if x.status[0] + x.status[1] > 0 { format!(", other x{}", x.status[0] + x.status[1]) } else { String::new() });

        // key findings: distinct requests rated HIGH or CRITICAL
        sec(&mut o, "KEY FINDINGS (every critical and high request, most severe first)");
        struct K {
            lvl: u8,
            rules: Vec<(u8, u32)>,
            hits: u32,
            first: i64,
            last: i64,
            st: AHashMap<u16, u32>,
            notes: Vec<String>,
        }
        let mut kf: AHashMap<(Sym, Sym), K> = AHashMap::new();
        for &k in &idx {
            let k = k as usize;
            let e = &ev[k];
            let hs: Vec<(u32, u8)> = a.hits_of(self.hits, k).filter(|(_, l)| *l >= Level::High as u8).collect();
            if hs.is_empty() {
                continue;
            }
            let g = kf.entry((e.method, e.url)).or_insert(K { lvl: 0, rules: vec![], hits: 0, first: e.ts, last: e.ts, st: AHashMap::new(), notes: vec![] });
            g.hits += 1;
            g.last = e.ts;
            *g.st.entry(e.status).or_default() += 1;
            for (r, l) in hs {
                g.lvl = g.lvl.max(l);
                match g.rules.iter_mut().find(|x| x.1 == r) {
                    Some(x) => x.0 = x.0.max(l),
                    None => g.rules.push((l, r)),
                }
            }
            if let Some(n) = a.notes.get(&(k as u32)) {
                if g.notes.len() < 3 {
                    g.notes.push(n.clone());
                }
            }
        }
        let mut kv: Vec<_> = kf.into_iter().collect();
        kv.sort_by(|a, b| b.1.lvl.cmp(&a.1.lvl).then(a.1.first.cmp(&b.1.first)).then_with(|| self.s(a.0 .0).cmp(self.s(b.0 .0))).then_with(|| self.s(a.0 .1).cmp(self.s(b.0 .1))));
        if kv.is_empty() && !x.findings.iter().any(|f| f.level >= Level::High) {
            o += "  None.\n";
        }
        let mut shown = 0;
        for lv in [Level::Critical, Level::High] {
        for f in x.findings.iter().filter(|f| f.level == lv) {
            let _ = writeln!(o, "  [{}] {} (whole IP) [{}]\n      {}; {} -> {}", f.level.upper(), self.rules[f.rule as usize].title, self.rules[f.rule as usize].id, f.detail, fmt_ts(f.first), fmt_ts(f.last));
        }
        for ((m, u), g) in kv.iter().filter(|(_, g)| g.lvl == lv as u8) {
            shown += 1;
            if shown > 200 {
                break;
            }
            let _ = writeln!(o, "  [{}] {} {}", Level::from_u8(g.lvl).upper(), self.s(*m), printable(self.s(*u)));
            let mut rs = g.rules.clone();
            rs.sort_by(|a, b| b.0.cmp(&a.0));
            for (l, r) in rs {
                let ru = &self.rules[r as usize];
                let _ = writeln!(o, "      {:<9} {} [{}]", Level::from_u8(l).upper(), ru.title, ru.id);
            }
            let mut st: Vec<_> = g.st.iter().collect();
            st.sort();
            let _ = writeln!(o, "      {}; {}; {} -> {}{}", st.iter().map(|(s, c)| format!("{s} x{c}")).collect::<Vec<_>>().join(", "), plural(g.hits as usize, "request"), fmt_ts(g.first), fmt_ts(g.last), if g.notes.is_empty() { String::new() } else { format!("; {}", g.notes.join("; ")) });
        }
        }
        if kv.len() > 200 {
            let _ = writeln!(o, "  ... {} more distinct requests; see timeline.csv", kv.len() - 200);
        }

        // phases
        sec(&mut o, "ATTACK PHASES (requests whose label is LOW or above)");
        let mut ph: AHashMap<&str, (u32, i64, i64, i8)> = AHashMap::new();
        let mut hours: std::collections::BTreeMap<i64, (u32, u32, i8, AHashMap<&str, u32>)> = Default::default();
        for &k in &idx {
            let k = k as usize;
            let e = &ev[k];
            let h = hours.entry(e.ts.div_euclid(3600)).or_default();
            h.0 += 1;
            if a.level[k] >= 1 {
                let cat = self.rules[a.label[k] as usize].category.as_str();
                let p = ph.entry(cat).or_insert((0, e.ts, e.ts, -1));
                p.0 += 1;
                p.2 = e.ts;
                p.3 = p.3.max(a.level[k]);
                h.1 += 1;
                h.2 = h.2.max(a.level[k]);
                *h.3.entry(cat).or_default() += 1;
            }
        }
        if ph.is_empty() {
            o += "  None.\n";
        }
        for c in CATEGORIES {
            if let Some((n, f, l, lv)) = ph.get(c) {
                let _ = writeln!(o, "  {:<30} {:>8}  worst {:<8} {} -> {}", category_title(c), n, lvname(*lv), fmt_ts(*f), fmt_ts(*l));
            }
        }

        sec(&mut o, "ACTIVITY BY HOUR (UTC)");
        let _ = writeln!(o, "  {:<16} {:>8} {:>8}  {:<9} phases", "hour", "requests", "flagged", "worst");
        let hl: Vec<_> = hours.iter().collect();
        for (h, (n, fl, lv, cats)) in hl.iter().take(500) {
            let mut c: Vec<_> = cats.iter().collect();
            c.sort_by(|a, b| category_rank(a.0).cmp(&category_rank(b.0)));
            let _ = writeln!(o, "  {:<16} {:>8} {:>8}  {:<9} {}", util::fmt_hour(**h * 3600), n, fl, lvname(*lv), c.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", "));
        }
        if hl.len() > 500 {
            let _ = writeln!(o, "  ... {} more hours", hl.len() - 500);
        }

        sec(&mut o, "ACCOUNTS (user names on 2xx/3xx answers)");
        if x.accounts.is_empty() {
            o += "  None logged.\n";
        }
        for u in &x.accounts {
            let _ = writeln!(o, "  {}", printable(self.s(*u)));
        }
        if !x.failed_users.is_empty() {
            let _ = writeln!(o, "  User names seen only on failed logons: {}", x.failed_users.iter().take(100).map(|u| printable(self.s(*u))).collect::<Vec<_>>().join(", "));
        }
        let _ = writeln!(o, "  Failed logons: {}", x.fails);

        // data sent
        sec(&mut o, "DATA SENT TO THIS IP (response bytes)");
        let logged = idx.iter().any(|k| ev[*k as usize].bytes >= 0);
        if !logged {
            o += "  Response size is not logged, so the amount of data cannot be measured.\n  IIS: turn on sc-bytes; Apache and Nginx log it by default (%b / $body_bytes_sent).\n";
        } else {
            let mut cls: AHashMap<&str, (i64, u32)> = AHashMap::new();
            let mut pd: AHashMap<u32, (i64, u32)> = AHashMap::new();
            let mut dd: AHashMap<String, (i64, u32)> = AHashMap::new();
            let mut big: Vec<(i64, u16, i64, String)> = vec![];
            let mut softsz: AHashMap<i64, (u32, AHashSet<u32>)> = AHashMap::new();
            for &k in &idx {
                let k = k as usize;
                let e = &ev[k];
                if e.bytes < 0 {
                    continue;
                }
                let c = if a.soft[k] { "2xx catch-all" } else { ["other", "1xx", "2xx", "3xx", "4xx", "5xx"][if (100..600).contains(&e.status) { (e.status / 100) as usize } else { 0 }] };
                let x = cls.entry(c).or_default();
                x.0 += e.bytes;
                x.1 += 1;
                if a.soft[k] {
                    let s = softsz.entry(e.bytes).or_default();
                    s.0 += 1;
                    s.1.insert(a.path_of[k]);
                } else if (200..300).contains(&e.status) {
                    let p = a.path_of[k];
                    let x = pd.entry(p).or_default();
                    x.0 += e.bytes;
                    x.1 += 1;
                    let path = &a.paths[p as usize].path;
                    let dir = &path[..path.rfind('/').map(|i| i + 1).unwrap_or(path.len())];
                    let x = dd.entry(dir.to_string()).or_default();
                    x.0 += e.bytes;
                    x.1 += 1;
                    if e.bytes >= 1_000_000 {
                        big.push((e.bytes, e.status, e.ts, format!("{} {}", self.s(e.method), printable(self.s(e.url)))));
                    }
                }
            }
            let tb: i64 = cls.values().map(|x| x.0).sum();
            let tn: u32 = cls.values().map(|x| x.1).sum();
            let _ = writeln!(o, "  {:<16} {:>12}  {}", "All answers", human_bytes(tb), plural(tn as usize, "answer"));
            let mut cv: Vec<_> = cls.iter().collect();
            cv.sort();
            for (c, (b, n)) in cv {
                let _ = writeln!(o, "    {:<14} {:>12}  {}, average {}", c, human_bytes(*b), plural(*n as usize, "answer"), human_bytes(b / (*n).max(1) as i64));
            }
            if !softsz.is_empty() {
                o += "\n  Same page answered to many different URLs (catch-all page or soft 404): treated as \"not found\"\n  and marked SOFT-404 in the Response column:\n";
                let mut sv: Vec<_> = softsz.iter().collect();
                sv.sort_by(|a, b| (b.1 .0 as i64 * b.0).cmp(&(a.1 .0 as i64 * a.0)).then(a.0.cmp(b.0)));
                for (b, (n, ps)) in sv.iter().take(10) {
                    // path numbers follow the sorted paths: the lowest are the first by name
                    let mut ids: Vec<u32> = ps.iter().copied().collect();
                    ids.sort_unstable();
                    let eg: Vec<&str> = ids.iter().take(3).map(|p| a.paths[*p as usize].path.as_str()).collect();
                    let _ = writeln!(o, "    {b} bytes x {n} for {} different paths, e.g. {}", ps.len(), eg.join(", "));
                }
            }
            let _ = writeln!(o, "\n  Real data (2xx minus catch-all pages): {} in {}", human_bytes(x.data_bytes), plural(x.data_n as usize, "answer"));
            let mut dl: Vec<_> = dd.iter().filter(|(_, v)| v.0 >= 1_000_000).collect();
            dl.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
            let _ = writeln!(o, "\n  Folders that sent 1 MB or more:{}", if dl.is_empty() { " none" } else { "" });
            for (d, (b, n)) in dl.iter().take(30) {
                let _ = writeln!(o, "    {:>12}  {:<14} {}", human_bytes(*b), plural(*n as usize, "answer"), d);
            }
            let mut pl: Vec<_> = pd.iter().filter(|(_, v)| v.0 >= 1_000_000).collect();
            pl.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
            let _ = writeln!(o, "\n  Files and pages that sent 1 MB or more:{}", if pl.is_empty() { " none" } else { "" });
            for (p, (b, n)) in pl.iter().take(30) {
                let _ = writeln!(o, "    {:>12}  {:<14} {}", human_bytes(*b), plural(*n as usize, "answer"), a.paths[**p as usize].path);
            }
            big.sort_by(|a, b| b.0.cmp(&a.0));
            let _ = writeln!(o, "\n  Single answers of 1 MB or more:{}", if big.is_empty() { " none" } else { "" });
            for (b, st, t, r) in big.iter().take(30) {
                let _ = writeln!(o, "    {:>12}  {st}  {}  {r}", human_bytes(*b), fmt_ts(*t));
            }
        }

        sec(&mut o, "USER AGENTS");
        for (ua, n) in &x.uas {
            let s = self.s(*ua);
            let tag = {
                let l = s.to_ascii_lowercase();
                if l.contains("${") || l.contains("<script") || l.contains("union select") || l.contains("../") {
                    "   [payload]"
                } else {
                    ""
                }
            };
            let others = a.ua_ips.get(&(sym_idx(*ua) as u32)).map(|x| x.0).unwrap_or(0);
            let _ = writeln!(o, "  {n:>7}  {}{tag}   ({} IP{})", printable(s), others, if others == 1 { "" } else { "s" });
        }
        if x.nua as usize > x.uas.len() {
            let _ = writeln!(o, "  ... {} more", x.nua as usize - x.uas.len());
        }

        // scripts this IP ran and who else did
        sec(&mut o, "SCRIPTS THIS IP RAN (2xx) AND WHO ELSE DID");
        let mut sc: AHashMap<u32, (u32, AHashMap<Sym, u32>, i64, i64)> = AHashMap::new();
        for &k in &idx {
            let k = k as usize;
            let e = &ev[k];
            if (200..300).contains(&e.status) && !a.soft[k] {
                let p = a.path_of[k];
                if a.script_ips.contains_key(&p) {
                    let s = sc.entry(p).or_insert((0, AHashMap::new(), e.ts, e.ts));
                    s.0 += 1;
                    *s.1.entry(e.method).or_default() += 1;
                    s.3 = e.ts;
                }
            }
        }
        let mut sv: Vec<_> = sc.into_iter().collect();
        sv.sort_by_key(|(p, s)| (a.script_ips[p].0, std::cmp::Reverse(s.0), *p));
        if sv.is_empty() {
            o += "  None.\n";
        }
        for (p, (n, m, f, l)) in sv.iter().take(60) {
            let (cnt, list) = &a.script_ips[p];
            let mut ms: Vec<(&str, u32)> = m.iter().map(|(k, v)| (self.s(*k), *v)).collect();
            ms.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(y.0)));
            let _ = writeln!(o, "  {}\n      this IP: {} ({}); {} -> {}", a.paths[*p as usize].path, plural(*n as usize, "request"), ms.iter().map(|(k, v)| format!("{k} x{v}")).collect::<Vec<_>>().join(", "), fmt_ts(*f), fmt_ts(*l));
            if *cnt <= 1 {
                o += "      other IPs: none <- no one else got a 2xx answer from it\n";
            } else {
                let others: Vec<String> = list.iter().filter(|g| **g as usize != i).map(|g| format!("{} ({})", self.ip_name(*g as usize), lvname(a.ips[*g as usize].level))).collect();
                let _ = writeln!(o, "      other IPs: {}{}", cnt - 1, if others.is_empty() { String::new() } else { format!(": {}{}", others.join(", "), if *cnt as usize > list.len() { ", ..." } else { "" }) });
            }
        }

        // indicators
        sec(&mut o, "INDICATORS");
        let _ = writeln!(o, "  Attacker IP              {ipn}");
        for r in &x.rules {
            let ru = &self.rules[r.rule as usize];
            if ru.client_only && r.max >= 2 && ru.category != "ioc" {
                let mut uas: Vec<&str> = idx.iter().filter(|k| self.hits.of(**k as usize).contains(&r.rule)).map(|k| self.s(ev[*k as usize].ua)).collect();
                uas.sort();
                uas.dedup();
                for u in uas.iter().take(5) {
                    let _ = writeln!(o, "  User agent ({:<14}) {}", ru.id, printable(u));
                }
            }
        }
        for p in &x.only_scripts {
            let _ = writeln!(o, "  Script only it used      {}", a.paths[*p as usize].path);
        }
        for u in &x.accounts {
            let _ = writeln!(o, "  Account used             {}", printable(self.s(*u)));
        }
        let hosts = payload_hosts(self, &idx);
        for (h, n) in hosts.iter().take(30) {
            let _ = writeln!(o, "  Host in payloads         {h} ({n})");
        }

        // related IPs
        sec(&mut o, "RELATED IPS (other IPs that share something with this one)");
        o += "  Score: +3 per identical MEDIUM+ request (up to 3), +3 same attacker-only script,\n  +2 same rare user agent, +1 same /24 (/64).\n\n";
        let mut score: AHashMap<u32, (i32, Vec<&str>)> = AHashMap::new();
        let mut urls_seen: AHashSet<Sym> = AHashSet::new();
        let mut req_links: AHashMap<u32, u32> = AHashMap::new();
        for &k in &idx {
            let e = &ev[k as usize];
            if a.level[k as usize] >= 2 && urls_seen.insert(e.url) {
                if let Some(l) = a.flagged_url_ips.get(&(sym_idx(e.url) as u32)) {
                    for g in l {
                        if *g as usize != i {
                            let c = req_links.entry(*g).or_default();
                            *c += 1;
                            if *c <= 3 {
                                let s = score.entry(*g).or_default();
                                s.0 += 3;
                                if *c == 1 {
                                    s.1.push("identical attack request");
                                }
                            }
                        }
                    }
                }
            }
        }
        for (ua, _) in &x.uas {
            if let Some((cnt, l)) = a.ua_ips.get(&(sym_idx(*ua) as u32)) {
                if *cnt >= 2 && (*cnt as usize) <= 10 && self.s(*ua) != "-" {
                    for g in l {
                        if *g as usize != i {
                            let s = score.entry(*g).or_default();
                            s.0 += 2;
                            s.1.push("same rare user agent");
                        }
                    }
                }
            }
        }
        for (p, _) in &sv {
            if let Some((cnt, l)) = a.script_ips.get(p) {
                if *cnt >= 2 && *cnt <= 3 && x.only_scripts.is_empty() {
                    for g in l {
                        if *g as usize != i {
                            let s = score.entry(*g).or_default();
                            s.0 += 3;
                            s.1.push("same rare script");
                        }
                    }
                }
            }
        }
        if let Some(ad) = x.addr {
            let h = crate::net::neighborhood(ad);
            for (g, y) in a.ips.iter().enumerate() {
                if g != i && y.addr.map(|b| h.contains(b)).unwrap_or(false) {
                    let s = score.entry(g as u32).or_default();
                    s.0 += 1;
                    s.1.push("same network");
                }
            }
        }
        let mut rel: Vec<_> = score.into_iter().filter(|(_, s)| s.0 >= 2).collect();
        rel.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(&b.0)));
        if rel.is_empty() {
            o += "  No IP shares more than its network with this one.\n";
        }
        for (g, (s, why)) in rel.iter().take(40) {
            let mut w = why.clone();
            w.dedup();
            let y = &a.ips[*g as usize];
            let _ = writeln!(o, "  {:<39} {:>3}  {:<8} {}", self.ip_name(*g as usize), s, lvname(y.level), w.join("; "));
        }

        // all findings by rule
        sec(&mut o, "ALL FINDINGS BY RULE (distinct requests)");
        let mut per: AHashMap<u32, AHashMap<(Sym, Sym), (u32, u8, i64, AHashMap<u16, u32>)>> = AHashMap::new();
        for &k in &idx {
            let ku = k as usize;
            let e = &ev[ku];
            for (r, l) in a.hits_of(self.hits, ku) {
                let key = if self.rules[r as usize].client_only { (e.ua, e.ua) } else { (e.method, e.url) };
                let x = per.entry(r).or_default().entry(key).or_insert((0, 0, e.ts, AHashMap::new()));
                x.0 += 1;
                x.1 = x.1.max(l);
                *x.3.entry(e.status).or_default() += 1;
            }
        }
        for f in &x.findings {
            let ru = &self.rules[f.rule as usize];
            let _ = writeln!(o, "\n  [{}] {} [{}]\n    {}; {} -> {}", f.level.upper(), ru.title, ru.id, f.detail, fmt_ts(f.first), fmt_ts(f.last));
        }
        for r in &x.rules {
            let ru = &self.rules[r.rule as usize];
            let _ = writeln!(o, "\n  [{}] {} [{} / {}]{}\n  {}; {} answered 2xx; {} -> {}", lvname(r.max), ru.title, ru.id, ru.ruleset, if ru.attack.is_empty() { String::new() } else { format!("   (ATT&CK {})", ru.attack.join(" ")) }, plural(r.hits as usize, "request"), r.success, fmt_ts(r.first), fmt_ts(r.last));
            if let Some(m) = per.get(&r.rule) {
                let mut v: Vec<_> = m.iter().collect();
                v.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(a.1 .2.cmp(&b.1 .2)).then_with(|| self.s(a.0 .1).cmp(self.s(b.0 .1))).then_with(|| self.s(a.0 .0).cmp(self.s(b.0 .0))));
                for ((mm, u), (n, l, f, st)) in v.iter().take(40) {
                    let mut s: Vec<_> = st.iter().collect();
                    s.sort();
                    let what = if self.rules[r.rule as usize].client_only { format!("UA {}", printable(self.s(*u))) } else { format!("{} {}", self.s(*mm), printable(self.s(*u))) };
                    let _ = writeln!(o, "    {:<8} {:>6}x  {}  {}   [{}]", Level::from_u8(*l).upper(), n, fmt_ts(*f), what, s.iter().map(|(a, b)| format!("{a} x{b}")).collect::<Vec<_>>().join(", "));
                }
                if v.len() > 40 {
                    let _ = writeln!(o, "    ... {} more distinct requests (timeline.csv)", v.len() - 40);
                }
            }
        }

        sec(&mut o, "NEXT STEPS");
        let steps = next_steps(self, x);
        for (k, s) in steps.iter().enumerate() {
            let _ = writeln!(o, "  {:>2}. {}", k + 1, wrap(s, 74, "      "));
        }
        o += NOTES;
        std::fs::write(dir.join("report.txt"), o)?;
        Ok(dir)
    }
}

/// What a rules-only scan counted over every request it read (it keeps only the matches).
pub struct ReadCounts<'a> {
    pub requests: u64,
    pub kept: usize,
    pub ips: usize,
    pub first: i64,
    pub last: i64,
    pub answers: &'a AHashMap<u16, u64>,
    pub timeline_rows: usize,
}

/// summary.txt of a rules-only scan: what was read, the rules that matched, the IPs with the
/// worst matches, the catch-all pages and the answers.
pub fn write_rules_only_summary(o: &Out, path: &Path, head: &str, ranked: &[usize], st: &[RuleStat], c: &ReadCounts) -> Result<()> {
    let a = o.a;
    let mut s = String::new();
    let sec = |s: &mut String, t: &str| {
        let _ = write!(s, "\n{t}\n{}\n", "-".repeat(t.len()));
    };
    let _ = writeln!(s, "IRTEX WEB LOG RULE MATCHES (rules only)\n{}", "=".repeat(78));
    s += head;
    let _ = writeln!(s, "Mode       rules only: every request checked against the rules and keywords as it was read;");
    let _ = writeln!(s, "           no behaviour checks, IP table, IP reports or stacking (run a full scan for those)");
    sec(&mut s, "OVERVIEW");
    let span = if c.requests > 0 { format!("  ({} -> {}, {})", fmt_ts(c.first), fmt_ts(c.last), util::fmt_dur(c.last - c.first)) } else { String::new() };
    let _ = writeln!(s, "  Requests     {}{span}", c.requests);
    let _ = writeln!(s, "  Kept         {} (a rule or keyword matched, or from an IOC IP or an IP asked for)", c.kept);
    let _ = writeln!(s, "  Client IPs   {} ({} with a match)", c.ips, a.ips.iter().filter(|x| !x.rules.is_empty() || !x.findings.is_empty()).count());
    let lc = |l: i8| a.level.par_iter().filter(|x| **x == l).count();
    let _ = writeln!(s, "  By level     CRITICAL {}  HIGH {}  MEDIUM {}  LOW {}  INFO {}  (request labels)", lc(4), lc(3), lc(2), lc(1), lc(0));
    let _ = writeln!(s, "  Timeline     {} rows in timeline.csv", c.timeline_rows);
    let mut rs: Vec<(&u16, &u64)> = c.answers.iter().collect();
    rs.sort();
    let _ = writeln!(s, "  Answers      {}", rs.iter().map(|(k, v)| format!("{} x{}", if **k == 0 { "-".to_string() } else { k.to_string() }, v)).collect::<Vec<_>>().join(", "));
    let iocs = |k: &str| a.ips.iter().filter(|x| x.ioc.as_ref().map(|m| m.kind == k).unwrap_or(false)).count();
    let _ = writeln!(s, "  Threat intel {} IOC entries loaded; IPs in the timeline that matched: exact {}, in IOC range {}, same /24 {}, same ASN {}", o.iocs.len(), iocs("EXACT"), iocs("RANGE"), iocs("NEIGHBOR"), iocs("ASN"));

    sec(&mut s, "RULES THAT MATCHED (all of them in detections_by_rule.csv)");
    if st.is_empty() {
        s += "  No rule matched.\n";
    } else {
        let _ = writeln!(s, "  {:<8} {:>9} {:>6} {:>8}  {:<28} title", "level", "requests", "IPs", "success", "rule");
    }
    for r in st.iter().take(40) {
        let rule = &o.rules[r.rule as usize];
        let n: u64 = r.resp.iter().sum();
        let _ = writeln!(s, "  {:<8} {:>9} {:>6} {:>8}  {:<28} {}", lvname(r.max), n, r.ips.len(), r.resp[0], rule.id, rule.title);
    }
    if st.len() > 40 {
        let _ = writeln!(s, "  ... and {} more rules", st.len() - 40);
    }

    sec(&mut s, "IPS WITH THE WORST MATCHES");
    let worst: Vec<usize> = ranked.iter().copied().filter(|i| a.ips[*i].level >= Level::Medium as i8).take(30).collect();
    if worst.is_empty() {
        s += "  No IP with a match rated MEDIUM or more.\n";
    } else {
        let _ = writeln!(s, "  {:<4} {:<39} {:<8} {:>9} {:>8}  {:<19}  main rules", "#", "IP", "level", "requests", "matched", "last seen");
    }
    for (k, i) in worst.iter().enumerate() {
        let x = &a.ips[*i];
        let mut main: Vec<(i8, &str)> = x.findings.iter().map(|f| (f.level as i8, o.rules[f.rule as usize].id.as_str())).collect();
        main.extend(x.rules.iter().filter(|r| r.max >= 2).map(|r| (r.max, o.rules[r.rule as usize].id.as_str())));
        main.sort_by(|a, b| b.0.cmp(&a.0));
        let mut seen = AHashSet::new();
        main.retain(|x| seen.insert(x.1));
        let m: Vec<&str> = main.iter().take(5).map(|x| x.1).collect();
        let _ = writeln!(s, "  {:<4} {:<39} {:<8} {:>9} {:>8}  {:<19}  {}{}", k + 1, o.ip_name(*i), lvname(x.level), x.n, x.flagged, fmt_ts(x.last), if x.ioc.as_ref().map(|m| m.level >= Level::Medium).unwrap_or(false) { "[IOC] " } else { "" }, m.join(", "));
    }

    sec(&mut s, "CATCH-ALL PAGES (2xx answers that are the site's soft 404 page)");
    if a.softpages.is_empty() {
        s += "  None found.\n";
    }
    for p in a.softpages.iter().take(10) {
        let h = o.s(p.host);
        let _ = writeln!(s, "  {:<40} {} bytes{}  {} answers", if h == "-" { "(no host in the log)" } else { h }, p.bytes, if p.echo { " + URL length" } else { "" }, p.answers);
    }

    sec(&mut s, "NEXT STEPS");
    s += "  1. timeline.csv: every match in time order (it opens in a spreadsheet).\n";
    s += "  2. detections_by_rule.csv: each rule with its requests, IPs and how the server answered.\n";
    s += "  3. For the behaviour checks, IP reports and stacking lists, scan again without --rules-only\n";
    s += "     (on a big case, the IPs or days that matter: --ip, --from, --to).\n";
    std::fs::write(path, s)?;
    Ok(())
}

pub struct RuleStat {
    pub rule: u32,
    pub resp: [u64; 8],
    pub ips: Vec<(u32, u32, i8)>,
    pub max: i8,
    pub first: i64,
    pub last: i64,
    pub findings: u32,
}

/// Out-of-band hosts in flagged requests (callback domains, payload hosts).
fn payload_hosts(o: &Out, idx: &[u32]) -> Vec<(String, u32)> {
    static RX: std::sync::OnceLock<[regex::Regex; 2]> = std::sync::OnceLock::new();
    let rx = RX.get_or_init(|| {
        [
            regex::Regex::new(r"(?:https?|ldaps?|rmi|dns|iiop|gopher|dict|ftp|tftp|jar|smb)://([a-z0-9][a-z0-9.\-]*[a-z0-9])").unwrap(),
            regex::Regex::new(r"\b([a-z0-9][a-z0-9.\-]*\.(?:oast\.(?:fun|me|online|live|site|pro|today)|oastify\.com|burpcollaborator\.net|interact\.sh|dnslog\.cn|ceye\.io|requestbin\.net|pipedream\.net|webhook\.site|ngrok\.io|ngrok-free\.app|trycloudflare\.com))\b").unwrap(),
        ]
    });
    let mut m: AHashMap<String, u32> = AHashMap::new();
    let mut seen: AHashSet<Sym> = AHashSet::new();
    for &k in idx {
        let k = k as usize;
        if o.a.level[k] < 1 {
            continue;
        }
        let e = &o.events[k];
        if !seen.insert(e.url) {
            continue;
        }
        let u = util::url_decode_full(o.strings.get(e.url)).to_ascii_lowercase();
        let host = o.strings.get(e.host).to_ascii_lowercase();
        for r in rx.iter() {
            for c in r.captures_iter(&u) {
                let h = c[1].to_string();
                if h == host || h == "localhost" || h.starts_with("127.") || h.starts_with("10.") || h.starts_with("192.168.") || h == "www.w3.org" || h == "schemas.xmlsoap.org" {
                    continue;
                }
                *m.entry(h).or_default() += 1;
            }
        }
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

fn has(o: &Out, x: &IpInfo, id: &str, min: i8) -> bool {
    x.rules.iter().any(|r| o.rules[r.rule as usize].id == id && r.max >= min) || x.findings.iter().any(|f| o.rules[f.rule as usize].id == id && f.level as i8 >= min)
}

fn has_cat(o: &Out, x: &IpInfo, cat: &str, min: i8, success: bool) -> bool {
    x.rules.iter().any(|r| o.rules[r.rule as usize].category == cat && r.max >= min && (!success || r.success > 0))
}

fn next_steps(o: &Out, x: &IpInfo) -> Vec<String> {
    let mut v = vec!["Preserve the evidence first: copy the original log files somewhere safe and record their SHA-256 hashes before log rotation deletes them.".to_string()];
    if x.ioc.as_ref().map(|m| m.level >= Level::High).unwrap_or(false) {
        v.push("The IP matches threat intelligence (see ASSESSMENT): treat the whole activity as hostile, block the IP and its range at the edge, and hunt for it in firewall, VPN, sign-in (Entra ID, Okta) and cloud logs.".into());
    }
    if has_cat(o, x, "webshell", 3, true) || !x.only_scripts.is_empty() {
        v.push("Look on the server for every script under INDICATORS and SCRIPTS THIS IP RAN that no one else used: note its created and modified times, hash it and keep a copy before removing it; check who else requested it.".into());
    }
    if has_cat(o, x, "exfil", 2, true) || has_cat(o, x, "collection", 2, true) || x.findings.iter().any(|f| matches!(o.rules[f.rule as usize].category.as_str(), "exfil" | "collection")) {
        v.push("Data left the server: go through DATA SENT TO THIS IP and the exfil/collection findings, list what was read (records, files, repositories, exports) and decide whether it is confidential or personal data that must be reported.".into());
    }
    if has(o, x, "SQLI-TIME", 0) || has_cat(o, x, "exploit", 3, false) {
        v.push("Review the endpoints where injection payloads got 2xx/5xx answers or delays: check the application code and database logs, and assume the data behind them may have been read.".into());
    }
    if has(o, x, "ACCOUNT-ABUSE", 0) || has(o, x, "LOGIN-AFTER-FAIL", 0) || has(o, x, "ATTACKER-SIGNUP", 0) {
        v.push("Treat the accounts under ACCOUNTS as compromised (or attacker-created): reset passwords, end sessions, check MFA methods and what each account did in the application's own audit log.".into());
    }
    if has(o, x, "AUTH-FAIL", 0) || has(o, x, "SPRAY-RHYTHM", 0) {
        v.push("Check the targeted accounts for lockouts and successful logons around these times, and consider turning off legacy authentication endpoints that allow password guessing.".into());
    }
    if has_cat(o, x, "creds", 2, true) || x.rules.iter().any(|r| r.success > 0 && matches!(o.rules[r.rule as usize].id.as_str(), "SENSITIVE-FILE" | "BACKUP-FILE" | "CLOUD-CREDS-FILE" | "GIT-OBJECT" | "HEAPDUMP-ENV" | "DEBUG-ENDPOINT")) {
        v.push("Assume config, backup, key and repository files answered 2xx are exposed: rotate the secrets they contain (connection strings, API keys, cloud keys, machine keys, certificates).".into());
    }
    if x.rules.iter().any(|r| o.rules[r.rule as usize].kev.is_some() && r.max >= 2) {
        v.push("Exploits for CISA KEV vulnerabilities were sent: confirm whether the named products run here and are patched; a 2xx answer means the exploited path exists. Look for the files and accounts those exploits create.".into());
    }
    if x.findings.iter().any(|f| matches!(o.rules[f.rule as usize].category.as_str(), "agentic")) || has_cat(o, x, "agentic", 2, false) {
        v.push("Treat this as an adaptive, automated attacker (an AI agent framework): expect it to come back from new IPs and user agents within minutes, so block on behaviour (WAF rate limits, payload rules) as well as on the IP, and hunt from the first contact time in sign-in, cloud and EDR logs.".into());
    }
    if x.cluster > 0 {
        v.push(format!("Investigate this IP together with the other members of cluster C{} (clusters.csv) and the IPs under RELATED IPS: filter timeline.csv on them.", x.cluster));
    }
    v.push("Line these times up with WAF, firewall, EDR and Windows/Linux event logs, and block the IP if it is still active.".into());
    v
}

fn wrap(s: &str, width: usize, indent: &str) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for w in s.split(' ') {
        if !line.is_empty() && line.len() + w.len() + 1 > width {
            out += &line;
            out += "\n";
            out += indent;
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line += w;
    }
    out + &line
}

pub const NOTES: &str = "
NOTES
-----
  - Web server logs hold the request line and status, not request bodies or responses. A flagged
    request shows what was attempted; the answer shows how the server reacted, not whether the
    attack worked. Confirm on the host.
  - Severity follows the answer: probes answered 404, 403 or with the site's catch-all page
    (SOFT-404) are LOW, the same request answered 2xx keeps its level, and KEV exploits used by
    ransomware that got a real answer go one level up.
  - SOFT-404: a 2xx answer of exactly the same size for 20+ different paths in 5+ top folders is the
    site's default/catch-all page, not a success. Data volumes leave these answers out.
  - Rules are heuristics: expect some false positives (unusual but legitimate parameters) and misses
    (attacks in POST bodies and headers that are not logged).
";

/// `sections` (title, text) go after the top IPs: the watched IPs, affected endpoints, activity and
/// key events.
#[allow(clippy::too_many_arguments)]
pub fn write_summary(o: &Out, path: &Path, head: &str, ranked: &[usize], top: &[(usize, PathBuf)], st: &[RuleStat], resp: &AHashMap<u16, (u64, i64, u64, u64)>, clusters: &[Vec<usize>], sections: &[(String, String)]) -> Result<()> {
    let a = o.a;
    let mut s = String::new();
    let sec = |s: &mut String, t: &str| {
        let _ = write!(s, "\n{t}\n{}\n", "-".repeat(t.len()));
    };
    let _ = writeln!(s, "IRTEX WEB LOG TRIAGE SUMMARY\n{}", "=".repeat(78));
    s += head;
    sec(&mut s, "OVERVIEW");
    let ev = o.events;
    let first = ev.iter().map(|e| e.ts).min().unwrap_or(0);
    let last = ev.iter().map(|e| e.ts).max().unwrap_or(0);
    let lc = |l: i8| a.level.par_iter().filter(|x| **x == l).count();
    let _ = writeln!(s, "  Requests     {}  ({} -> {}, {})", ev.len(), fmt_ts(first), fmt_ts(last), util::fmt_dur(last - first));
    let _ = writeln!(s, "  Client IPs   {}", a.ips.len());
    let _ = writeln!(s, "  By level     CRITICAL {}  HIGH {}  MEDIUM {}  LOW {}  INFO {}  (request labels)", lc(4), lc(3), lc(2), lc(1), lc(0));
    let ic = |l: i8| a.ips.iter().filter(|x| x.level == l).count();
    let _ = writeln!(s, "  IPs by level CRITICAL {}  HIGH {}  MEDIUM {}  LOW {}", ic(4), ic(3), ic(2), ic(1));
    let mut rs: Vec<_> = resp.iter().collect();
    rs.sort();
    let tot2: u64 = rs.iter().filter(|(k, _)| (200..300).contains(*k)).map(|(_, v)| v.0).sum();
    let soft: u64 = rs.iter().map(|(_, v)| v.3).sum();
    let _ = writeln!(s, "  Answers      {}", rs.iter().map(|(k, v)| format!("{} x{}", if **k == 0 { "-".to_string() } else { k.to_string() }, v.0)).collect::<Vec<_>>().join(", "));
    let _ = writeln!(s, "  Soft 404     {soft} of {tot2} 2xx answers were the site's catch-all page ({} page sizes, default_pages.csv)", a.softpages.len());
    let iocs = |k: &str| a.ips.iter().filter(|x| x.ioc.as_ref().map(|m| m.kind == k).unwrap_or(false)).count();
    let _ = writeln!(s, "  Threat intel {} IOC entries loaded; IPs matched: exact {}, in IOC range {}, same /24 {}, same ASN {}", o.iocs.len(), iocs("EXACT"), iocs("RANGE"), iocs("NEIGHBOR"), iocs("ASN"));

    sec(&mut s, "TOP IPS (worst first; reports under ips/)");
    let _ = writeln!(s, "  {:<4} {:<39} {:<8} {:>8} {:>8} {:>8} {:>10}  {}", "#", "IP", "level", "score", "requests", "flagged", "data", "main findings");
    for (k, i) in ranked.iter().take(o.a.ips.len().min(40)).enumerate() {
        let x = &a.ips[*i];
        if x.level < 2 {
            let low = a.ips.iter().filter(|x| x.level == 1).count();
            let _ = writeln!(s, "  ... and {low} IPs rated LOW (ip_summary.csv)");
            break;
        }
        let mut main: Vec<(i8, &str)> = x.findings.iter().map(|f| (f.level as i8, o.rules[f.rule as usize].id.as_str())).collect();
        main.extend(x.rules.iter().filter(|r| r.max >= 2).map(|r| (r.max, o.rules[r.rule as usize].id.as_str())));
        main.sort_by(|a, b| b.0.cmp(&a.0));
        let mut seen = AHashSet::new();
        main.retain(|x| seen.insert(x.1));
        let m: Vec<&str> = main.iter().take(5).map(|x| x.1).collect();
        let _ = writeln!(s, "  {:<4} {:<39} {:<8} {:>8} {:>8} {:>8} {:>10}  {}{}", k + 1, o.ip_name(*i), lvname(x.level), x.score as i64, x.n, x.flagged, human_bytes(x.data_bytes), if x.ioc.as_ref().map(|m| m.level >= Level::Medium).unwrap_or(false) { "[IOC] " } else { "" }, m.join(", "));
    }

    for (t, body) in sections {
        sec(&mut s, t);
        s += body;
    }

    sec(&mut s, "DATA EXFILTRATION");
    let mut ex: Vec<(&IpInfo, usize)> = a.ips.iter().enumerate().filter(|(_, x)| x.findings.iter().any(|f| matches!(o.rules[f.rule as usize].category.as_str(), "exfil" | "collection")) || has_cat(o, x, "exfil", 2, true) || has_cat(o, x, "collection", 2, true)).map(|(i, x)| (x, i)).collect();
    ex.sort_by(|a, b| b.0.level.cmp(&a.0.level).then(b.0.data_bytes.cmp(&a.0.data_bytes)));
    if ex.is_empty() {
        s += "  No exfiltration or bulk collection found.\n";
    }
    for (x, i) in ex.iter().take(25) {
        let mut what: Vec<String> = x.findings.iter().filter(|f| matches!(o.rules[f.rule as usize].category.as_str(), "exfil" | "collection")).map(|f| format!("{} ({})", o.rules[f.rule as usize].id, f.detail)).collect();
        what.extend(x.rules.iter().filter(|r| matches!(o.rules[r.rule as usize].category.as_str(), "exfil" | "collection") && r.success > 0 && r.max >= 2).map(|r| format!("{} x{} 2xx", o.rules[r.rule as usize].id, r.success)));
        let _ = writeln!(s, "  {:<39} {:<8} {:>10}  {}", o.ip_name(*i), lvname(x.level), human_bytes(x.data_bytes), wrap(&what.join("; "), 60, &" ".repeat(62)));
    }

    sec(&mut s, "AI AGENT ACTIVITY");
    let ag: Vec<usize> = ranked.iter().copied().filter(|i| {
        let x = &a.ips[*i];
        x.findings.iter().any(|f| o.rules[f.rule as usize].category == "agentic") || has_cat(o, x, "agentic", 2, false)
    }).collect();
    if ag.is_empty() {
        s += "  No agent framework pattern or agent user agent found.\n";
    }
    for i in ag.iter().take(25) {
        let x = &a.ips[*i];
        let mut w: Vec<String> = x.findings.iter().filter(|f| o.rules[f.rule as usize].category == "agentic").map(|f| o.rules[f.rule as usize].id.clone()).collect();
        w.extend(x.rules.iter().filter(|r| o.rules[r.rule as usize].category == "agentic" && r.max >= 2).map(|r| o.rules[r.rule as usize].id.clone()));
        let mut seen = AHashSet::new();
        w.retain(|x| seen.insert(x.clone()));
        let _ = writeln!(s, "  {:<39} {:<8} {}", o.ip_name(*i), lvname(x.level), w.join(", "));
    }

    sec(&mut s, "RULES ACROSS IPS (MEDIUM and above)");
    let _ = writeln!(s, "  {:<9} {:>5} {:>9} {:>7}  {}", "level", "IPs", "requests", "2xx", "rule");
    for r in st.iter().filter(|r| r.max >= 2).take(60) {
        let ru = &o.rules[r.rule as usize];
        let _ = writeln!(s, "  {:<9} {:>5} {:>9} {:>7}  {} [{}]", lvname(r.max), r.ips.len(), r.resp.iter().sum::<u64>(), r.resp[0], ru.title, ru.id);
    }

    sec(&mut s, "WEBSHELLS AND SCRIPTS ONLY ATTACKERS USED (2xx)");
    let mut any = false;
    for i in ranked {
        let x = &a.ips[*i];
        for p in &x.only_scripts {
            any = true;
            let _ = writeln!(s, "  {:<50} {} ({})", a.paths[*p as usize].path, o.ip_name(*i), lvname(x.level));
        }
    }
    if !any {
        s += "  None.\n";
    }

    sec(&mut s, "CLUSTERS OF RELATED IPS");
    if clusters.is_empty() {
        s += "  None.\n";
    }
    for (k, m) in clusters.iter().enumerate().take(20) {
        let _ = writeln!(s, "  C{:<3} {} IPs: {}{}", k + 1, m.len(), m.iter().take(8).map(|i| o.ip_name(*i)).collect::<Vec<_>>().join(", "), if m.len() > 8 { ", ..." } else { "" });
    }

    if !o.brief {
    sec(&mut s, "DEFAULT PAGES (soft 404 / catch-all)");
    if a.softpages.is_empty() {
        s += "  None found.\n";
    }
    for p in a.softpages.iter().take(10) {
        let _ = writeln!(s, "  {} {} bytes{}: {} answers, {} paths in {} top folders, {} IPs (e.g. {})", o.s(p.host), p.bytes, if p.echo { " + URL length" } else { "" }, p.answers, p.paths, p.dirs, p.ips, p.examples.iter().take(2).cloned().collect::<Vec<_>>().join(", "));
    }

    sec(&mut s, "STACKING HIGHLIGHTS (long tail; full lists under stacking/)");
    let mut rare: Vec<(&u32, &(u32, Vec<u32>))> = a.script_ips.iter().filter(|(_, (n, _))| *n <= 2).collect();
    rare.sort_by_key(|(p, (_, l))| (std::cmp::Reverse(l.iter().map(|i| a.ips[*i as usize].level).max()), **p));
    let _ = writeln!(s, "  Scripts answered 2xx to only one or two IPs: {} (rare_scripts_2xx.csv); worst:", rare.len());
    for (p, (_, l)) in rare.iter().take(10) {
        let _ = writeln!(s, "    {:<60} {}", a.paths[**p as usize].path, l.iter().map(|i| format!("{} ({})", o.ip_name(*i as usize), lvname(a.ips[*i as usize].level))).collect::<Vec<_>>().join(", "));
    }
    let mut uas: Vec<(&u32, &(u32, Vec<u32>))> = a.ua_ips.iter().filter(|(_, (n, _))| *n == 1).collect();
    uas.sort_by(|x, y| a.ips[y.1 .1[0] as usize].level.cmp(&a.ips[x.1 .1[0] as usize].level).then_with(|| o.strings.get(lasso::Key::try_from_usize(*x.0 as usize).unwrap()).cmp(o.strings.get(lasso::Key::try_from_usize(*y.0 as usize).unwrap()))));
    let _ = writeln!(s, "  User agents used by a single IP: {} (user_agents.csv); from the worst IPs:", uas.len());
    for (u, (_, l)) in uas.iter().take(10) {
        let ua = o.strings.get(lasso::Key::try_from_usize(**u as usize).unwrap());
        let _ = writeln!(s, "    {:<70} {}", printable(&ua.chars().take(70).collect::<String>()), o.ip_name(l[0] as usize));
    }
    }

    if !top.is_empty() {
        sec(&mut s, "PER-IP REPORTS");
        for (i, d) in top {
            let _ = writeln!(s, "  {:<39} {:<8} {}", o.ip_name(*i), lvname(a.ips[*i].level), d.strip_prefix(&o.dir).unwrap_or(d).display());
        }
    }

    sec(&mut s, "HOW TO USE THE OUTPUT");
    s += "  timeline.csv          one row per flagged request (one label: the best rule; others in MoreRules),\n                        plus IP findings (Kind = ip-finding). Open in a timeline viewer or spreadsheet,\n                        group by ClientIP or RuleTitle, filter Level and Response.\n  ip_summary.csv        every flagged IP with level, score, IOC (IOCDetail), findings and volumes.\n  affected.csv          hosts and endpoints hit by MEDIUM+ requests: alerts, answered 2xx, IPs, rules.\n  activity.csv          requests per hour: flagged by level, attacking IPs, top rules.\n  ips/NNN_<ip>/         report.txt and the full timeline of each top IP.\n  audit.log, files.csv  what was read (paths, sizes, SHA-256, formats, lines, time range), the\n                        options, rules and IOC files used, and the outputs with their SHA-256.\n";
    if !o.brief {
        s += "  detections_by_rule.csv  each rule with requests per answer class (did it succeed?).\n  response_stats.csv    answers by status code, soft 404s separated.\n  default_pages.csv     the catch-all page sizes found.\n  clusters.csv          groups of IPs that look like one actor.\n  stacking/             long-tail lists: user agents, methods, hosts, extensions, 5xx paths,\n                        rare 2xx scripts, top talkers, hours.\n";
    } else {
        s += "  (brief output: run without --brief / profile essential for the rule, answer, default page,\n  cluster and stacking tables)\n";
    }
    s += NOTES;
    s += "\nATTRIBUTION\n-----------\n  Rules: SigmaHQ (Detection Rule License 1.1), ThreatDefence agentic-attack-detections (MIT),\n  OWASP CRS (Apache 2.0, converted); rule authors are in detections_by_rule.csv.\n  KEV: CISA. IP to ASN data by DB-IP.com (CC BY 4.0). offensive.agency lists: data by ONYPHE,\n  published by offensive.agency. Licence texts: LICENSES/ and NOTICE.md.\n";
    std::fs::write(path, s)?;
    Ok(())
}

#[cfg(test)]
mod cell_tests {
    #[test]
    fn formula_cells_become_text() {
        let c = |s: &str| String::from_utf8(super::cell(s.as_bytes()).into_owned()).unwrap();
        assert_eq!(c("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(c("+1-2"), "'+1-2");
        assert_eq!(c("@SUM(1+1)"), "'@SUM(1+1)");
        assert_eq!(c("-2+3+cmd|' /C calc'!A0"), "'-2+3+cmd|' /C calc'!A0");
        assert_eq!(c("\tx"), "'\tx");
        assert_eq!(c("-"), "-");
        assert_eq!(c("-1.5"), "-1.5");
        assert_eq!(c("/index.php?a==b"), "/index.php?a==b");
        assert_eq!(c("Mozilla/5.0"), "Mozilla/5.0");
    }
}
