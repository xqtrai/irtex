//! Threat intelligence: IOC lists (exact IPs and networks), IP-to-ASN data, and the opt-in
//! offensive.agency lookup.
//!
//! Matching an IP. Only an exact IP is strong evidence; ranges are context that can raise an IP
//! that attacked by itself, never make it HIGH or CRITICAL on their own:
//!   exact IOC IP                          CRITICAL, one level less for each of: confidence medium
//!                                         or low, activity outside the IOC's first/last seen dates
//!                                         (± ioc_window_days), a host seen for ioc_long_lived_days
//!                                         or more (long-running: rather a regular scanner); a
//!                                         shared CDN address is LOW. Never below LOW.
//!   inside an IOC network                 MEDIUM when the IP attacked by itself, otherwise LOW
//!   same /24 (or /64) as an IOC IP        LOW when the IP attacked by itself, otherwise INFO
//!   same ASN as an IOC IP                 LOW when the IP attacked by itself (not for big shared
//!                                         hosting / cloud ASNs, config/shared_asns.txt), otherwise INFO

use crate::net::*;
use crate::rules::Level;
use ahash::{AHashMap, AHashSet};
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct Ioc {
    pub indicator: String,
    pub source: String,
    pub context: String,
    pub confidence: String,
    pub framework: String,
    pub valid_from: String,
    pub valid_until: String,
    /// first and last day the source saw the indicator (YYYY-MM-DD), when it says
    pub first_seen: String,
    pub last_seen: String,
    /// network type from the source: hosting, cloud, cdn, residential ...
    pub network: String,
}

#[derive(Clone, Debug)]
pub struct IocMatch {
    pub kind: &'static str, // EXACT, RANGE, NEIGHBOR, ASN
    pub level: Level,
    pub ioc: usize,
    pub note: String,
    /// a few words for table cells: "EXACT offensive.agency", "RANGE 5.39.0.0/16", "ASN AS16276"
    pub short: String,
}

/// Day number of a YYYY-MM-DD date (or the date part of a timestamp).
fn day_of(s: &str) -> Option<i64> {
    let d = s.get(..10)?;
    crate::util::parse_iso(format!("{d}T00:00:00Z").as_bytes()).map(|t| t.div_euclid(86400))
}

#[derive(Default)]
pub struct IocDb {
    pub iocs: Vec<Ioc>,
    exact: AHashMap<u128, Vec<usize>>,
    nets: Vec<(Net, usize)>,
    hoods: AHashMap<u128, Vec<usize>>,
    pub asns: AHashMap<u32, Vec<usize>>,
    pub files: Vec<(PathBuf, usize)>,
}

impl IocDb {
    pub fn add(&mut self, mut ioc: Ioc) -> bool {
        let v = ioc.indicator.trim().to_string();
        let Some(n) = Net::parse(&v) else { return false };
        ioc.indicator = n.to_string().trim_end_matches("/32").trim_end_matches("/128").to_string();
        let i = self.iocs.len();
        self.iocs.push(ioc);
        if n.prefix == 128 {
            self.exact.entry(n.addr).or_default().push(i);
            self.hoods.entry(neighborhood(n.addr).addr).or_default().push(i);
        } else {
            self.nets.push((n, i));
        }
        true
    }

    pub fn len(&self) -> usize {
        self.iocs.len()
    }

    /// Every .csv / .txt / .json file in the folder (not recursive; asn/ is separate).
    pub fn load_dir(&mut self, dir: &Path) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect();
        files.sort();
        for f in files {
            let name = f.file_name().unwrap_or_default().to_string_lossy().to_string();
            if name.starts_with('_') || name.starts_with('.') {
                continue;
            }
            if matches!(f.extension().and_then(|x| x.to_str()), Some("csv") | Some("txt") | Some("json") | Some("list")) {
                self.load_file(&f, None);
            }
        }
    }

    /// A CSV with an `indicator` (or `ip`, `value`) column, a JSON answer (every string that is an
    /// IP or network, with the other fields of its object as context), or plain text (one per line).
    pub fn load_file(&mut self, f: &Path, source: Option<&str>) -> usize {
        let before = self.len();
        let Ok(txt) = crate::util::read_text(f) else {
            eprintln!("warning: cannot read IOC file {}", f.display());
            return 0;
        };
        let src = source.map(|s| s.to_string()).unwrap_or_else(|| f.file_stem().unwrap_or_default().to_string_lossy().to_string());
        let t = txt.trim_start();
        if t.starts_with('{') || t.starts_with('[') {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
                self.from_json(&v, &src, "");
            }
        } else if t.lines().next().map(|h| h.contains(',') && h.to_ascii_lowercase().split(',').any(|c| matches!(c.trim(), "indicator" | "ip" | "value" | "network"))).unwrap_or(false) {
            let mut rd = csv::ReaderBuilder::new().flexible(true).from_reader(t.as_bytes());
            let head: Vec<String> = rd.headers().map(|h| h.iter().map(|x| x.trim().to_ascii_lowercase()).collect()).unwrap_or_default();
            let col = |names: &[&str]| head.iter().position(|h| names.contains(&h.as_str()));
            let ci = col(&["indicator", "ip", "value", "network"]).unwrap_or(0);
            let cs = col(&["source"]);
            let cc = col(&["context", "description", "comment", "agent"]);
            let cf = col(&["confidence"]);
            let cw = col(&["framework", "actor", "family"]);
            let cv = col(&["valid_from", "reported"]);
            let cu = col(&["valid_until", "review_by", "expires"]);
            let cfs = col(&["first_seen", "firstseen", "first_seen_day"]);
            let cls = col(&["last_seen", "lastseen", "last_seen_day"]);
            let cn = col(&["network", "network_kind", "net_kind"]);
            let cl = col(&["level", "detection"]);
            for r in rd.records().flatten() {
                let g = |c: Option<usize>| c.and_then(|c| r.get(c)).unwrap_or("").trim().to_string();
                // a detection level (confirmed / probable) stands in for a missing confidence
                let conf = if !g(cf).is_empty() { g(cf) } else { match g(cl).to_ascii_lowercase().as_str() { "confirmed" => "high".into(), "probable" | "possible" => "medium".into(), _ => String::new() } };
                self.add(Ioc {
                    indicator: g(Some(ci)),
                    source: if cs.is_some() && !g(cs).is_empty() { g(cs) } else { src.clone() },
                    context: g(cc),
                    confidence: conf,
                    framework: g(cw),
                    valid_from: g(cv),
                    valid_until: g(cu),
                    first_seen: g(cfs),
                    last_seen: g(cls),
                    network: g(cn).to_ascii_lowercase(),
                });
            }
        } else {
            for l in t.lines() {
                let l = l.split('#').next().unwrap_or("").trim();
                let (ind, ctx) = match l.split_once(|c: char| c == ',' || c == '\t' || c == ' ') {
                    Some((a, b)) => (a.trim(), b.trim()),
                    None => (l, ""),
                };
                if !ind.is_empty() {
                    self.add(Ioc { indicator: ind.into(), source: src.clone(), context: ctx.into(), ..Default::default() });
                }
            }
        }
        let n = self.len() - before;
        self.files.push((f.to_path_buf(), n));
        n
    }

    /// A host record of offensive.agency (`/api/v1/hosts`, `/api/v1/lookup`, `hosts.json`): the IP
    /// with its agents, detection level, network type and first/last seen days.
    fn host_record(&mut self, o: &serde_json::Map<String, serde_json::Value>, src: &str) -> bool {
        use serde_json::Value as V;
        let Some(ip) = o.get("ip").and_then(|x| x.as_str()) else { return false };
        if !(o.contains_key("first_seen") || o.contains_key("last_seen")) || Net::parse(ip).is_none() {
            return false;
        }
        let st = |k: &str| o.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let net = o.get("network");
        let nk = |k: &str| net.and_then(|n| n.get(k)).or_else(|| o.get(k)).and_then(|x| x.as_str()).unwrap_or("").to_string();
        // agents: [{name, level}] (v1) or tools: {slug: level} (hosts.json)
        let mut agents: Vec<(String, String)> = Vec::new();
        if let Some(V::Array(a)) = o.get("agents") {
            for x in a {
                agents.push((x.get("name").or_else(|| x.get("slug")).and_then(|v| v.as_str()).unwrap_or("?").to_string(), x.get("level").and_then(|v| v.as_str()).unwrap_or("").to_string()));
            }
        } else if let Some(V::Object(t)) = o.get("tools") {
            for (k, v) in t {
                agents.push((k.clone(), v.as_str().unwrap_or("").to_string()));
            }
        }
        let confirmed = agents.iter().any(|(_, l)| l == "confirmed");
        let names: Vec<String> = agents.iter().map(|(n, l)| if l.is_empty() { n.clone() } else { format!("{n} {l}") }).collect();
        let mut clusters: Vec<String> = match o.get("clusters") {
            Some(V::Array(a)) => a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
            _ => vec![],
        };
        clusters.truncate(2);
        let mut ctx = names.join(", ");
        let (kind, asn, cc) = (nk("kind"), nk("asn"), nk("country"));
        let where_ = [kind.as_str(), asn.as_str(), cc.as_str()].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join(" ");
        if !where_.is_empty() {
            ctx += &format!("; {where_}");
        }
        if !clusters.is_empty() {
            ctx += &format!("; cluster {}", clusters.join(","));
        }
        if o.get("active").and_then(|x| x.as_bool()) == Some(false) {
            ctx += "; no longer active";
        }
        self.add(Ioc {
            indicator: ip.to_string(),
            source: src.to_string(),
            context: ctx,
            confidence: if agents.is_empty() || confirmed { "high".into() } else { "medium".into() },
            framework: agents.first().map(|a| a.0.to_ascii_lowercase()).unwrap_or_default(),
            first_seen: st("first_seen"),
            last_seen: st("last_seen"),
            network: kind.to_ascii_lowercase(),
            ..Default::default()
        })
    }

    fn from_json(&mut self, v: &serde_json::Value, src: &str, ctx: &str) {
        match v {
            serde_json::Value::Array(a) => a.iter().for_each(|x| self.from_json(x, src, ctx)),
            serde_json::Value::Object(o) if self.host_record(o, src) => {}
            serde_json::Value::Object(o) => {
                // context: the other short string and number fields of the object
                let c: Vec<String> = o
                    .iter()
                    .filter_map(|(k, x)| match x {
                        serde_json::Value::String(s) if Net::parse(s).is_none() && s.len() < 200 => Some(format!("{k}={s}")),
                        serde_json::Value::Number(n) => Some(format!("{k}={n}")),
                        serde_json::Value::Bool(b) => Some(format!("{k}={b}")),
                        _ => None,
                    })
                    .collect();
                let c = if ctx.is_empty() { c.join("; ") } else { format!("{ctx}; {}", c.join("; ")) };
                for (_, x) in o {
                    self.from_json(x, src, &c);
                }
            }
            serde_json::Value::String(s) => {
                if Net::parse(s).is_some() {
                    self.add(Ioc { indicator: s.clone(), source: src.into(), context: ctx.chars().take(160).collect(), ..Default::default() });
                }
            }
            _ => {}
        }
    }

    /// The ASNs of the exact IOC IPs, so other IPs of the same provider can be found.
    pub fn index_asns(&mut self, asn: &AsnDb, shared: &AHashSet<u32>) {
        self.asns.clear();
        for (a, v) in &self.exact {
            if let Some((n, _)) = asn.lookup(*a) {
                if n != 0 && !shared.contains(&n) {
                    self.asns.entry(n).or_default().extend(v.iter().copied());
                }
            }
        }
        // in the order the IOCs were loaded: a match names the same IOC in every run
        for v in self.asns.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
    }

    /// Whether `a` is itself an IOC IP (an exact entry, not a network): every request of such
    /// an IP goes into the timeline.
    pub fn is_exact(&self, a: u128) -> bool {
        self.exact.contains_key(&a)
    }

    /// The best match for an IP. `first` and `last` are the IP's first and last request (seconds),
    /// `flagged` says whether the IP attacked by itself (MEDIUM or more). `window` and `long_lived`
    /// are days (ioc_window_days, ioc_long_lived_days).
    #[allow(clippy::too_many_arguments)]
    pub fn check(&self, a: u128, asn: Option<u32>, first: i64, last: i64, flagged: bool, shared: &AHashSet<u32>, window: i64, long_lived: i64) -> Option<IocMatch> {
        let (d0, d1) = (first.div_euclid(86400), last.div_euclid(86400));
        let dated = |i: usize, lv: Level| -> (Level, String) {
            let o = &self.iocs[i];
            let mut lv = lv;
            let mut why: Vec<String> = Vec::new();
            // an indicator its source rated medium or low (a Tor exit, a shared proxy, a probable
            // detection) counts one level less
            if matches!(o.confidence.to_ascii_lowercase().as_str(), "medium" | "low") {
                lv = lv.down(1);
                why.push(format!("confidence {}", o.confidence));
            }
            if o.network == "cdn" {
                lv = lv.min(Level::Low);
                why.push("shared CDN address".into());
            }
            let (fs, ls) = (day_of(&o.first_seen), day_of(&o.last_seen));
            if let (Some(f), Some(l)) = (fs, ls) {
                if l - f >= long_lived {
                    lv = lv.down(1);
                    why.push(format!("listed for {} days (long-running host, rather a regular scanner)", l - f));
                }
            }
            if let Some(f) = fs {
                if d1 < f - window {
                    lv = lv.down(1);
                    why.push(format!("activity ended {} days before the first sighting ({})", f - d1, o.first_seen));
                }
            }
            if let Some(l) = ls {
                if d0 > l + window {
                    lv = lv.down(1);
                    why.push(format!("activity began {} days after the last sighting ({})", d0 - l, o.last_seen));
                }
            }
            let day = crate::util::fmt_day(last);
            if !o.valid_from.is_empty() && day.as_str() < o.valid_from.get(..10).unwrap_or(&o.valid_from) {
                lv = lv.down(1);
                why.push(format!("activity ended {day}, before the indicator was reported ({})", o.valid_from));
            }
            if !o.valid_until.is_empty() && o.valid_until.len() >= 10 && day.as_str() > o.valid_until.get(..10).unwrap_or(&o.valid_until) {
                lv = lv.down(1);
                why.push(format!("activity {day}, after the indicator's validity ({})", o.valid_until));
            }
            (lv, why.join("; "))
        };
        let join = |a: String, b: String| if b.is_empty() { a } else { format!("{a}; {b}") };
        if let Some(v) = self.exact.get(&a) {
            let (lv, note) = dated(v[0], Level::Critical);
            return Some(IocMatch { kind: "EXACT", level: lv.max(Level::Low), ioc: v[0], note, short: format!("EXACT {}", self.iocs[v[0]].source) });
        }
        if let Some((n, i)) = self.nets.iter().filter(|(n, _)| n.contains(a)).max_by_key(|(n, _)| n.prefix) {
            // a listed network: context, it raises an IP that attacked by itself to MEDIUM at most
            let (lv, note) = dated(*i, if flagged { Level::Medium } else { Level::Low });
            return Some(IocMatch { kind: "RANGE", level: lv.min(Level::Medium).max(Level::Info), ioc: *i, note: join(format!("inside listed network {}", n.to_string()), note), short: format!("RANGE {}", n.to_string()) });
        }
        let h = neighborhood(a);
        if let Some(v) = self.hoods.get(&h.addr) {
            // a neighbour of an IOC IP: context only (agent frameworks use residential proxies, and
            // a hoster's /24 holds many unrelated customers)
            let lv = if flagged { Level::Low } else { Level::Info };
            return Some(IocMatch { kind: "NEIGHBOR", level: lv, ioc: v[0], note: format!("same {} as IOC {}", h.to_string(), self.iocs[v[0]].indicator), short: format!("NEIGHBOR {}", h.to_string()) });
        }
        if let Some(n) = asn {
            if let Some(v) = self.asns.get(&n) {
                let lv = if flagged && !shared.contains(&n) { Level::Low } else { Level::Info };
                return Some(IocMatch { kind: "ASN", level: lv, ioc: v[0], note: format!("AS{n}, same network operator as {} IOC IP{}", v.len(), if v.len() == 1 { "" } else { "s" }), short: format!("ASN AS{n}") });
            }
        }
        None
    }

    /// The indicator in a few words for a table cell, with its source's context and the match note,
    /// at most `max` characters.
    pub fn detail(&self, m: &IocMatch, max: usize) -> String {
        let o = &self.iocs[m.ioc];
        let mut v: Vec<String> = Vec::new();
        if m.kind != "EXACT" {
            v.push(format!("{} {}", o.source, o.indicator));
        }
        if !o.context.is_empty() {
            // the short text already names the source: leave out a context that repeats it
            let c = o.context.strip_prefix(o.source.as_str()).map(|c| c.trim_start_matches([':', ';', ' ', ','])).unwrap_or(&o.context);
            if !c.is_empty() {
                v.push(c.to_string());
            }
        }
        if !o.first_seen.is_empty() || !o.last_seen.is_empty() {
            v.push(format!("seen {} to {}", if o.first_seen.is_empty() { "?" } else { &o.first_seen }, if o.last_seen.is_empty() { "?" } else { &o.last_seen }));
        }
        if !m.note.is_empty() {
            v.push(m.note.clone());
        }
        let t = v.join("; ");
        if t.chars().count() > max {
            format!("{}...", t.chars().take(max.saturating_sub(3)).collect::<String>())
        } else {
            t
        }
    }
}

/// IP-to-ASN ranges (DB-IP ASN Lite format: start,end,asn,"organisation").
#[derive(Default)]
pub struct AsnDb {
    ranges: Vec<(u128, u128, u32, u32)>,
    orgs: Vec<String>,
}

impl AsnDb {
    pub fn load(dir: &Path) -> AsnDb {
        let mut db = AsnDb::default();
        let mut orgix: AHashMap<String, u32> = AHashMap::new();
        let Ok(rd) = std::fs::read_dir(dir) else { return db };
        let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| {
            let n = p.file_name().unwrap_or_default().to_string_lossy().to_string();
            n.ends_with(".csv") || n.ends_with(".csv.gz")
        }).collect();
        files.sort();
        for f in files {
            let Ok(fh) = std::fs::File::open(&f) else { continue };
            let r: Box<dyn Read> = if f.extension().map(|x| x == "gz").unwrap_or(false) { Box::new(flate2::read::MultiGzDecoder::new(fh)) } else { Box::new(fh) };
            let mut rd = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(std::io::BufReader::with_capacity(1 << 20, r));
            for rec in rd.records().flatten() {
                let (Some(a), Some(b), Some(n)) = (rec.get(0), rec.get(1), rec.get(2)) else { continue };
                let (Some(a), Some(b), Ok(n)) = (ip_u128(a), ip_u128(b), n.trim().parse::<u32>()) else { continue };
                let org = rec.get(3).unwrap_or("").to_string();
                let next = orgix.len() as u32;
                let oi = *orgix.entry(org.clone()).or_insert_with(|| {
                    db.orgs.push(org);
                    next
                });
                db.ranges.push((a, b, n, oi));
            }
        }
        db.ranges.sort_unstable_by_key(|r| r.0);
        db
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
    pub fn lookup(&self, a: u128) -> Option<(u32, &str)> {
        let i = self.ranges.partition_point(|r| r.0 <= a);
        if i == 0 {
            return None;
        }
        let r = &self.ranges[i - 1];
        if a <= r.1 {
            Some((r.2, &self.orgs[r.3 as usize]))
        } else {
            None
        }
    }
}

/// Writes the IPs (one per line, at most 10,000 per file) for a manual offensive.agency lookup.
pub fn export_ips(ips: &[String], out: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for (i, chunk) in ips.chunks(10_000).enumerate() {
        let p = if ips.len() <= 10_000 { out.to_path_buf() } else { out.with_extension(format!("{}.txt", i + 1)) };
        std::fs::write(&p, chunk.join("\n") + "\n")?;
        files.push(p);
    }
    Ok(files)
}

/// Sends the IPs to offensive.agency (10,000 per call) with curl and loads what comes back.
/// Only called with --lookup-offensive-agency: it sends the IPs found in the logs to that service.
pub fn offensive_agency_lookup(ips: &[String], workdir: &Path, db: &mut IocDb) -> Result<usize, String> {
    std::fs::create_dir_all(workdir).map_err(|e| e.to_string())?;
    let mut total = 0;
    for (i, chunk) in ips.chunks(10_000).enumerate() {
        let q = workdir.join(format!("offensive_agency_query_{}.txt", i + 1));
        let a = workdir.join(format!("offensive_agency_answer_{}.txt", i + 1));
        std::fs::write(&q, chunk.join("\n") + "\n").map_err(|e| e.to_string())?;
        let out = std::process::Command::new("curl")
            .args(["-s", "-S", "--max-time", "300", "--retry", "3", "https://www.offensive.agency/api/v1/lookup", "--data-binary"])
            .arg(format!("@{}", q.display()))
            .arg("-o")
            .arg(&a)
            .output()
            .map_err(|e| format!("curl could not be started: {e}"))?;
        if !out.status.success() {
            return Err(format!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        total += db.load_file(&a, Some("offensive.agency"));
    }
    Ok(total)
}

/// Reads one line per IP from stdin-like text; used for the IP list of --lookup-only files.
#[allow(dead_code)]
pub fn read_lines(p: &Path) -> Vec<String> {
    std::fs::File::open(p).map(|f| std::io::BufReader::new(f).lines().map_while(Result::ok).collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ioc_levels() {
        let mut db = IocDb::default();
        let mk = |s: &str| Ioc { indicator: s.into(), source: "t".into(), ..Default::default() };
        db.add(mk("203.0.113.7"));
        db.add(mk("198.51.100.0/24"));
        // a scanner listed from 2026-10-21 to 2026-12-01 (41 days, long-lived)
        db.add(Ioc { first_seen: "2026-10-21".into(), last_seen: "2026-12-01".into(), ..mk("192.0.2.50") });
        // a short-lived host, last seen 2026-11-10
        db.add(Ioc { first_seen: "2026-11-08".into(), last_seen: "2026-11-10".into(), ..mk("192.0.2.60") });
        let sh = AHashSet::new();
        let now = crate::hunt::parse_time("2026-11-09", false).unwrap();
        let c = |s: &str, flagged: bool| db.check(ip_u128(s).unwrap(), None, now, now, flagged, &sh, 30, 30).map(|m| (m.kind, m.level));
        assert_eq!(c("203.0.113.7", false), Some(("EXACT", Level::Critical)));
        assert_eq!(c("203.0.113.8", true), Some(("NEIGHBOR", Level::Low)));
        assert_eq!(c("203.0.113.8", false), Some(("NEIGHBOR", Level::Info)));
        // a listed range alone is never HIGH or CRITICAL
        assert_eq!(c("198.51.100.200", true), Some(("RANGE", Level::Medium)));
        assert_eq!(c("198.51.100.200", false), Some(("RANGE", Level::Low)));
        assert_eq!(c("192.0.2.50", false), Some(("EXACT", Level::High)));
        assert_eq!(c("192.0.2.60", false), Some(("EXACT", Level::Critical)));
        // the same short-lived host, active 3 months after its last sighting
        let late = crate::hunt::parse_time("2027-02-15", false).unwrap();
        assert_eq!(db.check(ip_u128("192.0.2.60").unwrap(), None, late, late, false, &sh, 30, 30).map(|m| m.level), Some(Level::High));
        assert_eq!(c("192.0.1.1", true), None);
        let mut j = IocDb::default();
        let v: serde_json::Value = serde_json::from_str(r#"{"results":[{"ip":"1.2.3.4","agent":"ARTEX"},{"network":"5.6.7.0/24"}]}"#).unwrap();
        j.from_json(&v, "oa", "");
        assert_eq!(j.len(), 2);
        assert!(j.iocs[0].context.contains("agent=ARTEX"));
    }
}
