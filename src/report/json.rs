//! JSON output: newline-delimited JSON (one object per line) in `json/`, for SIEM ingestion
//! (Elastic, Splunk, OpenSearch ...), notebooks (pandas `read_json(lines=True)`) and custom
//! interfaces. Requests and IPs use Elastic Common Schema names where one exists (`@timestamp`,
//! `source.ip`, `url.original`, `http.response.status_code` ...) and `irtex.*` for the rest. Keys
//! are flat (dotted names, not nested objects), empty values are left out, numbers are numbers and
//! times are ISO 8601 UTC.

use super::*;
use serde_json::{json, Map, Value};
use std::fs::File;
use std::io::BufWriter;

/// One NDJSON file, or nothing when JSON output is off.
pub struct Nd(Option<BufWriter<File>>);

impl Nd {
    pub fn put(&mut self, m: Map<String, Value>) -> Result<()> {
        if let Some(w) = &mut self.0 {
            serde_json::to_writer(&mut *w, &Value::Object(m))?;
            w.write_all(b"\n")?;
        }
        Ok(())
    }
    pub fn raw(&mut self, line: &[u8]) -> Result<()> {
        if let Some(w) = &mut self.0 {
            w.write_all(line)?;
        }
        Ok(())
    }
    pub fn on(&self) -> bool {
        self.0.is_some()
    }
    pub fn finish(&mut self) -> Result<()> {
        if let Some(w) = &mut self.0 {
            w.flush()?;
        }
        Ok(())
    }
}

/// ISO 8601 UTC: 2026-12-01T10:00:00Z
pub fn iso(t: i64) -> String {
    let s = fmt_ts(t);
    format!("{}T{}Z", &s[..10], &s[11..])
}

/// A flat JSON object that leaves out empty values.
#[derive(Default, Clone)]
pub struct J(pub Map<String, Value>);

impl J {
    pub fn s(&mut self, k: &str, v: impl AsRef<str>) -> &mut Self {
        let v = v.as_ref();
        if !v.is_empty() && v != "-" {
            self.0.insert(k.into(), Value::String(v.to_string()));
        }
        self
    }
    /// a number; negative means "not logged" and is left out
    pub fn n(&mut self, k: &str, v: i64) -> &mut Self {
        if v >= 0 {
            self.0.insert(k.into(), json!(v));
        }
        self
    }
    pub fn f(&mut self, k: &str, v: f64) -> &mut Self {
        self.0.insert(k.into(), json!((v * 100.0).round() / 100.0));
        self
    }
    pub fn b(&mut self, k: &str, v: bool) -> &mut Self {
        self.0.insert(k.into(), Value::Bool(v));
        self
    }
    pub fn t(&mut self, k: &str, v: i64) -> &mut Self {
        if v != i64::MAX && v != i64::MIN {
            self.0.insert(k.into(), Value::String(iso(v)));
        }
        self
    }
    pub fn v(&mut self, k: &str, v: Value) -> &mut Self {
        let empty = match &v {
            Value::Null => true,
            Value::Array(a) => a.is_empty(),
            Value::Object(o) => o.is_empty(),
            Value::String(s) => s.is_empty(),
            _ => false,
        };
        if !empty {
            self.0.insert(k.into(), v);
        }
        self
    }
    /// a level: `irtex.level` as a word, `event.severity` as 0 (informational) to 4 (critical)
    pub fn lvl(&mut self, prefix: &str, l: i8) -> &mut Self {
        if l >= 0 {
            let lv = Level::from_u8(l as u8);
            self.0.insert(format!("{prefix}level"), Value::String(lv.name().into()));
            if prefix == "irtex." {
                self.0.insert("event.severity".into(), json!(l));
            }
        }
        self
    }
    pub fn take(self) -> Map<String, Value> {
        self.0
    }
}

fn lv_word(l: i8) -> &'static str {
    if l < 0 {
        ""
    } else {
        Level::from_u8(l as u8).name()
    }
}

impl<'a> Out<'a> {
    /// An NDJSON file in json/ (always written in full when JSON is on, also with --brief).
    pub(super) fn jtable(&self, name: &str) -> Result<Nd> {
        if !self.json {
            return Ok(Nd(None));
        }
        let d = self.dir.join("json");
        std::fs::create_dir_all(&d)?;
        Ok(Nd(Some(BufWriter::with_capacity(1 << 20, File::create(d.join(name))?))))
    }

    /// The fields every request and finding of IP `ipx` carries.
    fn ip_fields(&self, ipx: usize) -> J {
        let x = &self.a.ips[ipx];
        let mut j = J::default();
        if let Some(s) = x.ip {
            j.s("source.ip", self.s(s));
        }
        if let Some((n, o)) = &x.asn {
            j.n("source.as.number", *n as i64).s("source.as.organization.name", o);
        }
        j.s("irtex.ip_level", lv_word(x.level));
        j.f("irtex.ip_score", x.score);
        if x.cluster > 0 {
            j.s("irtex.cluster", format!("C{}", x.cluster));
        }
        if let Some(m) = &x.ioc {
            j.s("irtex.ioc", &m.short).s("irtex.ioc_kind", m.kind).s("irtex.ioc_level", m.level.name());
        }
        let mut f: Vec<&Finding> = x.findings.iter().collect();
        f.sort_by(|a, b| b.level.cmp(&a.level));
        j.v("irtex.ip_findings", json!(f.iter().map(|f| self.rules[f.rule as usize].id.as_str()).collect::<Vec<_>>()));
        j
    }

    fn rule_fields(&self, j: &mut J, r: &Rule) {
        j.s("rule.id", &r.id).s("rule.uuid", &r.uuid).s("rule.name", &r.title).s("rule.category", &r.category).s("rule.ruleset", &r.ruleset).s("rule.author", &r.author);
        j.v("vulnerability.id", json!(r.cves));
        if let Some(k) = &r.kev {
            j.b("irtex.kev", true).b("irtex.kev_ransomware", k.ransomware);
        }
        j.s("irtex.owasp", &r.owasp);
        j.v("threat.technique.id", json!(r.attack));
    }

    /// One request as a JSON object.
    fn event_json(&self, i: usize, ipf: &AHashMap<u32, J>) -> Map<String, Value> {
        let e = &self.events[i];
        let a = self.a;
        let ipx = a.ip_of[i];
        let mut j = J::default();
        j.t("@timestamp", e.ts).s("event.kind", "request");
        j.lvl("irtex.", a.level[i]);
        if let Some(f) = ipf.get(&ipx) {
            j.0.extend(f.0.clone());
        }
        let url = printable(self.s(e.url));
        let (path, query) = match url.find('?') {
            Some(p) => (&url[..p], &url[p + 1..]),
            None => (url.as_str(), ""),
        };
        j.s("http.request.method", self.s(e.method)).s("url.domain", self.s(e.host)).s("url.original", &url).s("url.path", path).s("url.query", query);
        if e.status > 0 {
            j.n("http.response.status_code", e.status as i64);
        }
        j.s("irtex.response", RESP_LABEL[resp_of(e.status, a.soft[i]) as usize]);
        j.n("http.response.bytes", e.bytes).n("http.request.bytes", e.cs_bytes).n("irtex.time_taken_ms", e.tt_ms as i64);
        j.s("user_agent.original", printable(self.s(e.ua))).s("http.request.referrer", printable(self.s(e.referer))).s("user.name", printable(self.s(e.user)));
        j.s("irtex.xff", self.s(e.xff)).s("irtex.extra", printable(self.s(e.extra)));
        let lab = a.label[i];
        if lab != NONE {
            self.rule_fields(&mut j, &self.rules[lab as usize]);
        }
        let mut more: Vec<(u8, &str)> = a.hits_of(self.hits, i).filter(|(r, _)| *r != lab).map(|(r, l)| (l, self.rules[r as usize].id.as_str())).collect();
        more.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(y.1)));
        more.dedup_by(|x, y| x.1 == y.1);
        j.v("irtex.more_rules", Value::Array(more.iter().map(|(l, id)| json!({"id": id, "level": Level::from_u8(*l).name()})).collect()));
        if let Some(n) = a.notes.get(&(i as u32)) {
            j.s("irtex.note", n);
        }
        if let Some(p) = self.files.get(e.file as usize) {
            j.s("log.file.path", p.display().to_string());
        }
        j.n("irtex.log_line", e.line as i64).s("irtex.log_format", FORMAT_NAMES[e.fmt as usize]);
        j.take()
    }

    /// One IP finding (behaviour over many requests) as a JSON object.
    fn finding_json(&self, ipx: usize, f: &Finding, ipf: &AHashMap<u32, J>) -> Map<String, Value> {
        let mut j = J::default();
        j.t("@timestamp", f.first).s("event.kind", "finding");
        j.lvl("irtex.", f.level as i8);
        if let Some(x) = ipf.get(&(ipx as u32)) {
            j.0.extend(x.0.clone());
        }
        self.rule_fields(&mut j, &self.rules[f.rule as usize]);
        j.s("irtex.detail", printable(&f.detail)).n("irtex.count", f.count as i64).t("irtex.first", f.first).t("irtex.last", f.last);
        j.take()
    }

    /// json/events.ndjson: the same requests and findings as timeline.csv, in time order.
    pub(super) fn events_json(&self, mut idx: Vec<u32>, findings: &[(usize, &Finding)]) -> Result<usize> {
        let mut nd = self.jtable("events.ndjson")?;
        if !nd.on() {
            return Ok(0);
        }
        let ev = self.events;
        idx.par_sort_unstable_by_key(|&i| {
            let e = &ev[i as usize];
            (e.ts, e.file, e.line)
        });
        let mut ipset: Vec<u32> = idx.iter().map(|i| self.a.ip_of[*i as usize]).collect();
        ipset.extend(findings.iter().map(|(i, _)| *i as u32));
        ipset.par_sort_unstable();
        ipset.dedup();
        let ipf: AHashMap<u32, J> = ipset.into_iter().map(|i| (i, self.ip_fields(i as usize))).collect();
        let mut fr: Vec<(i64, Map<String, Value>)> = findings.iter().map(|(i, f)| (f.first, self.finding_json(*i, f, &ipf))).collect();
        fr.sort_by(|a, b| a.0.cmp(&b.0));
        let mut k = 0;
        for chunk in idx.chunks(1 << 16) {
            let parts: Vec<(i64, Vec<u8>)> = chunk
                .par_chunks(2048)
                .map(|c| {
                    let mut b = Vec::with_capacity(c.len() * 600);
                    for i in c {
                        serde_json::to_writer(&mut b, &Value::Object(self.event_json(*i as usize, &ipf))).unwrap();
                        b.push(b'\n');
                    }
                    (ev[c[0] as usize].ts, b)
                })
                .collect();
            for (ts, b) in parts {
                while k < fr.len() && fr[k].0 <= ts {
                    nd.put(std::mem::take(&mut fr[k].1))?;
                    k += 1;
                }
                nd.raw(&b)?;
            }
        }
        while k < fr.len() {
            nd.put(std::mem::take(&mut fr[k].1))?;
            k += 1;
        }
        nd.finish()?;
        Ok(idx.len() + fr.len())
    }

    /// One IP of the IP table as a JSON object.
    pub(super) fn ip_json(&self, rank: usize, i: usize) -> Map<String, Value> {
        let x = &self.a.ips[i];
        let mut j = J::default();
        j.n("irtex.rank", rank as i64 + 1);
        if let Some(s) = x.ip {
            j.s("source.ip", self.s(s));
        }
        j.lvl("irtex.", x.level).f("irtex.score", x.score);
        if x.cluster > 0 {
            j.s("irtex.cluster", format!("C{}", x.cluster));
        }
        if let Some(m) = &x.ioc {
            j.s("irtex.ioc", &m.short).s("irtex.ioc_kind", m.kind).s("irtex.ioc_level", m.level.name()).s("irtex.ioc_detail", self.ioc_detail(x, 400));
        }
        if let Some((n, o)) = &x.asn {
            j.n("source.as.number", *n as i64).s("source.as.organization.name", o);
        }
        j.n("irtex.requests", x.n as i64).n("irtex.flagged", x.flagged as i64).t("irtex.first", x.first).t("irtex.last", x.last).n("irtex.duration_s", x.last - x.first);
        let mut f: Vec<&Finding> = x.findings.iter().collect();
        f.sort_by(|a, b| b.level.cmp(&a.level));
        j.v(
            "irtex.findings",
            Value::Array(f.iter().map(|f| json!({"id": self.rules[f.rule as usize].id, "name": self.rules[f.rule as usize].title, "level": f.level.name(), "count": f.count, "first": iso(f.first), "last": iso(f.last), "detail": printable(&f.detail)})).collect()),
        );
        j.v(
            "irtex.rules",
            Value::Array(x.rules.iter().filter(|r| r.max >= 0).map(|r| json!({"id": self.rules[r.rule as usize].id, "level": lv_word(r.max), "hits": r.hits, "first": iso(r.first), "last": iso(r.last)})).collect()),
        );
        j.v("irtex.categories", json!(CATEGORIES.iter().enumerate().filter(|(k, _)| x.cats >> k & 1 == 1).map(|(_, c)| *c).collect::<Vec<_>>()));
        let st = &x.status;
        j.v("irtex.status", json!({"1xx": st[1], "2xx": st[2], "soft404": st[6], "3xx": st[3], "4xx": st[4], "5xx": st[5], "none": st[0]}));
        j.n("irtex.data_bytes", x.data_bytes).n("irtex.bytes", x.bytes).n("irtex.distinct_urls", x.nurls as i64).n("irtex.user_agents", x.nua as i64);
        if let Some(u) = x.top_ua {
            j.s("user_agent.original", printable(self.s(u)));
        }
        j.v("irtex.user_agent_list", Value::Array(x.uas.iter().map(|(u, c)| json!({"ua": printable(self.s(*u)), "count": c})).collect()));
        // lists, not objects keyed by name: a host name as a key would become nested fields in a SIEM
        j.v("irtex.methods", Value::Array(x.methods.iter().map(|(m, c)| json!({"method": printable(self.s(*m)), "count": c})).collect()));
        j.v("irtex.hosts", Value::Array(x.hosts.iter().map(|(h, c)| json!({"host": printable(self.s(*h)), "count": c})).collect()));
        j.v("irtex.accounts", json!(x.accounts.iter().map(|u| printable(self.s(*u))).collect::<Vec<_>>()));
        j.v("irtex.failed_users", json!(x.failed_users.iter().map(|u| printable(self.s(*u))).collect::<Vec<_>>()));
        j.n("irtex.failed_logons", x.fails as i64);
        j.take()
    }

    pub(super) fn rule_json(&self, s: &RuleStat) -> Map<String, Value> {
        let r = &self.rules[s.rule as usize];
        let mut j = J::default();
        j.s("rule.id", &r.id).s("rule.uuid", &r.uuid).s("rule.name", &r.title).s("rule.ruleset", &r.ruleset).s("rule.category", &r.category).s("rule.level", r.level.name());
        j.s("max_level", lv_word(s.max)).n("requests", s.resp.iter().sum::<u64>() as i64).n("ips", s.ips.len() as i64).n("ip_findings", s.findings as i64);
        j.v("responses", Value::Object(RESP_LABEL.iter().zip(s.resp.iter()).map(|(k, v)| (k.to_lowercase(), json!(v))).collect()));
        j.t("first", s.first).t("last", s.last);
        j.v("top_ips", Value::Array(s.ips.iter().take(20).map(|(i, n, l)| json!({"ip": self.ip_name(*i as usize), "level": lv_word(*l), "count": n})).collect()));
        j.s("owasp", &r.owasp).v("cve", json!(r.cves)).v("attack", json!(r.attack));
        if let Some(k) = &r.kev {
            j.v("kev", json!({"date_added": k.date_added, "product": k.product, "ransomware": k.ransomware}));
        }
        j.s("rule_file", &r.path).v("references", json!(r.references));
        j.take()
    }

    pub(super) fn affected_json(&self, x: &Affected) -> Map<String, Value> {
        let mut j = J::default();
        j.s("scope", if x.path.is_none() { "host" } else { "endpoint" }).s("url.domain", self.s(x.host));
        if let Some(p) = x.path {
            j.s("url.path", &self.a.paths[p as usize].path);
        }
        j.s("max_level", lv_word(x.max)).n("alerts", x.alerts as i64).n("succeeded", x.succeeded as i64).n("ips", x.ips.len() as i64);
        let mut ips: Vec<(&u32, &u32)> = x.ips.iter().collect();
        ips.sort_by(|a, b| self.a.ips[*b.0 as usize].level.cmp(&self.a.ips[*a.0 as usize].level).then(b.1.cmp(a.1)).then(self.a.ips[*a.0 as usize].addr.cmp(&self.a.ips[*b.0 as usize].addr)));
        j.v("top_ips", Value::Array(ips.iter().take(20).map(|(i, c)| json!({"ip": self.ip_name(**i as usize), "requests": c})).collect()));
        let mut rs: Vec<(&u32, &u32)> = x.rules.iter().collect();
        rs.sort_by(|a, b| b.1.cmp(a.1).then(self.rules[*a.0 as usize].id.cmp(&self.rules[*b.0 as usize].id)));
        j.v("top_rules", Value::Array(rs.iter().take(20).map(|(r, c)| json!({"id": self.rules[**r as usize].id, "requests": c})).collect()));
        j.t("first", x.first).t("last", x.last);
        j.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_and_empty_values() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_796_083_200), "2026-12-01T00:00:00Z");
        let mut j = J::default();
        j.s("a", "").s("b", "-").s("c", "x").n("d", -1).n("e", 0).v("f", json!([])).t("g", i64::MAX).lvl("irtex.", 3);
        let m = j.take();
        let keys: Vec<&str> = m.keys().map(|k| k.as_str()).collect();
        assert_eq!(keys, ["c", "e", "irtex.level", "event.severity"]);
        assert_eq!(m["irtex.level"], "high");
        assert_eq!(m["event.severity"], 3);
    }
}
