//! Rules: Sigma-format YAML files (logsource category webserver or proxy) with an optional
//! `irtex:` block. Loading, condition parsing and compiling into atoms.
//!
//! An atom is one field test (field + modifiers + values). Atoms on string fields are checked
//! once per distinct value (see matcher.rs); a rule's condition is a boolean tree over atoms.

use crate::matcher::{Matcher, Op, Src, View};
use anyhow::{anyhow, bail, Result};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "informational" | "info" | "i" => Level::Info,
            "low" | "l" => Level::Low,
            "medium" | "med" | "m" => Level::Medium,
            "high" | "h" => Level::High,
            "critical" | "crit" | "c" => Level::Critical,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        ["informational", "low", "medium", "high", "critical"][self as usize]
    }
    pub fn short(self) -> &'static str {
        ["info", "low", "med", "high", "crit"][self as usize]
    }
    pub fn upper(self) -> &'static str {
        ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"][self as usize]
    }
    pub fn from_u8(v: u8) -> Level {
        match v {
            0 => Level::Info,
            1 => Level::Low,
            2 => Level::Medium,
            3 => Level::High,
            _ => Level::Critical,
        }
    }
    pub fn down(self, n: u8) -> Level {
        Level::from_u8((self as u8).saturating_sub(n))
    }
    pub fn up(self, n: u8) -> Level {
        Level::from_u8(((self as u8) + n).min(4))
    }
}

/// How the server answered, after catch-all pages are taken out of 2xx.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Resp {
    Success = 0,  // 2xx with real content
    SoftPage = 1, // 2xx with the site's catch-all / default page (a soft 404)
    Redirect = 2, // 3xx
    Denied = 3,   // 401, 403, 407
    NotFound = 4, // 404, 410
    Rejected = 5, // other 4xx
    Error = 6,    // 5xx
    Unknown = 7,  // not logged
}
pub const RESP_NAMES: [&str; 8] = ["success", "softpage", "redirect", "denied", "notfound", "rejected", "error", "unknown"];
pub const RESP_LABEL: [&str; 8] = ["SUCCESS", "SOFT-404", "REDIRECT", "DENIED", "NOT-FOUND", "REJECTED", "SERVER-ERROR", "UNKNOWN"];

pub fn resp_of(status: u16, soft: bool) -> Resp {
    match status {
        200..=299 => {
            if soft {
                Resp::SoftPage
            } else {
                Resp::Success
            }
        }
        300..=399 => Resp::Redirect,
        401 | 403 | 407 => Resp::Denied,
        404 | 410 => Resp::NotFound,
        400..=499 => Resp::Rejected,
        500..=599 => Resp::Error,
        _ => Resp::Unknown,
    }
}

/// Phases, in the order findings are reported. Also used to pick the label of a request.
pub const CATEGORIES: [&str; 11] = ["ioc", "webshell", "exfil", "collection", "exploit", "creds", "agentic", "c2", "recon", "info", "other"];

pub fn category_rank(c: &str) -> usize {
    CATEGORIES.iter().position(|x| *x == c).unwrap_or(CATEGORIES.len())
}

pub fn category_title(c: &str) -> &'static str {
    match c {
        "ioc" => "Threat intel match",
        "webshell" => "Webshell / persistence",
        "exfil" => "Data exfiltration",
        "collection" => "Data collection",
        "exploit" => "Exploitation",
        "creds" => "Credential access",
        "agentic" => "AI agent behaviour",
        "c2" => "Command and control / tunnel",
        "recon" => "Reconnaissance",
        "info" => "Context",
        _ => "Other",
    }
}

#[derive(Clone, Debug)]
pub enum Expr {
    Atom(u32),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Const(bool),
}

impl Expr {
    pub fn eval(&self, t: &dyn Fn(u32) -> bool) -> bool {
        match self {
            Expr::Atom(a) => t(*a),
            Expr::And(v) => v.iter().all(|e| e.eval(t)),
            Expr::Or(v) => v.iter().any(|e| e.eval(t)),
            Expr::Not(e) => !e.eval(t),
            Expr::Const(b) => *b,
        }
    }
    /// Whether some request could make this `want`: a test of a field web logs never have is
    /// a constant, so a rule built only on such tests can never match.
    pub fn can_be(&self, want: bool) -> bool {
        match self {
            Expr::Atom(_) => true,
            Expr::Const(b) => *b == want,
            Expr::Not(e) => e.can_be(!want),
            Expr::And(v) if want => v.iter().all(|e| e.can_be(true)),
            Expr::And(v) => v.iter().any(|e| e.can_be(false)),
            Expr::Or(v) if want => v.iter().any(|e| e.can_be(true)),
            Expr::Or(v) => v.iter().all(|e| e.can_be(false)),
        }
    }
    pub fn atoms(&self, out: &mut Vec<u32>) {
        match self {
            Expr::Atom(a) => out.push(*a),
            Expr::And(v) | Expr::Or(v) => v.iter().for_each(|e| e.atoms(out)),
            Expr::Not(e) => e.atoms(out),
            Expr::Const(_) => {}
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct KevInfo {
    pub cve: String,
    pub date_added: String,
    pub product: String,
    pub ransomware: bool,
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub uuid: String,
    pub title: String,
    pub description: String,
    pub level: Level,
    pub status: String,
    pub ruleset: String,
    pub framework: String,
    pub path: String,
    pub author: String,
    pub tags: Vec<String>,
    pub category: String,
    pub owasp: String,
    pub cves: Vec<String>,
    pub kev: Option<KevInfo>,
    pub attack: Vec<String>,
    pub response: [Option<Level>; 8],
    pub fixed: bool,
    pub priority: i32,
    pub references: Vec<String>,
    pub falsepositives: Vec<String>,
    pub cond: Expr,
    pub behavior: bool,
    /// only tests who asks (user agent, IP, referrer, host, user), not what was asked
    pub client_only: bool,
    /// logsource category: webserver or proxy
    pub logsource: String,
    /// log formats the rule applies to (bit per FMT_*); 0 = all
    pub formats: u16,
}

impl Rule {
    /// The severity of a request this rule matched, given how the server answered.
    pub fn effective(&self, r: Resp) -> Level {
        if let Some(l) = self.response[r as usize] {
            return l;
        }
        if self.fixed || self.level == Level::Info {
            return self.level;
        }
        let l = match r {
            Resp::Success | Resp::Error | Resp::Unknown => self.level,
            Resp::Redirect => self.level.down(1).max(Level::Low),
            Resp::Denied | Resp::NotFound | Resp::SoftPage | Resp::Rejected => Level::Low,
        };
        // a KEV exploit known to be used by ransomware that got a real answer: one level up
        if r == Resp::Success && self.kev.as_ref().map(|k| k.ransomware).unwrap_or(false) {
            return l.up(1);
        }
        l
    }
}

/// One field test, before it is handed to a per-field matcher.
#[derive(Clone, Debug)]
pub struct AtomDef {
    pub src: Src,
    pub view: View,
    pub matcher: Matcher,
}

pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub atoms: Vec<AtomDef>,
    pub warnings: Vec<String>,
    pub skipped: usize,
}

// ------------------------------------------------------------- loading ----

pub fn load_kev(path: &Path) -> HashMap<String, KevInfo> {
    let mut m = HashMap::new();
    let Ok(txt) = crate::util::read_text(path) else { return m };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else { return m };
    if let Some(a) = v.get("vulnerabilities").and_then(|x| x.as_array()) {
        for x in a {
            let cve = x.get("cveID").and_then(|s| s.as_str()).unwrap_or("").to_ascii_uppercase();
            if cve.is_empty() {
                continue;
            }
            let g = |k: &str| x.get(k).and_then(|s| s.as_str()).unwrap_or("").to_string();
            m.insert(
                cve.clone(),
                KevInfo { cve, date_added: g("dateAdded"), product: format!("{} {}", g("vendorProject"), g("product")), ransomware: g("knownRansomwareCampaignUse") == "Known" },
            );
        }
    }
    m
}

fn yaml_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn yaml_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(s)) => s.iter().filter_map(yaml_str).collect(),
        Some(x) => yaml_str(x).into_iter().collect(),
        None => vec![],
    }
}

fn field_of(name: &str) -> Option<(Src, View)> {
    let n = name.trim().to_ascii_lowercase();
    Some(match n.as_str() {
        "cs-uri-query" | "c-uri-query" | "uri-query" | "uri_query" | "url.query" | "query" | "query_string" => (Src::Url, View::Query),
        "cs-uri-stem" | "c-uri-stem" | "uri-stem" | "uri_stem" | "uri_path" | "url.path" | "path" | "cs-uri-path" => (Src::Url, View::Path),
        "c-uri" | "cs-uri" | "uri" | "url" | "request" | "request_url" | "cs-url" | "url.original" | "url.full" | "request_uri" => (Src::Url, View::Full),
        "c-uri-extension" | "cs-uri-extension" | "uri-extension" | "url.extension" => (Src::Url, View::Ext),
        "cs-user-agent" | "c-useragent" | "user-agent" | "useragent" | "cs(user-agent)" | "http_user_agent" | "user_agent" | "user_agent.original" => (Src::Ua, View::Full),
        "cs-referer" | "cs-referrer" | "referer" | "referrer" | "cs(referer)" | "http_referer" => (Src::Ref, View::Full),
        "cs-host" | "r-dns" | "host" | "cs(host)" | "dst_host" | "url.domain" | "destination.domain" => (Src::Host, View::Full),
        "cs-method" | "method" | "http_method" | "request_method" | "http.request.method" => (Src::Method, View::Full),
        "sc-status" | "status" | "status_code" | "http_status" | "http.response.status_code" => (Src::Status, View::Full),
        "cs-username" | "user" | "username" | "user.name" | "remote_user" => (Src::User, View::Full),
        "c-ip" | "src_ip" | "client_ip" | "clientip" | "source.ip" | "src" | "client.ip" => (Src::Ip, View::Full),
        "x-forwarded-for" | "cs(x-forwarded-for)" | "xff" => (Src::Xff, View::Full),
        "sc-bytes" | "bytes" | "response_size" | "http.response.body.bytes" => (Src::Bytes, View::Full),
        "cs-bytes" | "request_size" => (Src::CsBytes, View::Full),
        "time-taken" | "duration_ms" | "time_taken" => (Src::TimeTaken, View::Full),
        "sc-substatus" | "substatus" => (Src::SubStatus, View::Full),
        "sc-win32-status" | "win32-status" | "win32_status" => (Src::Win32, View::Full),
        _ => return None,
    })
}

/// Turns a Sigma value with * and ? wildcards into a regex. `anchor` adds ^ and $.
fn glob_to_regex(v: &str, start: bool, end: bool, cased: bool) -> String {
    let mut r = String::new();
    if !cased {
        r.push_str("(?i)");
    }
    r.push_str("(?s)");
    if start {
        r.push('^');
    }
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some('*') | Some('?') | Some('\\') => {
                    let n = chars.next().unwrap();
                    r.push_str(&regex::escape(&n.to_string()));
                }
                _ => r.push_str("\\\\"),
            },
            '*' => r.push_str(".*"),
            '?' => r.push('.'),
            _ => r.push_str(&regex::escape(&c.to_string())),
        }
    }
    if end {
        r.push('$');
    }
    r
}

fn has_wildcard(v: &str) -> bool {
    let b = v.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'*' || b[i] == b'?' {
            return true;
        }
        i += 1;
    }
    false
}

fn unescape_sigma(v: &str) -> String {
    v.replace("\\*", "*").replace("\\?", "?").replace("\\\\", "\\")
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[(n >> 18) as usize & 63] as char);
        o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    o
}

/// The three base64 forms of a value at the three possible offsets (Sigma base64offset).
fn b64_offsets(v: &str) -> Vec<String> {
    let s = v.as_bytes();
    let starts = [0usize, 2, 3];
    let ends = [0usize, 3, 2];
    (0..3)
        .map(|i| {
            let mut pre = vec![b'A'; i];
            pre.extend_from_slice(s);
            let enc = b64(&pre);
            let from = starts[i];
            let cut = ends[(i + s.len()) % 3];
            let to = enc.len().saturating_sub(cut);
            enc.get(from..to.max(from)).unwrap_or("").to_string()
        })
        .filter(|x| !x.is_empty())
        .collect()
}

struct Compiler<'a> {
    atoms: &'a mut Vec<AtomDef>,
    warnings: Vec<String>,
    srcs: HashSet<Src>,
    unsupported: bool,
}

impl<'a> Compiler<'a> {
    fn atom(&mut self, src: Src, view: View, m: Matcher) -> Expr {
        self.srcs.insert(src);
        self.atoms.push(AtomDef { src, view, matcher: m });
        Expr::Atom((self.atoms.len() - 1) as u32)
    }

    /// One `field|mods: values` entry.
    fn field(&mut self, key: &str, val: &Value) -> Result<Expr> {
        let mut parts = key.split('|');
        let fname = parts.next().unwrap_or("");
        let mods: Vec<String> = parts.map(|s| s.trim().to_ascii_lowercase()).collect();
        let values: Vec<Option<String>> = match val {
            Value::Array(s) => s.iter().map(yaml_str).collect(),
            Value::Null => vec![None],
            v => vec![yaml_str(v)],
        };
        let Some((src, view)) = (if fname.is_empty() { Some((Src::Keyword, View::Full)) } else { field_of(fname) }) else {
            // a field these logs never have: the test can never be true
            self.warnings.push(format!("field not in web logs: {}", fname));
            return Ok(Expr::Const(false));
        };
        let has = |m: &str| mods.iter().any(|x| x == m);
        for m in &mods {
            if !matches!(
                m.as_str(),
                "contains" | "startswith" | "endswith" | "all" | "re" | "i" | "m" | "s" | "cidr" | "cased" | "exists" | "gt" | "gte" | "lt" | "lte" | "base64" | "base64offset" | "windash"
            ) {
                self.unsupported = true;
                bail!("modifier |{} not supported", m);
            }
        }
        if has("exists") {
            let want = values.first().cloned().flatten().map(|s| s == "true").unwrap_or(true);
            return Ok(self.atom(src, view, Matcher::Exists(want)));
        }
        if let Some(cmp) = ["gt", "gte", "lt", "lte"].iter().find(|c| has(c)) {
            let v: f64 = values.first().cloned().flatten().and_then(|s| s.parse().ok()).ok_or_else(|| anyhow!("numeric value"))?;
            return Ok(self.atom(src, view, Matcher::Num(cmp.to_string(), v)));
        }
        if has("cidr") {
            let nets: Vec<crate::net::Net> = values.iter().flatten().filter_map(|s| crate::net::Net::parse(s)).collect();
            return Ok(self.atom(src, view, Matcher::Cidr(nets)));
        }
        let all = has("all");
        let cased = has("cased");
        if has("re") {
            let mut flags = String::new();
            if has("i") {
                flags.push('i');
            }
            if has("m") {
                flags.push('m');
            }
            if has("s") {
                flags.push('s');
            }
            let res: Vec<String> = values.iter().flatten().map(|r| if flags.is_empty() { r.clone() } else { format!("(?{}){}", flags, r) }).collect();
            return Ok(self.atom(src, view, Matcher::Re { res, all }));
        }
        // Sigma keywords (values without a field) are searched anywhere in the record
        let op = if has("contains") || (src == Src::Keyword && !has("startswith") && !has("endswith")) {
            Op::Contains
        } else if has("startswith") {
            Op::StartsWith
        } else if has("endswith") {
            Op::EndsWith
        } else {
            Op::Equals
        };
        if values.iter().any(|v| v.is_none()) && values.len() == 1 {
            return Ok(self.atom(src, view, Matcher::Null));
        }
        let mut lits: Vec<String> = Vec::new();
        let mut res: Vec<String> = Vec::new();
        for v in values.into_iter().flatten() {
            let variants: Vec<String> = if has("base64offset") {
                b64_offsets(&v)
            } else if has("base64") {
                vec![b64(v.as_bytes())]
            } else if has("windash") {
                let mut x = vec![v.clone()];
                if v.contains(" -") {
                    x.push(v.replace(" -", " /"));
                }
                x
            } else {
                vec![v]
            };
            // IIS logs a space in the user agent as +, and IRTEX reads + back as a space: a user
            // agent value with a + is also tested with a space there
            let variants: Vec<String> = if src == Src::Ua && !has("re") {
                variants.into_iter().flat_map(|v| if v.contains('+') { vec![v.replace('+', " "), v] } else { vec![v] }).collect()
            } else {
                variants
            };
            for v in variants {
                if has_wildcard(&v) {
                    let (s, e) = match op {
                        Op::Contains => (false, false),
                        Op::StartsWith => (true, false),
                        Op::EndsWith => (false, true),
                        Op::Equals => (true, true),
                    };
                    res.push(glob_to_regex(&v, s, e, cased));
                } else {
                    lits.push(unescape_sigma(&v));
                }
            }
        }
        if !res.is_empty() && !all {
            // wildcards and plain values in one list: OR of a literal atom and a regex atom
            let mut ors = Vec::new();
            if !lits.is_empty() {
                ors.push(self.atom(src, view, Matcher::Lit { op, values: lits, all: false, cased }));
            }
            ors.push(self.atom(src, view, Matcher::Re { res, all: false }));
            return Ok(if ors.len() == 1 { ors.pop().unwrap() } else { Expr::Or(ors) });
        }
        if !res.is_empty() && all {
            let mut ands = Vec::new();
            if !lits.is_empty() {
                ands.push(self.atom(src, view, Matcher::Lit { op, values: lits, all: true, cased }));
            }
            ands.push(self.atom(src, view, Matcher::Re { res, all: true }));
            return Ok(Expr::And(ands));
        }
        Ok(self.atom(src, view, Matcher::Lit { op, values: lits, all, cased }))
    }

    fn selection(&mut self, v: &Value) -> Result<Expr> {
        match v {
            Value::Object(m) => {
                let mut ands = Vec::new();
                for (k, val) in m {
                    let k = k.clone();
                    ands.push(self.field(&k, val)?);
                }
                Ok(if ands.len() == 1 { ands.pop().unwrap() } else { Expr::And(ands) })
            }
            Value::Array(s) => {
                if s.iter().all(|x| !x.is_object()) {
                    // keywords
                    return self.field("", v);
                }
                let mut ors = Vec::new();
                for x in s {
                    ors.push(self.selection(x)?);
                }
                Ok(Expr::Or(ors))
            }
            Value::String(_) | Value::Number(_) => self.field("", v),
            _ => bail!("unsupported detection item"),
        }
    }
}

// ---------------------------------------------------------- conditions ----

#[derive(Debug, Clone, PartialEq)]
enum CTok {
    LP,
    RP,
    And,
    Or,
    Not,
    OneOf,
    AllOf,
    Ident(String),
}

fn lex(c: &str) -> Result<Vec<CTok>> {
    let mut out = Vec::new();
    let s = c.replace('(', " ( ").replace(')', " ) ");
    let w: Vec<&str> = s.split_whitespace().collect();
    let mut i = 0;
    while i < w.len() {
        let x = w[i];
        let lx = x.to_ascii_lowercase();
        match lx.as_str() {
            "(" => out.push(CTok::LP),
            ")" => out.push(CTok::RP),
            "and" => out.push(CTok::And),
            "or" => out.push(CTok::Or),
            "not" => out.push(CTok::Not),
            "|" => bail!("aggregation conditions are not supported"),
            _ => {
                if i + 1 < w.len() && w[i + 1].eq_ignore_ascii_case("of") {
                    if lx == "all" {
                        out.push(CTok::AllOf);
                    } else if lx.parse::<u32>().is_ok() || lx == "any" {
                        out.push(CTok::OneOf);
                    } else {
                        bail!("bad condition near {}", x);
                    }
                    i += 2;
                    continue;
                }
                out.push(CTok::Ident(x.to_string()));
            }
        }
        i += 1;
    }
    Ok(out)
}

struct CondParser<'a> {
    t: Vec<CTok>,
    p: usize,
    sels: &'a BTreeMap<String, Expr>,
}

impl<'a> CondParser<'a> {
    fn peek(&self) -> Option<&CTok> {
        self.t.get(self.p)
    }
    fn or(&mut self) -> Result<Expr> {
        let mut v = vec![self.and()?];
        while self.peek() == Some(&CTok::Or) {
            self.p += 1;
            v.push(self.and()?);
        }
        Ok(if v.len() == 1 { v.pop().unwrap() } else { Expr::Or(v) })
    }
    fn and(&mut self) -> Result<Expr> {
        let mut v = vec![self.not()?];
        while self.peek() == Some(&CTok::And) {
            self.p += 1;
            v.push(self.not()?);
        }
        Ok(if v.len() == 1 { v.pop().unwrap() } else { Expr::And(v) })
    }
    fn not(&mut self) -> Result<Expr> {
        if self.peek() == Some(&CTok::Not) {
            self.p += 1;
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.prim()
    }
    fn matching(&self, pat: &str) -> Vec<Expr> {
        let names: Vec<&String> = if pat == "them" {
            self.sels.keys().filter(|k| !k.starts_with('_')).collect()
        } else if let Some(pre) = pat.strip_suffix('*') {
            self.sels.keys().filter(|k| k.starts_with(pre)).collect()
        } else {
            self.sels.keys().filter(|k| k.as_str() == pat).collect()
        };
        names.into_iter().map(|n| self.sels[n].clone()).collect()
    }
    fn prim(&mut self) -> Result<Expr> {
        let t = self.peek().cloned().ok_or_else(|| anyhow!("condition ends early"))?;
        self.p += 1;
        match t {
            CTok::LP => {
                let e = self.or()?;
                if self.peek() != Some(&CTok::RP) {
                    bail!("missing )");
                }
                self.p += 1;
                Ok(e)
            }
            CTok::OneOf | CTok::AllOf => {
                let Some(CTok::Ident(pat)) = self.peek().cloned() else { bail!("'of' needs a name") };
                self.p += 1;
                let v = self.matching(&pat);
                if v.is_empty() {
                    bail!("no selection matches {}", pat);
                }
                Ok(if t == CTok::OneOf { Expr::Or(v) } else { Expr::And(v) })
            }
            CTok::Ident(n) => self.sels.get(&n).cloned().ok_or_else(|| anyhow!("unknown selection {}", n)),
            _ => bail!("unexpected token in condition"),
        }
    }
}

// ----------------------------------------------------------- the rule ----

fn derive_category(tags: &[String], title: &str, ruleset: &str) -> String {
    let t = title.to_ascii_lowercase();
    let has = |p: &str| tags.iter().any(|x| x.starts_with(p));
    if has("attack.t1505") || t.contains("webshell") || t.contains("web shell") {
        "webshell".into()
    } else if has("attack.exfiltration") || has("attack.t1041") || has("attack.t1567") || has("attack.t1048") {
        "exfil".into()
    } else if has("attack.collection") || has("attack.t1119") || has("attack.t1213") || has("attack.t1530") || has("attack.t1005") {
        "collection".into()
    } else if has("attack.command-and-control") || has("attack.command_and_control") || has("attack.t1071") || has("attack.t1572") || has("attack.t1090") {
        "c2".into()
    } else if has("attack.credential-access") || has("attack.credential_access") || has("attack.t1110") || has("attack.t1552") {
        "creds".into()
    } else if has("attack.initial-access") || has("attack.initial_access") || has("attack.t1190") || has("cve.") || has("attack.execution") || has("attack.persistence") || has("attack.privilege") {
        "exploit".into()
    } else if has("attack.reconnaissance") || has("attack.discovery") || has("attack.t1595") || has("attack.t1592") || has("attack.resource-development") {
        if ruleset == "threatdefence" {
            "agentic".into()
        } else {
            "recon".into()
        }
    } else if ruleset == "threatdefence" {
        "agentic".into()
    } else {
        "exploit".into()
    }
}

fn derive_owasp(category: &str, title: &str, cves: &[String]) -> String {
    let t = title.to_ascii_lowercase();
    let w = |k: &[&str]| k.iter().any(|x| t.contains(x));
    if w(&["sql", "command injection", "code injection", "xss", "cross-site", "template injection", "ssti", "ldap injection", "xxe", "ognl", "expression", "rce", "remote code", "injection"]) {
        "A03 Injection".into()
    } else if w(&["ssrf", "server-side request", "server side request"]) {
        "A10 SSRF".into()
    } else if w(&["traversal", "lfi", "local file", "idor", "directory listing"]) {
        "A01 Broken Access Control".into()
    } else if w(&["deserializ", "viewstate", "jndi", "log4"]) {
        "A08 Integrity Failures".into()
    } else if w(&["brute", "password", "login", "credential", "jwt", "token", "auth bypass", "authentication bypass"]) {
        "A07 Auth Failures".into()
    } else if !cves.is_empty() {
        "A06 Vulnerable Components".into()
    } else if w(&["config", "debug", ".env", "backup", "exposed", "phpinfo", "git"]) {
        "A05 Misconfiguration".into()
    } else if category == "webshell" {
        "A03 Injection".into()
    } else {
        String::new()
    }
}

fn find_cves(text: &str) -> Vec<String> {
    let re = regex::Regex::new(r"(?i)\bcve[-_.](\d{4})[-_.](\d{4,7})\b").unwrap();
    let mut v: Vec<String> = re.captures_iter(text).map(|c| format!("CVE-{}-{}", &c[1], &c[2])).collect();
    v.sort();
    v.dedup();
    v
}

#[allow(clippy::too_many_arguments)]
fn compile_rule(doc: &Value, path: &Path, root: &Path, atoms: &mut Vec<AtomDef>, kev: &HashMap<String, KevInfo>) -> Result<Option<Rule>> {
    let m = doc.as_object().ok_or_else(|| anyhow!("not a mapping"))?;
    let g = |k: &str| m.get(k);
    if g("correlation").is_some() {
        return Ok(None);
    }
    let Some(det) = g("detection").and_then(|d| d.as_object()) else { return Ok(None) };
    let ls = g("logsource").and_then(|l| l.as_object());
    let lsget = |k: &str| ls.and_then(|l| l.get(k)).and_then(yaml_str).unwrap_or_default().to_ascii_lowercase();
    let category = lsget("category");
    let product = lsget("product");
    let service = lsget("service");
    let ix = g("irtex").and_then(|x| x.as_object());
    let web = matches!(category.as_str(), "webserver" | "proxy" | "web" | "") && (category != "" || ix.is_some());
    if !web || (!product.is_empty() && !matches!(product.as_str(), "apache" | "nginx" | "iis" | "windows" | "linux" | "")) || (!service.is_empty() && category.is_empty()) {
        return Ok(None);
    }
    let rel = path.strip_prefix(root).unwrap_or(path);
    let ruleset = rel.components().next().map(|c| c.as_os_str().to_string_lossy().to_string()).unwrap_or_else(|| "local".into());
    let framework = if ruleset == "threatdefence" {
        rel.components().nth(1).map(|c| c.as_os_str().to_string_lossy().to_string()).unwrap_or_default()
    } else {
        String::new()
    };
    let title = g("title").and_then(yaml_str).unwrap_or_default();
    let tags: Vec<String> = yaml_list(g("tags")).into_iter().map(|t| t.to_ascii_lowercase()).collect();
    let ixg = |k: &str| ix.and_then(|x| x.get(k));
    let level = g("level").and_then(yaml_str).and_then(|s| Level::parse(&s)).unwrap_or(Level::Medium);

    // selections, then the condition
    let mut comp = Compiler { atoms, warnings: vec![], srcs: HashSet::new(), unsupported: false };
    let mut sels: BTreeMap<String, Expr> = BTreeMap::new();
    for (k, v) in det {
        let k = k.clone();
        if k == "condition" || k == "timeframe" {
            continue;
        }
        sels.insert(k, comp.selection(v)?);
    }
    let conds: Vec<String> = yaml_list(det.get("condition"));
    if conds.is_empty() {
        bail!("no condition");
    }
    let mut ors = Vec::new();
    for c in &conds {
        let mut p = CondParser { t: lex(c)?, p: 0, sels: &sels };
        let e = p.or()?;
        if p.p != p.t.len() {
            bail!("trailing tokens in condition");
        }
        ors.push(e);
    }
    let cond = if ors.len() == 1 { ors.pop().unwrap() } else { Expr::Or(ors) };
    if !cond.can_be(true) {
        // e.g. a rule on the request's Content-Type header, which access logs do not record
        let why = if comp.warnings.is_empty() { "its condition is never true".to_string() } else { comp.warnings.join(", ") };
        bail!("left out, it can never match in web access logs: {why}");
    }

    let stem = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let id = ixg("id").and_then(yaml_str).unwrap_or(stem);
    let mut cves = yaml_list(ixg("cve"));
    cves.extend(find_cves(&format!("{} {} {}", title, tags.join(" "), path.display())));
    cves.iter_mut().for_each(|c| *c = c.to_ascii_uppercase());
    cves.sort();
    cves.dedup();
    let category_s = ixg("category").and_then(yaml_str).unwrap_or_else(|| derive_category(&tags, &title, &ruleset));
    let owasp = ixg("owasp").and_then(yaml_str).unwrap_or_else(|| derive_owasp(&category_s, &title, &cves));
    let mut response: [Option<Level>; 8] = [None; 8];
    if let Some(Value::Object(r)) = ixg("response") {
        for (k, v) in r {
            let k = k.clone().to_ascii_lowercase();
            let lv = yaml_str(v).and_then(|s| Level::parse(&s));
            let keys: Vec<usize> = match k.as_str() {
                "notfound" => vec![Resp::NotFound as usize, Resp::SoftPage as usize],
                "denied" => vec![Resp::Denied as usize, Resp::Rejected as usize],
                "other" => vec![Resp::Redirect as usize, Resp::Denied as usize, Resp::NotFound as usize, Resp::SoftPage as usize, Resp::Rejected as usize],
                _ => RESP_NAMES.iter().position(|x| *x == k).into_iter().collect(),
            };
            for i in keys {
                response[i] = lv;
            }
        }
    }
    // A rule that tests the answer itself, or only who is asking, keeps its level whatever the answer.
    let only_client = comp.srcs.iter().all(|s| matches!(s, Src::Ua | Src::Ip | Src::Xff | Src::Ref | Src::Host | Src::User));
    let fixed = ixg("fixed").and_then(|v| v.as_bool()).unwrap_or(comp.srcs.contains(&Src::Status) || only_client);
    let kevi = cves.iter().find_map(|c| kev.get(c)).cloned();
    let attack: Vec<String> = tags.iter().filter(|t| t.starts_with("attack.t")).map(|t| t[7..].to_ascii_uppercase()).collect();
    let prio_default = match ruleset.as_str() {
        "irtex" => 50,
        "threatdefence" => 40,
        "sigmahq" => 30,
        "crs" => 10,
        _ => 45,
    } + if cves.is_empty() { 0 } else { 10 };
    let rule = Rule {
        id,
        uuid: g("id").and_then(yaml_str).unwrap_or_default(),
        title,
        description: g("description").and_then(yaml_str).unwrap_or_default().trim().to_string(),
        level: ixg("level").and_then(yaml_str).and_then(|s| Level::parse(&s)).unwrap_or(level),
        status: g("status").and_then(yaml_str).unwrap_or_else(|| "stable".into()),
        ruleset,
        framework,
        path: rel.display().to_string(),
        author: g("author").and_then(yaml_str).unwrap_or_default(),
        tags,
        category: category_s,
        owasp,
        cves,
        kev: kevi,
        attack,
        response,
        fixed,
        priority: ixg("priority").and_then(|v| v.as_i64()).map(|v| v as i32).unwrap_or(prio_default),
        references: yaml_list(g("references")),
        falsepositives: yaml_list(g("falsepositives")),
        cond,
        behavior: false,
        client_only: only_client,
        logsource: if category.is_empty() { "webserver".into() } else { category.clone() },
        formats: yaml_list(ixg("formats")).iter().fold(0u16, |m, f| m | format_bits(f)),
    };
    Ok(Some(rule))
}

/// Bits for a format name in `irtex.formats` (see FMT_* in event.rs).
pub fn format_bits(f: &str) -> u16 {
    use crate::event::*;
    let b = |x: &[u8]| x.iter().fold(0u16, |m, i| m | 1 << i);
    match f.trim().to_ascii_lowercase().as_str() {
        "iis" | "w3c" => b(&[FMT_W3C, FMT_HTTPERR]),
        "httperr" => b(&[FMT_HTTPERR]),
        "cloudfront" => b(&[FMT_CLOUDFRONT]),
        "apache" | "nginx" | "ncsa" | "clf" => b(&[FMT_COMBINED, FMT_COMMON, FMT_VHOST]),
        "combined" => b(&[FMT_COMBINED]),
        "common" => b(&[FMT_COMMON]),
        "vhost" => b(&[FMT_VHOST]),
        "iso" | "extl" => b(&[FMT_ISO_CUSTOM]),
        "json" => b(&[FMT_JSON]),
        "alb" => b(&[FMT_ALB]),
        "elb" => b(&[FMT_ELB]),
        "haproxy" => b(&[FMT_HAPROXY]),
        _ => 0,
    }
}

pub fn yaml_files(root: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = walkdir::WalkDir::new(root)
        .follow_links(true)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.path().to_path_buf())
        .filter(|p| matches!(p.extension().and_then(|x| x.to_str()), Some("yml") | Some("yaml")))
        .collect();
    v.sort();
    v
}

/// Loads every web rule under `root`.
pub fn load_rules(root: &Path, kev: &HashMap<String, KevInfo>) -> RuleSet {
    let mut atoms = Vec::new();
    let mut rules = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped = 0;
    for f in yaml_files(root) {
        if f.file_name().map(|n| n.to_string_lossy().starts_with('_')).unwrap_or(false) {
            continue;
        }
        let Ok(txt) = crate::util::read_text(&f) else { continue };
        load_text(&txt, &f, root, kev, &mut atoms, &mut rules, &mut warnings, &mut skipped);
    }
    // the same id twice (a rule copied into two folders): keep the first
    let mut seen = HashSet::new();
    rules.retain(|r| r.uuid.is_empty() || seen.insert(r.uuid.clone()));
    RuleSet { rules, atoms, warnings, skipped }
}

/// Compiles the rules in one YAML text (one or more documents) read from `f`.
#[allow(clippy::too_many_arguments)]
fn load_text(txt: &str, f: &Path, root: &Path, kev: &HashMap<String, KevInfo>, atoms: &mut Vec<AtomDef>, rules: &mut Vec<Rule>, warnings: &mut Vec<String>, skipped: &mut usize) {
    // the parser's budget (events, nesting, alias expansion) keeps a hostile rule file from
    // using up memory or time; a file that does not parse is skipped as a whole
    let docs: Vec<Value> = match serde_saphyr::from_multiple(txt) {
        Ok(d) => d,
        Err(e) => {
            let first = e.to_string().lines().next().unwrap_or_default().to_string();
            warnings.push(format!("{}: YAML error: {}", f.display(), crate::util::printable(&first)));
            *skipped += 1;
            return;
        }
    };
    for v in docs {
        let mark = atoms.len();
        match compile_rule(&v, f, root, atoms, kev) {
            Ok(Some(r)) => rules.push(r),
            Ok(None) => atoms.truncate(mark),
            Err(e) => {
                atoms.truncate(mark);
                *skipped += 1;
                warnings.push(format!("{}: {}", f.display(), e));
            }
        }
    }
}

/// Compiles one rule file's text, for the fuzz tests (`fuzz/`): the number of rules it gives.
#[doc(hidden)]
pub fn compile_for_fuzz(txt: &str) -> usize {
    let (mut atoms, mut rules, mut warnings, mut skipped) = (Vec::new(), Vec::new(), Vec::new(), 0);
    let root = Path::new("rules");
    load_text(txt, &root.join("fuzz/rule.yml"), root, &HashMap::new(), &mut atoms, &mut rules, &mut warnings, &mut skipped);
    rules.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn b64off() {
        // "whoami" in base64 at the three offsets, as Sigma's documentation gives them
        let v = b64_offsets("whoami");
        assert!(v.contains(&"d2hvYW1p".to_string()));
        assert!(v.iter().any(|x| x == "dob2FtaQ" || x.starts_with("3aG9hbW")));
    }
    #[test]
    fn cond() {
        let mut sels = BTreeMap::new();
        sels.insert("selection_a".to_string(), Expr::Atom(0));
        sels.insert("selection_b".to_string(), Expr::Atom(1));
        sels.insert("filter".to_string(), Expr::Atom(2));
        let mut p = CondParser { t: lex("1 of selection_* and not filter").unwrap(), p: 0, sels: &sels };
        let e = p.or().unwrap();
        assert!(e.eval(&|a| a == 1));
        assert!(!e.eval(&|a| a == 1 || a == 2));
        let mut p = CondParser { t: lex("all of them").unwrap(), p: 0, sels: &sels };
        assert!(!p.or().unwrap().eval(&|a| a == 1));
    }
    #[test]
    fn never_true_rules_are_left_out() {
        let rule = |det: &str| format!("title: t\nlogsource:\n  category: webserver\ndetection:\n{det}\nlevel: high\n");
        // only a field access logs do not have: left out
        let only = rule("  selection:\n    cs-content-type: application/octet-stream\n    cs-method: POST\n  condition: selection");
        assert_eq!(compile_for_fuzz(&only), 0);
        // the missing field only in a filter: kept
        let filter = rule("  selection:\n    cs-method: POST\n  filter:\n    cs-content-type: text/plain\n  condition: selection and not filter");
        assert_eq!(compile_for_fuzz(&filter), 1);
        // or with a field the logs have: kept
        let either = rule("  a:\n    cs-content-type: x\n  b:\n    cs-uri-stem|endswith: .jsp\n  condition: a or b");
        assert_eq!(compile_for_fuzz(&either), 1);
        let (f, t) = (Expr::Const(false), Expr::Const(true));
        assert!(!Expr::And(vec![Expr::Atom(0), f.clone()]).can_be(true));
        assert!(Expr::Not(Box::new(f.clone())).can_be(true));
        assert!(!Expr::Not(Box::new(t)).can_be(true));
        assert!(Expr::Or(vec![f, Expr::Atom(1)]).can_be(true));
    }
}
