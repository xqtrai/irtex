//! Log line parsers. Every format becomes the same `Event`.
//!
//! Formats: IIS W3C (any field order, also HTTPERR), AWS CloudFront (W3C with tabs), Apache, Nginx,
//! Tomcat and LiteSpeed (common, combined, vhost_combined, with extra fields such as
//! X-Forwarded-For or request time after the user agent, also behind a syslog prefix), Apache
//! custom with ISO time, JSON access logs (Nginx JSON, Caddy, Traefik, Cloudflare, GCP, Azure
//! Front Door / App Gateway, ECS-style), AWS ALB, AWS Classic ELB and HAProxy HTTP logs, Zeek
//! http.log (TSV with #fields, or JSON), delimited files with a header line (| ; , or tab), and
//! custom delimited formats from config/formats.yaml or --format.

use crate::event::*;
use crate::util;
use serde_json::Value;
use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClientField {
    CIp,
    XffFirst,
    XffLast,
}

#[derive(Default, Debug)]
pub struct Raw<'a> {
    pub ts: i64,
    pub ip: Cow<'a, str>,
    pub user: Cow<'a, str>,
    pub method: Cow<'a, str>,
    pub url: Cow<'a, str>,
    pub status: u16,
    pub bytes: i64,
    pub cs_bytes: i64,
    pub tt_ms: i32,
    pub ua: Cow<'a, str>,
    pub referer: Cow<'a, str>,
    pub host: Cow<'a, str>,
    pub xff: Cow<'a, str>,
    pub extra: Cow<'a, str>,
    pub substatus: i16,
    pub win32: i32,
    pub fmt: u8,
}

impl<'a> Raw<'a> {
    fn new(fmt: u8) -> Self {
        Raw { bytes: -1, cs_bytes: -1, tt_ms: -1, substatus: -1, win32: -1, fmt, ..Default::default() }
    }
}

fn is_ipish(s: &str) -> bool {
    let s = s.trim_matches(|c| c == '[' || c == ']');
    if s.is_empty() {
        return false;
    }
    let v4 = s.split('.').count() == 4 && s.bytes().all(|c| c.is_ascii_digit() || c == b'.');
    let v6 = s.contains(':') && s.bytes().all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.');
    v4 || v6
}

/// "1.2.3.4:5678" -> "1.2.3.4"; "[2001:db8::1]:443" -> "2001:db8::1"; IPv6 without brackets stays.
pub fn strip_port(s: &str) -> &str {
    let s = s.trim();
    if let Some(r) = s.strip_prefix('[') {
        if let Some(e) = r.find(']') {
            return &r[..e];
        }
    }
    if s.matches(':').count() == 1 {
        if let Some((a, p)) = s.split_once(':') {
            if p.bytes().all(|c| c.is_ascii_digit()) && a.contains('.') {
                return a;
            }
        }
    }
    s
}

fn num_i64(s: &str) -> i64 {
    s.trim().parse::<i64>().unwrap_or(-1)
}

/// Splits after the first space-separated tokens, honoring "quoted strings" with \" escapes.
#[derive(Debug)]
enum Tok<'a> {
    Q(Cow<'a, str>),
    B(&'a str),
}

fn tokenize(s: &str) -> Vec<Tok<'_>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(12);
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        if b[i] == b'"' {
            let st = i + 1;
            let mut j = st;
            let mut esc = false;
            while j < b.len() {
                if b[j] == b'\\' && j + 1 < b.len() {
                    esc = true;
                    j += 2;
                    continue;
                }
                if b[j] == b'"' {
                    break;
                }
                j += 1;
            }
            let inner = &s[st..j.min(b.len())];
            out.push(Tok::Q(if esc { Cow::Owned(unescape(inner)) } else { Cow::Borrowed(inner) }));
            i = j + 1;
        } else {
            let st = i;
            while i < b.len() && b[i] != b' ' && b[i] != b'\t' {
                i += 1;
            }
            out.push(Tok::B(&s[st..i]));
        }
    }
    out
}

/// Apache writes \" and \\, Nginx \x22; both are turned back into the character.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'"' | b'\\' => {
                    o.push(b[i + 1]);
                    i += 2;
                    continue;
                }
                b'x' if i + 3 < b.len() => {
                    if let Some(v) = std::str::from_utf8(&b[i + 2..i + 4]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                        o.push(v);
                        i += 4;
                        continue;
                    }
                }
                _ => {}
            }
        }
        o.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn split_request(req: &str) -> (Cow<'_, str>, Cow<'_, str>) {
    let r = req.trim();
    let first_sp = r.find(' ');
    match first_sp {
        Some(i) if r[..i].bytes().all(|c| c.is_ascii_alphabetic() || c == b'-' || c == b'_') && i > 0 => {
            let rest = r[i + 1..].trim();
            let url = match rest.rfind(' ') {
                Some(j) if rest[j + 1..].starts_with("HTTP/") || rest[j + 1..].starts_with("http/") => &rest[..j],
                _ => rest,
            };
            (Cow::Borrowed(&r[..i]), Cow::Borrowed(url))
        }
        _ => (Cow::Borrowed("-"), Cow::Borrowed(r)),
    }
}

/// "https://host:443/path?q" -> ("/path?q", Some("host"))
fn split_abs_url(u: &str) -> (Cow<'_, str>, Option<&str>) {
    let l = u.as_bytes();
    // compare bytes: slicing the str at a fixed index panics inside a multi-byte character
    let pre = |n: usize, p: &[u8]| l.len() > n + 1 && l[..n].eq_ignore_ascii_case(p);
    let scheme_end = if pre(7, b"http://") {
        7
    } else if pre(8, b"https://") {
        8
    } else if pre(5, b"ws://") {
        5
    } else if pre(6, b"wss://") {
        6
    } else {
        return (Cow::Borrowed(u), None);
    };
    let rest = &u[scheme_end..];
    let slash = rest.find(['/', '?']).unwrap_or(rest.len());
    let host = strip_port(&rest[..slash]);
    let path = &rest[slash..];
    (if path.is_empty() { Cow::Borrowed("/") } else { Cow::Borrowed(path) }, Some(host))
}

// ------------------------------------------------------------------ NCSA ----

pub fn parse_ncsa(line: &str) -> Option<Raw<'_>> {
    let lb = line.find(" [")? + 1;
    let rb = lb + line[lb..].find(']')?;
    let ts = util::parse_clf(line[lb + 1..rb].as_bytes())?;
    let head: Vec<&str> = line[..lb].split_whitespace().collect();
    if head.len() < 3 {
        return None;
    }
    let toks = tokenize(&line[rb + 1..]);
    let req = match toks.first() {
        Some(Tok::Q(q)) => q.clone(),
        _ => return None,
    };
    let status = match toks.get(1) {
        Some(Tok::B(s)) => s.parse::<u16>().ok()?,
        _ => return None,
    };
    let n = head.len();
    let mut r = Raw::new(FMT_COMMON);
    r.ts = ts;
    let (ip, user) = (head[n - 3], head[n - 1]);
    if n == 4 && !is_ipish(head[0]) && is_ipish(strip_port(head[1])) {
        r.host = Cow::Borrowed(strip_port(head[0]));
        r.fmt = FMT_VHOST;
    }
    r.ip = Cow::Borrowed(strip_port(ip));
    r.user = Cow::Borrowed(user);
    let (m, u) = match req {
        Cow::Borrowed(s) => split_request(s),
        Cow::Owned(s) => {
            let (m, u) = split_request(&s);
            (Cow::Owned(m.into_owned()), Cow::Owned(u.into_owned()))
        }
    };
    r.method = m;
    r.url = u;
    r.status = status;
    if let Some(Tok::B(b)) = toks.get(2) {
        r.bytes = if *b == "-" { 0 } else { num_i64(b) };
    }
    // referrer and user agent, then extra fields
    let mut q = 0;
    let mut i = 3;
    while i < toks.len() {
        match &toks[i] {
            Tok::Q(s) if q == 0 => {
                r.referer = s.clone();
                q = 1
            }
            Tok::Q(s) if q == 1 => {
                r.ua = s.clone();
                q = 2;
                if r.fmt == FMT_COMMON {
                    r.fmt = FMT_COMBINED;
                }
            }
            Tok::Q(s) => {
                let t = s.trim();
                if r.xff.is_empty() && t.bytes().any(|c| c.is_ascii_digit()) && t.split(',').all(|p| is_ipish(p.trim())) {
                    r.xff = Cow::Owned(t.replace(' ', ""));
                } else if r.host.is_empty() && q == 2 && t.contains('.') && !t.contains(' ') && !t.contains('/') && !is_ipish(t) {
                    r.host = Cow::Owned(t.to_string());
                }
            }
            Tok::B(b) if q >= 2 && r.tt_ms < 0 => {
                if b.contains('.') {
                    if let Ok(v) = b.parse::<f64>() {
                        r.tt_ms = (v * 1000.0 + 0.5) as i32;
                    }
                } else if let Ok(v) = b.parse::<i64>() {
                    r.tt_ms = (v / 1000) as i32; // %D microseconds
                }
            }
            _ => {}
        }
        i += 1;
    }
    if q < 2 {
        r.ua = Cow::Borrowed("(not logged)");
    }
    Some(r)
}

// ------------------------------------------- Apache custom, ISO time ----
// [vhost] client user yyyy-mm-dd hh:mm:ss[.mmm] +zzzz METHOD PROTOCOL status bytes ... "url" ... "ua"

pub fn parse_iso_custom(line: &str) -> Option<Raw<'_>> {
    let qpos = line.find('"')?;
    let tok: Vec<&str> = line[..qpos].split_whitespace().collect();
    let isdate = |s: &str| s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-';
    let k = if tok.len() > 3 && isdate(tok[3]) {
        3
    } else if tok.len() > 2 && isdate(tok[2]) {
        2
    } else {
        return None;
    };
    if tok.len() < k + 6 {
        return None;
    }
    let ts = util::parse_iso(format!("{}T{}{}", tok[k], tok[k + 1], tok[k + 2]).as_bytes())?;
    let mut r = Raw::new(FMT_ISO_CUSTOM);
    r.ts = ts;
    if k == 3 {
        r.host = Cow::Borrowed(strip_port(tok[0]));
    }
    r.ip = Cow::Borrowed(strip_port(tok[k - 2]));
    r.user = Cow::Borrowed(tok[k - 1]);
    r.method = Cow::Borrowed(tok[k + 3]);
    r.status = tok[k + 5].parse().ok()?;
    if let Some(b) = tok.get(k + 6) {
        r.bytes = num_i64(b);
    }
    let mut c = k + 7;
    let mut i = k + 7;
    while i + 2 < tok.len() {
        if matches!(tok[i], "-" | "+" | "X") {
            if let (Ok(t1), Ok(t2)) = (tok[i + 1].parse::<i64>(), tok[i + 2].parse::<i64>()) {
                if t2 / 1_000_000 == t1 {
                    r.tt_ms = (t2 / 1000) as i32;
                    c = i + 3;
                    break;
                }
            }
        }
        i += 1;
    }
    for t in tok.iter().skip(c) {
        if t.bytes().any(|c| c.is_ascii_digit()) && t.contains(['.', ':']) && t.split(',').all(is_ipish) {
            r.xff = Cow::Borrowed(t);
            break;
        }
    }
    let toks = tokenize(&line[qpos..]);
    let qs: Vec<Cow<str>> = toks.into_iter().filter_map(|t| if let Tok::Q(q) = t { Some(q) } else { None }).collect();
    if qs.is_empty() {
        return None;
    }
    let url0 = qs[0].clone();
    r.url = match &url0 {
        Cow::Borrowed(s) if s.contains(' ') => split_request(s).1,
        Cow::Owned(s) if s.contains(' ') => Cow::Owned(split_request(s).1.into_owned()),
        _ => url0,
    };
    r.ua = if qs.len() >= 2 { qs[qs.len() - 1].clone() } else { Cow::Borrowed("(not logged)") };
    for q in qs.iter().skip(1).take(qs.len().saturating_sub(2)) {
        if r.referer.is_empty() && (q.starts_with("http://") || q.starts_with("https://")) {
            r.referer = q.clone();
        } else if r.xff.is_empty() && q.bytes().any(|c| c.is_ascii_digit()) && q.split(',').all(|p| is_ipish(p.trim())) {
            r.xff = Cow::Owned(q.replace(' ', ""));
        }
    }
    Some(r)
}

// ---------------------------------------------------------------- AWS ----

pub fn parse_alb(line: &str) -> Option<Raw<'_>> {
    let t = tokenize(line);
    let b = |i: usize| -> Option<&str> {
        match t.get(i)? {
            Tok::B(s) => Some(*s),
            Tok::Q(q) => match q {
                Cow::Borrowed(s) => Some(*s),
                Cow::Owned(_) => None,
            },
        }
    };
    let q = |i: usize| -> Option<String> {
        match t.get(i)? {
            Tok::Q(s) => Some(s.to_string()),
            _ => None,
        }
    };
    let first = b(0)?;
    let alb = matches!(first, "http" | "https" | "h2" | "grpcs" | "ws" | "wss");
    let o = if alb { 1 } else { 0 };
    let ts = util::parse_iso(b(o)?.as_bytes())?;
    let client = b(o + 2)?;
    if !client.contains(':') && !is_ipish(client) {
        return None;
    }
    let mut r = Raw::new(if alb { FMT_ALB } else { FMT_ELB });
    r.ts = ts;
    r.ip = Cow::Owned(strip_port(client).to_string());
    let mut tt = 0.0f64;
    let mut any = false;
    for i in 0..3 {
        if let Some(v) = b(o + 4 + i).and_then(|s| s.parse::<f64>().ok()) {
            if v >= 0.0 {
                tt += v;
                any = true;
            }
        }
    }
    if any {
        r.tt_ms = (tt * 1000.0 + 0.5) as i32;
    }
    r.status = b(o + 7)?.parse().unwrap_or(0);
    r.cs_bytes = b(o + 9).map(num_i64).unwrap_or(-1);
    r.bytes = b(o + 10).map(num_i64).unwrap_or(-1);
    let req = q(o + 11)?;
    let (m, u) = split_request(&req);
    let (path, host) = split_abs_url(&u);
    r.method = Cow::Owned(m.into_owned());
    r.url = Cow::Owned(path.into_owned());
    if let Some(h) = host {
        r.host = Cow::Owned(h.to_string());
    }
    r.ua = Cow::Owned(q(o + 12).unwrap_or_else(|| "(not logged)".into()));
    r.user = Cow::Borrowed("-");
    Some(r)
}

// ------------------------------------------------------------ HAProxy ----
// ... haproxy[123]: 1.2.3.4:5678 [07/Dec/2026:10:00:00.123] fe be/srv 0/0/0/1/1 200 1234 - - ---- 1/1/0/0/0 0/0 {hdrs} "GET / HTTP/1.1"

pub fn parse_haproxy(line: &str) -> Option<Raw<'_>> {
    let lb = line.find(" [")?;
    let before: Vec<&str> = line[..lb].split_whitespace().collect();
    let client = *before.last()?;
    if !client.contains(':') {
        return None;
    }
    let rb = lb + line[lb..].find(']')?;
    let ts = util::parse_clf(line[lb + 2..rb].as_bytes())?;
    let toks = tokenize(&line[rb + 1..]);
    if toks.len() < 6 {
        return None;
    }
    let bare: Vec<&str> = toks.iter().filter_map(|t| if let Tok::B(b) = t { Some(*b) } else { None }).collect();
    let timers = bare.get(2)?;
    if timers.matches('/').count() < 2 {
        return None;
    }
    let mut r = Raw::new(FMT_HAPROXY);
    r.ts = ts;
    r.ip = Cow::Owned(strip_port(client).to_string());
    r.tt_ms = timers.rsplit('/').next().and_then(|s| s.trim_start_matches('+').parse().ok()).unwrap_or(-1);
    r.status = bare.get(3)?.parse().ok()?;
    r.bytes = bare.get(4).map(|s| num_i64(s.trim_start_matches('+'))).unwrap_or(-1);
    let req = toks.iter().rev().find_map(|t| if let Tok::Q(q) = t { Some(q.to_string()) } else { None })?;
    let (m, u) = split_request(&req);
    r.method = Cow::Owned(m.into_owned());
    r.url = Cow::Owned(u.into_owned());
    r.ua = Cow::Borrowed("(not logged)");
    // captured request headers {ua|referer|host} are site-specific; take a user agent if one looks like it
    for b in &bare {
        if b.starts_with('{') {
            for h in b.trim_matches(|c| c == '{' || c == '}').split('|') {
                if h.starts_with("Mozilla") || h.contains('/') && !h.starts_with('/') && !h.contains("://") {
                    r.ua = Cow::Owned(h.to_string());
                    break;
                }
            }
        }
    }
    Some(r)
}

// --------------------------------------------------------------- JSON ----

fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>, depth: usize) {
    match v {
        Value::Object(m) => {
            if depth > 4 {
                return;
            }
            for (k, x) in m {
                let key = if prefix.is_empty() { k.to_ascii_lowercase() } else { format!("{}.{}", prefix, k.to_ascii_lowercase()) };
                flatten(&key, x, out, depth + 1);
            }
        }
        Value::Array(a) => {
            if let Some(x) = a.first() {
                if !x.is_object() {
                    flatten(prefix, x, out, depth + 1);
                }
            }
        }
        Value::String(s) => out.push((prefix.to_string(), s.clone())),
        Value::Number(n) => out.push((prefix.to_string(), n.to_string())),
        Value::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        Value::Null => {}
    }
}

struct JMap(Vec<(String, String)>);
impl JMap {
    fn get(&self, keys: &[&str]) -> Option<&str> {
        for k in keys {
            if let Some((_, v)) = self.0.iter().find(|(kk, _)| kk == k) {
                return Some(v.as_str());
            }
        }
        // the last part of a nested key, e.g. "request.remote_ip" for "remote_ip"
        for k in keys {
            if k.contains('.') {
                continue;
            }
            if let Some((_, v)) = self.0.iter().find(|(kk, _)| kk.rsplit('.').next() == Some(k)) {
                return Some(v.as_str());
            }
        }
        None
    }
}

pub fn parse_json(line: &str) -> Option<Raw<'static>> {
    let t = line.trim_start();
    if !t.starts_with('{') {
        return None;
    }
    let v: Value = serde_json::from_str(t).ok()?;
    let mut flat = Vec::with_capacity(32);
    flatten("", &v, &mut flat, 0);
    let j = JMap(flat);
    let ip = j.get(&[
        "client_ip", "clientip", "remote_ip", "remote_addr", "clienthost", "client_address", "c-ip", "c_ip",
        "httprequest.remoteip", "properties.clientip", "source.ip", "client.ip", "client.address", "request.remote_ip",
        "request.client_ip", "ip", "remoteip", "realclientip", "id.orig_h", "id_orig_h",
    ])?;
    let mut r = Raw::new(FMT_JSON);
    r.ip = Cow::Owned(strip_port(ip).to_string());
    let mut url = j
        .get(&[
            "request_uri", "requesturi", "uri", "requestpath", "url", "path", "request.uri", "httprequest.requesturl",
            "properties.requesturi", "clientrequesturi", "url.original", "http.url", "url.path", "cs-uri-stem",
        ])
        .map(|s| s.to_string());
    let mut method = j
        .get(&[
            "request_method", "method", "requestmethod", "verb", "http_method", "request.method", "httprequest.requestmethod",
            "properties.httpmethod", "clientrequestmethod", "http.request.method", "cs-method",
        ])
        .map(|s| s.to_string());
    if url.is_none() || method.is_none() {
        if let Some(req) = j.get(&["request", "request_line", "requestline"]) {
            let (m, u) = split_request(req);
            if method.is_none() {
                method = Some(m.into_owned());
            }
            if url.is_none() {
                url = Some(u.into_owned());
            }
        }
    }
    let mut url = url?;
    if let Some(q) = j.get(&["args", "query_string", "querystring", "url.query", "cs-uri-query", "query"]) {
        if !q.is_empty() && q != "-" && !url.contains('?') {
            url = format!("{}?{}", url, q.trim_start_matches('?'));
        }
    }
    let (path, host_in_url) = split_abs_url(&url);
    let path = path.into_owned();
    r.method = Cow::Owned(method.unwrap_or_else(|| "-".into()).to_ascii_uppercase());
    r.url = Cow::Owned(path);
    r.status = j
        .get(&[
            "status", "downstreamstatus", "response_status", "status_code", "sc_status", "sc-status", "httprequest.status",
            "properties.httpstatus", "properties.httpstatuscode", "edgeresponsestatus", "http.response.status_code",
            "response.status", "originresponsestatus",
        ])
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| f as u16)
        .unwrap_or(0);
    r.bytes = j
        .get(&[
            "body_bytes_sent", "bytes_sent", "size", "downstreamcontentsize", "response_size", "httprequest.responsesize",
            "properties.sentbytes", "properties.responsebytes", "edgeresponsebytes", "http.response.body.bytes", "sc-bytes",
            "bytes", "resp_size", "response_body_len",
        ])
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| f as i64)
        .unwrap_or(-1);
    r.cs_bytes = j
        .get(&["request_length", "httprequest.requestsize", "properties.receivedbytes", "clientrequestbytes", "cs-bytes", "request_body_len"])
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| f as i64)
        .unwrap_or(-1);
    r.ua = Cow::Owned(
        j.get(&[
            "http_user_agent", "user_agent", "user-agent", "request_user-agent", "useragent", "agent", "request.headers.user-agent",
            "httprequest.useragent", "properties.useragent", "clientrequestuseragent", "user_agent.original", "cs(user-agent)",
        ])
        .unwrap_or("(not logged)")
        .to_string(),
    );
    r.referer = Cow::Owned(
        j.get(&[
            "http_referer", "http_referrer", "referer", "referrer", "request.headers.referer", "httprequest.referer",
            "properties.referer", "clientrequestreferer", "http.request.referrer", "cs(referer)",
        ])
        .unwrap_or("-")
        .to_string(),
    );
    let host = j
        .get(&["host", "http_host", "requesthost", "server_name", "vhost", "request.host", "properties.hostname", "clientrequesthost", "url.domain", "cs-host"])
        .map(|s| s.to_string())
        .or_else(|| host_in_url.map(|h| h.to_string()));
    r.host = Cow::Owned(host.unwrap_or_else(|| "-".into()));
    r.user = Cow::Owned(j.get(&["remote_user", "clientusername", "user.name", "cs-username", "user", "username"]).unwrap_or("-").to_string());
    r.xff = Cow::Owned(
        j.get(&["http_x_forwarded_for", "x_forwarded_for", "x-forwarded-for", "request_x-forwarded-for", "request.headers.x-forwarded-for", "properties.clientipforwarded"])
            .unwrap_or("-")
            .replace(' ', ""),
    );
    if let Some(d) = j.get(&["request_time", "properties.timetaken", "duration", "timetaken", "time_taken", "time-taken"]) {
        if let Ok(v) = d.parse::<f64>() {
            r.tt_ms = (v * 1000.0 + 0.5) as i32;
        }
    } else if let Some(d) = j.get(&["duration_ns", "durationns", "originresponsedurationms"]) {
        if let Ok(v) = d.parse::<f64>() {
            r.tt_ms = if d.len() > 9 { (v / 1e6) as i32 } else { v as i32 };
        }
    } else if let Some(d) = j.get(&["httprequest.latency", "latency"]) {
        if let Ok(v) = d.trim_end_matches('s').parse::<f64>() {
            r.tt_ms = (v * 1000.0) as i32;
        }
    }
    // Traefik writes Duration in nanoseconds
    if let Some(d) = j.0.iter().find(|(k, _)| k == "duration").map(|(_, v)| v.as_str()) {
        if !d.contains('.') && d.len() > 7 {
            if let Ok(v) = d.parse::<f64>() {
                r.tt_ms = (v / 1e6) as i32;
            }
        }
    }
    let ts = j.get(&[
        "time_iso8601", "@timestamp", "timestamp", "startutc", "time", "ts", "time_local", "datetime", "date", "edgestarttimestamp",
        "receivetimestamp", "eventtime", "start_time",
    ])?;
    r.ts = util::parse_any_time(ts.as_bytes())?;
    if j.get(&["uid"]).is_some() && j.get(&["id.orig_h", "id_orig_h"]).is_some() {
        // Zeek http.log as JSON: the connection uid links to the other Zeek logs
        r.fmt = FMT_ZEEK;
        let mut ex = vec![format!("uid={}", j.get(&["uid"]).unwrap_or(""))];
        if let Some(m) = j.get(&["resp_mime_types"]).filter(|m| !m.is_empty()) {
            ex.push(format!("resp_mime_types={m}"));
        }
        r.extra = Cow::Owned(ex.join("; "));
    }
    Some(r)
}

// ----------------------------------------------------------- delimited ----

/// What a column of a delimited log holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DRole {
    Time,
    Date,
    TimeOfDay,
    Ip,
    Method,
    Url,
    Query,
    Request,
    Status,
    Bytes,
    CsBytes,
    Ua,
    Referer,
    Host,
    Xff,
    User,
    TimeTaken,
    ServerIp,
    Extra,
    Skip,
}

/// The role of a column name (W3C, Apache, Nginx, Zeek and common spellings).
pub fn role_of(name: &str) -> Option<DRole> {
    let n = name.trim().trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']').to_ascii_lowercase().replace([' ', '-'], "_");
    Some(match n.as_str() {
        "time" | "timestamp" | "ts" | "datetime" | "date_time" | "@timestamp" | "time_local" | "time_iso8601" | "eventtime" | "event_time" | "logtime" | "log_time" => DRole::Time,
        "date" => DRole::Date,
        "time_of_day" | "hour" | "clock" => DRole::TimeOfDay,
        "ip" | "c_ip" | "cip" | "client_ip" | "clientip" | "client" | "remote_addr" | "remote_ip" | "remoteaddr" | "src_ip" | "source_ip" | "srcip" | "id.orig_h" | "id_orig_h" | "client_address" | "remote_host" | "remotehost" => DRole::Ip,
        "method" | "cs_method" | "request_method" | "verb" | "http_method" => DRole::Method,
        "url" | "uri" | "path" | "request_uri" | "cs_uri_stem" | "uri_stem" | "cs_uri" | "request_url" | "requesturl" | "url_path" | "resource" => DRole::Url,
        "query" | "cs_uri_query" | "query_string" | "querystring" | "args" | "uri_query" => DRole::Query,
        "request" | "request_line" | "requestline" | "first_line" => DRole::Request,
        "status" | "sc_status" | "status_code" | "response_code" | "http_status" | "statuscode" | "code" | "response_status" => DRole::Status,
        "bytes" | "sc_bytes" | "body_bytes_sent" | "bytes_sent" | "response_body_len" | "size" | "response_size" | "resp_bytes" | "bytes_out" => DRole::Bytes,
        "cs_bytes" | "request_length" | "request_body_len" | "request_size" | "bytes_in" | "req_bytes" => DRole::CsBytes,
        "ua" | "user_agent" | "useragent" | "cs(user_agent)" | "http_user_agent" | "agent" => DRole::Ua,
        "referer" | "referrer" | "cs(referer)" | "http_referer" | "http_referrer" => DRole::Referer,
        "host" | "cs_host" | "vhost" | "server_name" | "http_host" | "hostname" | "domain" | "site" => DRole::Host,
        "xff" | "x_forwarded_for" | "http_x_forwarded_for" | "forwarded_for" => DRole::Xff,
        "user" | "username" | "remote_user" | "cs_username" | "user_name" | "login" => DRole::User,
        "time_taken" | "request_time" | "duration" | "elapsed" | "latency" | "response_time" | "duration_ms" => DRole::TimeTaken,
        "server_ip" | "s_ip" | "id.resp_h" | "id_resp_h" | "dst_ip" | "dest_ip" | "server_addr" => DRole::ServerIp,
        "password" | "skip" | "-" | "_" | "ignore" => DRole::Skip,
        _ => return None,
    })
}

/// A delimited log layout: a separator and the role of every column. Used for Zeek http.log, for
/// files whose first line names the columns, and for custom formats (config/formats.yaml, --format).
#[derive(Clone, Debug)]
pub struct Delim {
    pub name: String,
    pub sep: String,
    pub roles: Vec<DRole>,
    pub names: Vec<String>,
    pub quote: Option<char>,
    pub fmt: u8,
    /// a strftime format for the time column, and the UTC offset in seconds it is in
    pub time_format: Option<String>,
    pub utc_offset: i64,
    /// extra columns may follow (otherwise the column count must match)
    pub flexible: bool,
}

impl Delim {
    /// A layout from column names. Unknown names become extra fields when `keep` holds them (or
    /// `keep_all`), otherwise they are skipped.
    pub fn new(name: &str, sep: &str, fields: &[String], keep: &[String], keep_all: bool, fmt: u8) -> Delim {
        let keep: Vec<String> = keep.iter().map(|k| k.to_ascii_lowercase()).collect();
        let roles = fields
            .iter()
            .map(|f| {
                let lf = f.to_ascii_lowercase();
                if keep.contains(&lf) {
                    // an important field keeps its value in Extra even when it has a role
                    role_of(f).filter(|r| *r != DRole::Skip).map(|_| DRole::Extra).unwrap_or(DRole::Extra)
                } else {
                    role_of(f).unwrap_or(if keep_all { DRole::Extra } else { DRole::Skip })
                }
            })
            .collect();
        Delim { name: name.into(), sep: sep.into(), roles, names: fields.to_vec(), quote: None, fmt, time_format: None, utc_offset: 0, flexible: false }
    }

    /// Enough columns with a role to make requests: a client, a time and a URL or request line.
    pub fn usable(&self) -> bool {
        let has = |r: DRole| self.roles.contains(&r);
        has(DRole::Ip) && (has(DRole::Time) || has(DRole::Date)) && (has(DRole::Url) || has(DRole::Request))
    }

    fn split<'a>(&self, line: &'a str) -> Vec<Cow<'a, str>> {
        match self.quote {
            None => line.split(self.sep.as_str()).map(Cow::Borrowed).collect(),
            Some(q) => {
                // fields may be quoted; a doubled quote inside a quoted field is one quote
                let mut out = Vec::new();
                let mut cur = String::new();
                let mut inq = false;
                let mut it = line.char_indices().peekable();
                let sep: Vec<char> = self.sep.chars().collect();
                while let Some((i, c)) = it.next() {
                    if c == q {
                        if inq && it.peek().map(|x| x.1) == Some(q) {
                            cur.push(q);
                            it.next();
                        } else {
                            inq = !inq;
                        }
                    } else if !inq && line[i..].starts_with(self.sep.as_str()) {
                        out.push(Cow::Owned(std::mem::take(&mut cur)));
                        for _ in 1..sep.len() {
                            it.next();
                        }
                    } else {
                        cur.push(c);
                    }
                }
                out.push(Cow::Owned(cur));
                out
            }
        }
    }

    fn time(&self, v: &str) -> Option<i64> {
        let v = v.trim().trim_matches(|c| c == '[' || c == ']' || c == '"');
        if let Some(f) = &self.time_format {
            return util::parse_with_format(v, f).map(|t| t - self.utc_offset);
        }
        util::parse_any_time(v.as_bytes())
    }

    pub fn parse(&self, line: &str) -> Option<Raw<'static>> {
        let mut cols = self.split(line);
        if self.fmt == FMT_ZEEK {
            // Zeek writes the separator and non-printable bytes as \xNN
            for c in cols.iter_mut() {
                if c.contains("\\x") {
                    *c = Cow::Owned(unescape(c));
                }
            }
        }
        if cols.len() < self.roles.len() || (!self.flexible && cols.len() != self.roles.len()) {
            return None;
        }
        let mut r = Raw::new(self.fmt);
        let (mut date, mut tod, mut ts) = (None, None, None);
        let (mut url, mut query, mut request) = (None, None, None);
        let mut server = None;
        let mut extra: Vec<String> = Vec::new();
        for (k, role) in self.roles.iter().enumerate() {
            let v = cols[k].trim();
            let unset = v.is_empty() || v == "-" || v == "(empty)";
            let own = |x: &str| Cow::Owned(x.to_string());
            match role {
                DRole::Time => ts = Some(v),
                DRole::Date => date = Some(v),
                DRole::TimeOfDay => tod = Some(v),
                DRole::Ip => r.ip = own(strip_port(v)),
                DRole::Method => r.method = own(&v.to_ascii_uppercase()),
                DRole::Url => url = Some(v),
                DRole::Query => query = Some(v),
                DRole::Request => request = Some(v),
                DRole::Status => r.status = v.parse::<f64>().map(|f| f as u16).unwrap_or(0),
                DRole::Bytes => r.bytes = if unset { -1 } else { num_i64(v) },
                DRole::CsBytes => r.cs_bytes = if unset { -1 } else { num_i64(v) },
                DRole::Ua => r.ua = own(if unset { "(not logged)" } else { v }),
                DRole::Referer => r.referer = own(if unset { "-" } else { v }),
                DRole::Host => r.host = own(if unset { "-" } else { v }),
                DRole::Xff => r.xff = own(if unset { "-" } else { v }),
                DRole::User => r.user = own(if unset { "-" } else { v }),
                DRole::TimeTaken => {
                    if !unset {
                        r.tt_ms = if v.contains('.') { v.trim_end_matches('s').parse::<f64>().map(|f| (f * 1000.0 + 0.5) as i32).unwrap_or(-1) } else { v.parse().unwrap_or(-1) };
                    }
                }
                DRole::ServerIp => server = Some(v),
                DRole::Extra => {
                    if !unset {
                        extra.push(format!("{}={}", self.names.get(k).map(|s| s.as_str()).unwrap_or("?"), v));
                    }
                }
                DRole::Skip => {}
            }
        }
        if r.ip.is_empty() || !(is_ipish(&r.ip) || r.ip.contains(':')) {
            return None;
        }
        r.ts = match (ts, date, tod) {
            (Some(t), _, _) => self.time(t)?,
            (None, Some(d), Some(t)) => self.time(&format!("{d}T{t}Z")).or_else(|| self.time(&format!("{d} {t}")))?,
            (None, Some(d), None) => self.time(d)?,
            _ => return None,
        };
        if let Some(req) = request {
            let (m, u) = split_request(req);
            if r.method.is_empty() {
                r.method = Cow::Owned(m.into_owned());
            }
            if url.is_none() {
                let (p, h) = split_abs_url(&u);
                if let Some(h) = h {
                    r.host = Cow::Owned(h.to_string());
                }
                r.url = Cow::Owned(p.into_owned());
            }
        }
        if let Some(u) = url {
            let (p, h) = split_abs_url(u);
            if let Some(h) = h {
                if r.host.is_empty() || r.host == "-" {
                    r.host = Cow::Owned(h.to_string());
                }
            }
            let mut p = p.into_owned();
            if let Some(q) = query.filter(|q| !q.is_empty() && *q != "-") {
                if !p.contains('?') {
                    p = format!("{p}?{}", q.trim_start_matches('?'));
                }
            }
            r.url = Cow::Owned(p);
        }
        if r.url.is_empty() {
            return None;
        }
        if r.method.is_empty() {
            r.method = Cow::Borrowed("-");
        }
        if (r.host.is_empty() || r.host == "-") && server.is_some() {
            r.host = Cow::Owned(server.unwrap_or("-").to_string());
        }
        if r.ua.is_empty() && !self.roles.contains(&DRole::Ua) {
            r.ua = Cow::Borrowed("(not logged)");
        }
        let mut ex = extra.join("; ");
        if ex.len() > 300 {
            ex = format!("{}...", ex.chars().take(297).collect::<String>());
        }
        r.extra = Cow::Owned(ex);
        Some(r)
    }
}

/// A Zeek "#fields" line: http.log becomes a layout, other Zeek logs give None.
pub fn zeek_layout(line: &str) -> Option<Delim> {
    let names: Vec<String> = line.trim_start_matches("#fields").split('\t').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if !names.iter().any(|n| n == "uri") || !names.iter().any(|n| n == "id.orig_h") {
        return None;
    }
    let keep = ["uid".to_string(), "resp_mime_types".to_string(), "status_msg".to_string()];
    let mut d = Delim::new("zeek-http", "\t", &names, &keep, false, FMT_ZEEK);
    // only the columns we need are matched by name; Zeek's own names win over the generic ones
    for (k, n) in names.iter().enumerate() {
        d.roles[k] = match n.as_str() {
            "ts" => DRole::Time,
            "id.orig_h" => DRole::Ip,
            "id.resp_h" => DRole::ServerIp,
            "method" => DRole::Method,
            "host" => DRole::Host,
            "uri" => DRole::Url,
            "referrer" => DRole::Referer,
            "user_agent" => DRole::Ua,
            "status_code" => DRole::Status,
            "response_body_len" => DRole::Bytes,
            "request_body_len" => DRole::CsBytes,
            "username" => DRole::User,
            "uid" | "resp_mime_types" | "status_msg" => DRole::Extra,
            _ => DRole::Skip,
        };
    }
    d.flexible = true;
    Some(d)
}

/// A first line that names the columns of a delimited file (| tab ; ,): a layout when at least three
/// names are known and the client, time and URL are among them.
pub fn header_layout(line: &str) -> Option<Delim> {
    let t = line.trim_start_matches('\u{feff}').trim();
    for sep in ["|", "\t", ";", ","] {
        if !t.contains(sep) {
            continue;
        }
        let names: Vec<String> = t.split(sep).map(|s| s.trim().trim_matches('"').to_string()).collect();
        if names.len() < 4 || names.iter().any(|n| n.is_empty() || is_ipish(n) || n.parse::<f64>().is_ok() || n.len() > 40) {
            continue;
        }
        let known = names.iter().filter(|n| role_of(n).is_some()).count();
        if known < 3 {
            continue;
        }
        let mut d = Delim::new("header", sep, &names, &[], true, FMT_DELIM);
        if t.contains('"') {
            d.quote = Some('"');
        }
        if d.usable() {
            return Some(d);
        }
    }
    None
}

// --------------------------------------------------------------- W3C ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Date,
    Time,
    Ip,
    User,
    Method,
    Stem,
    Query,
    Uri,
    Status,
    Sub,
    Win32,
    Bytes,
    CsBytes,
    TimeTaken,
    Ua,
    Referer,
    Host,
    Xff,
    Other,
}

#[derive(Debug)]
pub struct W3c {
    roles: Vec<Role>,
    pub fmt: u8,
    tabs: bool,
    tt_secs: bool,
}

impl W3c {
    pub fn from_fields_line(line: &str) -> W3c {
        let names: Vec<String> = line.trim_end().trim_start_matches("#Fields:").split_whitespace().map(|s| s.to_ascii_lowercase()).collect();
        let cloudfront = names.iter().any(|n| n == "x-edge-location");
        let fmt = if cloudfront {
            FMT_CLOUDFRONT
        } else if names.iter().any(|n| n == "s-reason") {
            FMT_HTTPERR
        } else {
            FMT_W3C
        };
        let roles = names
            .iter()
            .map(|n| match n.as_str() {
                "date" => Role::Date,
                "time" => Role::Time,
                "c-ip" => Role::Ip,
                "cs-username" => Role::User,
                "cs-method" => Role::Method,
                "cs-uri-stem" => Role::Stem,
                "cs-uri-query" => Role::Query,
                "cs-uri" => Role::Uri,
                "sc-status" => Role::Status,
                "sc-substatus" => Role::Sub,
                "sc-win32-status" => Role::Win32,
                "sc-bytes" => Role::Bytes,
                "cs-bytes" => Role::CsBytes,
                "time-taken" => Role::TimeTaken,
                "cs(user-agent)" => Role::Ua,
                "cs(referer)" | "cs(referrer)" => Role::Referer,
                "cs-host" | "cs(host)" | "x-host-header" => Role::Host,
                "x-forwarded-for" | "cs(x-forwarded-for)" | "x-forwarded-for(cs)" | "cs(x_forwarded_for)" => Role::Xff,
                _ => Role::Other,
            })
            .collect();
        W3c { roles, fmt, tabs: cloudfront, tt_secs: cloudfront }
    }

    pub fn parse<'a>(&self, line: &'a str) -> Option<Raw<'a>> {
        let it: Box<dyn Iterator<Item = &str>> = if self.tabs || line.contains('\t') { Box::new(line.split('\t')) } else { Box::new(line.split(' ')) };
        let mut r = Raw::new(self.fmt);
        let (mut date, mut time) = ("", "");
        let (mut stem, mut query, mut uri) = ("", "", "");
        let mut n = 0;
        for (i, v) in it.enumerate() {
            n += 1;
            let role = *self.roles.get(i).unwrap_or(&Role::Other);
            match role {
                Role::Date => date = v,
                Role::Time => time = v,
                Role::Ip => r.ip = Cow::Borrowed(strip_port(v)),
                Role::User => r.user = Cow::Borrowed(v),
                Role::Method => r.method = Cow::Borrowed(v),
                Role::Stem => stem = v,
                Role::Query => query = v,
                Role::Uri => uri = v,
                Role::Status => r.status = v.parse().unwrap_or(0),
                Role::Sub => r.substatus = v.parse().unwrap_or(-1),
                Role::Win32 => r.win32 = v.parse().unwrap_or(-1),
                Role::Bytes => r.bytes = num_i64(v),
                Role::CsBytes => r.cs_bytes = num_i64(v),
                Role::TimeTaken => {
                    r.tt_ms = if self.tt_secs || v.contains('.') { v.parse::<f64>().map(|f| (f * 1000.0 + 0.5) as i32).unwrap_or(-1) } else { v.parse().unwrap_or(-1) }
                }
                Role::Ua => {
                    r.ua = if self.fmt == FMT_CLOUDFRONT {
                        Cow::Owned(util::pct_decode_once(&util::pct_decode_once(v, false), false))
                    } else if v.contains('+') {
                        Cow::Owned(v.replace('+', " "))
                    } else {
                        Cow::Borrowed(v)
                    }
                }
                Role::Referer => r.referer = Cow::Borrowed(v),
                Role::Host => r.host = Cow::Borrowed(v),
                Role::Xff => r.xff = Cow::Borrowed(v),
                Role::Other => {}
            }
        }
        if n < self.roles.len().saturating_sub(1) || r.ip.is_empty() {
            return None;
        }
        let d = date.as_bytes();
        let t = time.as_bytes();
        if d.len() < 10 || t.len() < 8 {
            return None;
        }
        let ts = util::parse_iso(format!("{}T{}Z", date, time.get(..8)?).as_bytes())?;
        r.ts = ts;
        r.url = if !stem.is_empty() && stem != "-" {
            if !query.is_empty() && query != "-" {
                Cow::Owned(format!("{}?{}", stem, query))
            } else {
                Cow::Borrowed(stem)
            }
        } else if !uri.is_empty() {
            let (p, h) = split_abs_url(uri);
            if let Some(h) = h {
                if r.host.is_empty() {
                    r.host = Cow::Owned(h.to_string());
                }
            }
            p
        } else {
            Cow::Borrowed("-")
        };
        if r.ua.is_empty() && !self.roles.contains(&Role::Ua) {
            r.ua = Cow::Borrowed("(not logged)");
        }
        Some(r)
    }
}

// ------------------------------------------------------------ dispatch ----

/// Remembers which parser worked last so a file in one format costs one attempt per line.
pub struct LineParser {
    pub w3c: Option<W3c>,
    /// a Zeek #fields layout or a header line of this file
    pub delim: Option<Delim>,
    custom: std::sync::Arc<Vec<Delim>>,
    last: u8,
}

impl LineParser {
    /// `fields` is the layout line in force at the start of the chunk: a W3C "#Fields:" line, a
    /// Zeek "#fields" line, or "#irtex-header " and the file's header line.
    pub fn new(fields: Option<&str>, custom: std::sync::Arc<Vec<Delim>>) -> Self {
        let mut p = LineParser { w3c: None, delim: None, custom, last: 0 };
        if let Some(f) = fields {
            if let Some(h) = f.strip_prefix("#irtex-header ") {
                p.delim = header_layout(h);
            } else {
                p.directive(f);
            }
        }
        p
    }

    pub fn directive(&mut self, line: &str) {
        if line.starts_with("#Fields:") {
            self.w3c = Some(W3c::from_fields_line(line));
        } else if line.starts_with("#fields") {
            self.delim = zeek_layout(line);
        }
    }

    /// A header line naming the columns: remembered, and true (it is not a request).
    pub fn header(&mut self, line: &str) -> bool {
        match header_layout(line) {
            Some(d) => {
                self.delim = Some(d);
                true
            }
            None => false,
        }
    }

    pub fn parse<'a>(&mut self, line: &'a str) -> Option<Raw<'a>> {
        for d in self.custom.iter() {
            if let Some(r) = d.parse(line) {
                return Some(r);
            }
        }
        if let Some(d) = &self.delim {
            if let Some(r) = d.parse(line) {
                return Some(r);
            }
        }
        if let Some(w) = &self.w3c {
            if let Some(r) = w.parse(line) {
                return Some(r);
            }
        }
        let order: [u8; 5] = match self.last {
            1 => [1, 0, 2, 3, 4],
            2 => [2, 0, 1, 3, 4],
            3 => [3, 0, 1, 2, 4],
            4 => [4, 0, 1, 2, 3],
            _ => [0, 1, 2, 3, 4],
        };
        let first = line.as_bytes().iter().find(|c| **c != b' ' && **c != b'\t').copied();
        for p in order {
            let r = match p {
                0 => {
                    if first == Some(b'{') {
                        parse_json(line)
                    } else {
                        None
                    }
                }
                1 => parse_ncsa(line),
                2 => parse_iso_custom(line),
                3 => parse_alb(line),
                4 => parse_haproxy(line),
                _ => None,
            };
            if r.is_some() {
                self.last = p;
                return r;
            }
        }
        None
    }
}

/// Picks the client address per --client: c-ip, or the first or last address in X-Forwarded-For.
pub fn client_of<'a>(r: &'a Raw<'a>, how: ClientField) -> &'a str {
    if how != ClientField::CIp && !r.xff.is_empty() && r.xff != "-" {
        let mut parts = r.xff.split([',', '+', ' ']).map(|s| strip_port(s.trim())).filter(|s| is_ipish(s));
        let pick = match how {
            ClientField::XffFirst => parts.next(),
            _ => parts.last(),
        };
        if let Some(p) = pick {
            return p;
        }
    }
    &r.ip
}

pub fn to_event(r: &Raw, s: &Strings, how: ClientField, file: u32, line: u32) -> Event {
    let m = if r.method.bytes().any(|c| c.is_ascii_lowercase()) { Cow::Owned(r.method.to_ascii_uppercase()) } else { Cow::Borrowed(r.method.as_ref()) };
    let ua: &str = if r.ua.is_empty() { "-" } else { &r.ua };
    // control and invisible characters from a forged log never reach the terminal, the reports or
    // file names: escaped here for the fields rules do not look into for them; URL, user agent and
    // referrer keep them for the rules and are escaped when written out (util::printable)
    let safe = |v: &str| if v.chars().any(crate::util::unsafe_char) { s.intern(&crate::util::printable(v)) } else { s.intern(v) };
    Event {
        ts: r.ts,
        ip: safe(client_of(r, how)),
        method: safe(&m),
        url: s.intern(&r.url),
        ua: s.intern(ua),
        referer: s.intern(&r.referer),
        host: safe(&r.host.to_ascii_lowercase()),
        user: safe(&r.user),
        xff: safe(&r.xff),
        extra: safe(&r.extra),
        bytes: r.bytes,
        cs_bytes: r.cs_bytes,
        tt_ms: r.tt_ms,
        status: r.status,
        substatus: r.substatus,
        win32: r.win32,
        file,
        line,
        fmt: r.fmt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ncsa() {
        let l = r#"203.0.113.5 - bob [07/Dec/2026:10:00:00 +0100] "GET /a?b=1 HTTP/1.1" 200 512 "https://x/" "Mozilla/5.0 \"q\"" 0.123 "10.0.0.1, 198.51.100.2""#;
        let r = parse_ncsa(l).unwrap();
        assert_eq!(r.ip, "203.0.113.5");
        assert_eq!(r.user, "bob");
        assert_eq!(r.url, "/a?b=1");
        assert_eq!(r.ua, "Mozilla/5.0 \"q\"");
        assert_eq!(r.tt_ms, 123);
        assert_eq!(r.xff, "10.0.0.1,198.51.100.2");
        assert_eq!(r.fmt, FMT_COMBINED);
        let v = r#"www.example.com:443 203.0.113.5 - - [07/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.1" 302 - "-" "curl/8.0""#;
        let r = parse_ncsa(v).unwrap();
        assert_eq!(r.host, "www.example.com");
        assert_eq!(r.fmt, FMT_VHOST);
        let sys = r#"Dec  7 10:00:00 web01 nginx: 203.0.113.9 - - [07/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 404 10 "-" "x""#;
        assert_eq!(parse_ncsa(sys).unwrap().ip, "203.0.113.9");
        let c = r#"203.0.113.5 - - [07/Dec/2026:10:00:00 +0000] "GET / HTTP/1.0" 200 10"#;
        assert_eq!(parse_ncsa(c).unwrap().fmt, FMT_COMMON);
    }
    #[test]
    fn w3c() {
        let w = W3c::from_fields_line("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken");
        let r = w.parse("2026-12-07 10:00:00 10.0.0.5 GET /owa/auth/logon.aspx a=1 443 - 203.0.113.5 Mozilla/5.0+(X) - 200 0 0 15").unwrap();
        assert_eq!(r.url, "/owa/auth/logon.aspx?a=1");
        assert_eq!(r.ua, "Mozilla/5.0 (X)");
        assert_eq!(r.tt_ms, 15);
    }
    #[test]
    fn json() {
        let r = parse_json(r#"{"time":"2026-12-07T10:00:00+00:00","remote_addr":"203.0.113.5","request":"GET /x?y=1 HTTP/1.1","status":"200","body_bytes_sent":"55","http_user_agent":"ua"}"#).unwrap();
        assert_eq!(r.url, "/x?y=1");
        assert_eq!(r.method, "GET");
        let c = parse_json(r#"{"ts":1796637072.5,"request":{"remote_ip":"203.0.113.7","method":"GET","uri":"/a","host":"h","headers":{"User-Agent":["curl/8"]}},"status":404,"size":0,"duration":0.01}"#).unwrap();
        assert_eq!(c.ip, "203.0.113.7");
        assert_eq!(c.ua, "curl/8");
        assert_eq!(c.status, 404);
    }
    #[test]
    fn alb() {
        let l = r#"https 2026-12-07T10:00:00.123456Z app/my-lb/50dc6c 203.0.113.5:2817 10.0.0.1:80 0.000 0.001 0.000 200 200 34 366 "GET https://www.example.com:443/api/users?id=5 HTTP/1.1" "curl/7.46.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:x "Root=1-58" "www.example.com" "arn" 0 2026-12-07T10:00:00.122000Z "forward" "-" "-" "10.0.0.1:80" "200" "-" "-""#;
        let r = parse_alb(l).unwrap();
        assert_eq!(r.ip, "203.0.113.5");
        assert_eq!(r.url, "/api/users?id=5");
        assert_eq!(r.host, "www.example.com");
        assert_eq!(r.bytes, 366);
    }
    #[test]
    fn iso_custom() {
        let l = r#"www.x.com 203.0.113.5 - 2026-12-07 10:00:00.123 +0100 GET HTTP/1.1 200 1234 + 0 456789 "/a?b=1" "https://ref/" "Mozilla/5.0""#;
        let r = parse_iso_custom(l).unwrap();
        assert_eq!(r.ip, "203.0.113.5");
        assert_eq!(r.url, "/a?b=1");
        assert_eq!(r.referer, "https://ref/");
        assert_eq!(r.ua, "Mozilla/5.0");
        assert_eq!(r.tt_ms, 456);
    }
    #[test]
    fn haproxy() {
        let l = r#"Dec  7 10:00:00 lb haproxy[1]: 203.0.113.5:4321 [07/Dec/2026:10:00:00.123] fe be/s1 0/0/1/2/3 200 512 - - ---- 1/1/0/0/0 0/0 "GET /index.html HTTP/1.1""#;
        let r = parse_haproxy(l).unwrap();
        assert_eq!(r.ip, "203.0.113.5");
        assert_eq!(r.tt_ms, 3);
        assert_eq!(r.url, "/index.html");
    }
}

#[cfg(test)]
mod multibyte_tests {
    use super::*;

    #[test]
    fn short_url_with_multibyte_characters_does_not_panic() {
        // a typographic quote straddles byte 7 (NemesIIS probes); this used to panic
        for u in ["/t03_\u{201c},1) .txt", "/ab\u{2028}", "h\u{e9}llo/x", "/\u{ff02}\u{ff0c}1\u{ff09}"] {
            let (p, h) = split_abs_url(u);
            assert_eq!(p, u);
            assert!(h.is_none());
        }
        let (p, h) = split_abs_url("http://www.example.com/\u{201c}x");
        assert_eq!((p.as_ref(), h), ("/\u{201c}x", Some("www.example.com")));
    }
}
