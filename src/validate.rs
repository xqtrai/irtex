//! `irtex validate`: proves that the rules and the log parsers work together.
//!
//! 1. Format samples: a few requests written in every log format IRTEX reads, read back through the
//!    normal loader, and compared field by field with what was written.
//! 2. Rule triggers: for every detection rule a request that should match it is built from the
//!    rule's own conditions, written in five log formats, read back and run through the engine. A
//!    rule passes in a format when it fires on its own line.
//!
//! The files it writes are ordinary logs: `irtex scan <out>/rules` shows every rule firing.

use crate::event::*;
use crate::load;
use crate::matcher::{Matcher, Op, Src, View};
use crate::net::Net;
use crate::parse::{self, ClientField};
use crate::rules::{AtomDef, Expr, Rule};
use crate::util;
use anyhow::Result;
use regex_syntax::hir::{Class, Hir, HirKind, Look};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One request, as the generator builds it.
#[derive(Clone, Debug)]
pub struct Req {
    pub ts: i64,
    pub ip: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub bytes: i64,
    pub cs_bytes: i64,
    pub tt_ms: i32,
    pub substatus: i16,
    pub win32: i32,
    pub ua: String,
    pub referer: String,
    pub host: String,
    pub user: String,
    pub xff: String,
}

const BROWSER: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

impl Req {
    fn base(ts: i64, ip: String) -> Req {
        Req {
            ts,
            ip,
            method: "GET".into(),
            url: "/".into(),
            status: 200,
            bytes: 1534,
            cs_bytes: 412,
            tt_ms: 31,
            substatus: 0,
            win32: 0,
            ua: BROWSER.into(),
            referer: "-".into(),
            host: "www.example.com".into(),
            user: "-".into(),
            xff: "-".into(),
        }
    }
}

// ------------------------------------------------------------ writers ----

/// The formats rule triggers are written in, and the fields each can carry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Out {
    Iis,
    Combined,
    Json,
    Zeek,
    Delimited,
}
pub const RULE_FORMATS: [Out; 5] = [Out::Iis, Out::Combined, Out::Json, Out::Zeek, Out::Delimited];

impl Out {
    pub fn name(self) -> &'static str {
        match self {
            Out::Iis => "IIS",
            Out::Combined => "Combined",
            Out::Json => "JSON",
            Out::Zeek => "Zeek",
            Out::Delimited => "Delimited",
        }
    }
    fn file(self) -> &'static str {
        match self {
            Out::Iis => "u_ex261207.log",
            Out::Combined => "access_combined.log",
            Out::Json => "access_json.log",
            Out::Zeek => "zeek_http.log",
            Out::Delimited => "access_pipe.log",
        }
    }
    fn fmt(self) -> u8 {
        match self {
            Out::Iis => FMT_W3C,
            Out::Combined => FMT_COMBINED,
            Out::Json => FMT_JSON,
            Out::Zeek => FMT_ZEEK,
            Out::Delimited => FMT_DELIM,
        }
    }
    fn carries(self, s: Src) -> bool {
        match self {
            Out::Combined => !matches!(s, Src::Host | Src::CsBytes | Src::SubStatus | Src::Win32),
            Out::Zeek => !matches!(s, Src::Xff | Src::TimeTaken | Src::SubStatus | Src::Win32),
            Out::Iis => true,
            _ => !matches!(s, Src::SubStatus | Src::Win32),
        }
    }
    fn header(self) -> String {
        match self {
            Out::Iis => W3C_HEAD.into(),
            Out::Zeek => ZEEK_HEAD.into(),
            Out::Delimited => DELIM_COLS.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join("|") + "\n",
            _ => String::new(),
        }
    }
    fn line(self, r: &Req, n: usize) -> String {
        match self {
            Out::Iis => w3c_line(r),
            Out::Combined => combined_line(r, true),
            Out::Json => json_line(r),
            Out::Zeek => zeek_line(r, n),
            Out::Delimited => delim_line(r),
        }
    }
}

/// The URL as a server logs it: no spaces, quotes, control or non-ASCII bytes.
pub fn url_safe(u: &str) -> String {
    let mut o = String::with_capacity(u.len());
    for b in u.bytes() {
        if b <= b' ' || b == b'"' || b >= 0x7f {
            let _ = write!(o, "%{b:02X}");
        } else {
            o.push(b as char);
        }
    }
    if !o.starts_with('/') {
        o.insert(0, '/');
    }
    o
}

fn dash(s: &str) -> &str {
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

fn split_url(u: &str) -> (&str, &str) {
    match u.find('?') {
        Some(i) => (&u[..i], &u[i + 1..]),
        None => (u, ""),
    }
}

fn date_time(ts: i64) -> (String, String) {
    let t = util::fmt_ts(ts);
    (t[..10].to_string(), t[11..].to_string())
}

fn apache_time(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0).map(|d| d.format("%d/%b/%Y:%H:%M:%S +0000").to_string()).unwrap_or_default()
}

fn iso_time(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0).map(|d| d.format("%Y-%m-%dT%H:%M:%S").to_string()).unwrap_or_default()
}

const W3C_HEAD: &str = "#Software: Microsoft Internet Information Services 10.0\n#Version: 1.0\n#Date: 2026-12-07 00:00:00\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) cs-host sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken X-Forwarded-For\n";

/// W3C fields hold no spaces: IIS writes a space in the user agent as +, others are encoded.
fn w3c_field(s: &str, plus: bool) -> String {
    let s = dash(s);
    let mut o = String::new();
    for c in s.chars() {
        match c {
            ' ' if plus => o.push('+'),
            c if (c as u32) <= 0x20 || c == '\u{7f}' => {
                let _ = write!(o, "%{:02X}", c as u32);
            }
            c => o.push(c),
        }
    }
    o
}

fn w3c_line(r: &Req) -> String {
    let (d, t) = date_time(r.ts);
    let u = url_safe(&r.url);
    let (stem, q) = split_url(&u);
    format!(
        "{d} {t} 10.0.0.5 {} {} {} 443 {} {} {} {} {} {} {} {} {} {} {} {}\n",
        w3c_field(&r.method, false),
        stem,
        dash(q),
        w3c_field(&r.user, true),
        r.ip,
        w3c_field(&r.ua, true),
        w3c_field(&r.referer, false),
        w3c_field(&r.host, false),
        r.status,
        r.substatus,
        r.win32,
        r.bytes,
        r.cs_bytes,
        r.tt_ms,
        w3c_field(&r.xff.replace(", ", ","), false)
    )
}

/// A quoted Apache field: backslash and quote escaped, control bytes as \xNN.
fn q(s: &str) -> String {
    let mut o = String::from("\"");
    for c in dash(s).chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(o, "\\x{:02x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn user_field(s: &str) -> String {
    let s = dash(s);
    if s.contains([' ', '"', '[', ']']) || s.chars().any(|c| (c as u32) < 0x20) {
        util::pct_encode(s)
    } else {
        s.to_string()
    }
}

/// Apache/Nginx combined, with the request time and X-Forwarded-For many sites add.
fn combined_line(r: &Req, extra: bool) -> String {
    let mut l = format!("{} - {} [{}] \"{} {} HTTP/1.1\" {} {} {} {}", r.ip, user_field(&r.user), apache_time(r.ts), dash(&r.method).replace(['"', ' '], "_"), url_safe(&r.url), r.status, r.bytes, q(&r.referer), q(&r.ua));
    if extra {
        let _ = write!(l, " {:.3} {}", r.tt_ms as f64 / 1000.0, q(&r.xff));
    }
    l.push('\n');
    l
}

fn json_line(r: &Req) -> String {
    let v = serde_json::json!({
        "time": format!("{}+00:00", iso_time(r.ts)),
        "remote_addr": r.ip,
        "remote_user": dash(&r.user),
        "host": dash(&r.host),
        "request_method": r.method,
        "request_uri": url_safe(&r.url),
        "status": r.status,
        "body_bytes_sent": r.bytes,
        "request_length": r.cs_bytes,
        "request_time": r.tt_ms as f64 / 1000.0,
        "http_referer": dash(&r.referer),
        "http_user_agent": r.ua,
        "http_x_forwarded_for": dash(&r.xff),
    });
    format!("{v}\n")
}

const ZEEK_HEAD: &str = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\thttp\n#open\t2026-12-07-00-00-00\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\ttrans_depth\tmethod\thost\turi\treferrer\tversion\tuser_agent\torigin\trequest_body_len\tresponse_body_len\tstatus_code\tstatus_msg\tinfo_code\tinfo_msg\ttags\tusername\tpassword\tproxied\torig_fuids\torig_filenames\torig_mime_types\tresp_fuids\tresp_filenames\tresp_mime_types\n#types\ttime\tstring\taddr\tport\taddr\tport\tcount\tstring\tstring\tstring\tstring\tstring\tstring\tstring\tcount\tcount\tcount\tstring\tcount\tstring\tset[enum]\tstring\tstring\tset[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\tvector[string]\n";

/// Zeek's ASCII writer escapes the separator and non-printable bytes as \xNN.
fn zeek_field(s: &str) -> String {
    let s = dash(s);
    let mut o = String::new();
    for c in s.chars() {
        if (c as u32) < 0x20 || c == '\u{7f}' {
            let _ = write!(o, "\\x{:02x}", c as u32);
        } else {
            o.push(c);
        }
    }
    o
}

fn zeek_line(r: &Req, n: usize) -> String {
    // Zeek logs the URI as sent: spaces stay, control bytes are escaped
    let u = url_safe(&r.url);
    format!(
        "{}.{:06}\tCv{:015}\t{}\t{}\t10.0.0.5\t80\t1\t{}\t{}\t{}\t{}\t1.1\t{}\t-\t{}\t{}\t{}\tOK\t-\t-\t(empty)\t{}\t-\t-\t-\t-\t-\tF{:015}\t-\ttext/html\n",
        r.ts,
        0,
        n,
        r.ip,
        40000 + n % 20000,
        zeek_field(&r.method),
        zeek_field(&r.host),
        zeek_field(&u),
        zeek_field(&r.referer),
        zeek_field(&r.ua),
        r.cs_bytes.max(0),
        r.bytes.max(0),
        r.status,
        zeek_field(&r.user),
        n
    )
}

const DELIM_COLS: [&str; 13] = ["time", "client_ip", "method", "host", "url", "status", "bytes", "request_length", "request_time", "user_agent", "referer", "user", "x_forwarded_for"];

fn dq(s: &str) -> String {
    format!("\"{}\"", dash(s).replace('"', "\"\"").replace(['\n', '\r'], " "))
}

fn delim_line(r: &Req) -> String {
    [
        dq(&format!("{}Z", iso_time(r.ts))),
        dq(&r.ip),
        dq(&r.method),
        dq(&r.host),
        dq(&url_safe(&r.url)),
        dq(&r.status.to_string()),
        dq(&r.bytes.to_string()),
        dq(&r.cs_bytes.to_string()),
        dq(&format!("{:.3}", r.tt_ms as f64 / 1000.0)),
        dq(&r.ua),
        dq(&r.referer),
        dq(&r.user),
        dq(&r.xff),
    ]
    .join("|")
        + "\n"
}

// ------------------------------------------------- format samples ----

/// Every format IRTEX reads, with a header (if any) and a line writer.
struct Sample {
    file: &'static str,
    fmt: u8,
    head: String,
    line: fn(&Req, usize) -> String,
    /// fields the format carries: ua, referer, host, user, bytes
    has: &'static str,
}

fn samples() -> Vec<Sample> {
    vec![
        Sample { file: "iis_w3c.log", fmt: FMT_W3C, head: W3C_HEAD.into(), line: |r, _| w3c_line(r), has: "urhxb" },
        Sample {
            file: "iis_httperr.log",
            fmt: FMT_HTTPERR,
            head: "#Software: Microsoft HTTP API 2.0\n#Version: 1.0\n#Date: 2026-12-07 00:00:00\n#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename\n".into(),
            line: |r, _| {
                let (d, t) = date_time(r.ts);
                format!("{d} {t} {} 50123 10.0.0.5 443 HTTP/1.1 {} {} - {} - BadRequest -\n", r.ip, r.method, url_safe(&r.url), r.status)
            },
            has: "",
        },
        Sample {
            file: "cloudfront.log",
            fmt: FMT_CLOUDFRONT,
            head: "#Version: 1.0\n#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id x-host-header cs-protocol cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher x-edge-response-result-type cs-protocol-version\n".into(),
            line: |r, n| {
                let (d, t) = date_time(r.ts);
                let u = url_safe(&r.url);
                let (stem, qs) = split_url(&u);
                format!(
                    "{d}\t{t}\tFRA56-P1\t{}\t{}\t{}\td111111abcdef8.cloudfront.net\t{stem}\t{}\t{}\t{}\t{}\t-\tMiss\tReq{n:08}\t{}\thttps\t{}\t{:.3}\t-\tTLSv1.3\tTLS_AES_128_GCM_SHA256\tMiss\tHTTP/2.0\n",
                    r.bytes,
                    r.ip,
                    r.method,
                    r.status,
                    dash(&r.referer),
                    util::pct_encode(&r.ua),
                    dash(qs),
                    r.host,
                    r.cs_bytes,
                    r.tt_ms as f64 / 1000.0
                )
            },
            has: "urhb",
        },
        Sample { file: "apache_combined.log", fmt: FMT_COMBINED, head: String::new(), line: |r, _| combined_line(r, false), has: "urxb" },
        Sample {
            file: "apache_common.log",
            fmt: FMT_COMMON,
            head: String::new(),
            line: |r, _| format!("{} - {} [{}] \"{} {} HTTP/1.1\" {} {}\n", r.ip, user_field(&r.user), apache_time(r.ts), r.method, url_safe(&r.url), r.status, r.bytes),
            has: "xb",
        },
        Sample {
            file: "apache_vhost.log",
            fmt: FMT_VHOST,
            head: String::new(),
            line: |r, _| format!("{}:443 {}", r.host, combined_line(r, false)),
            has: "urhxb",
        },
        Sample {
            file: "iso_custom.log",
            fmt: FMT_ISO_CUSTOM,
            head: String::new(),
            line: |r, _| {
                let (d, t) = date_time(r.ts);
                format!("{} {} {} {d} {t}.000 +0000 {} HTTP/1.1 {} {} + 0 {} {} {} {}\n", r.host, r.ip, user_field(&r.user), r.method, r.status, r.bytes, r.tt_ms as i64 * 1000, q(&url_safe(&r.url)), q(&r.referer), q(&r.ua))
            },
            has: "urhxb",
        },
        Sample { file: "nginx_json.log", fmt: FMT_JSON, head: String::new(), line: |r, _| json_line(r), has: "urhxb" },
        Sample {
            file: "aws_alb.log",
            fmt: FMT_ALB,
            head: String::new(),
            line: |r, n| {
                format!(
                    "https {}.000000Z app/web-lb/50dc6c495c0c9188 {}:{} 10.0.0.1:80 0.000 {:.3} 0.000 {} {} {} {} \"{} https://{}:443{} HTTP/1.1\" {} ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/web/73e2d6bc24d8a067 \"Root=1-{n:08x}\" \"{}\" \"arn:aws:acm:eu-west-1:123456789012:certificate/1\" 0 {}.000000Z \"forward\" \"-\" \"-\" \"10.0.0.1:80\" \"{}\" \"-\" \"-\"\n",
                    iso_time(r.ts),
                    r.ip,
                    40000 + n,
                    r.tt_ms as f64 / 1000.0,
                    r.status,
                    r.status,
                    r.cs_bytes,
                    r.bytes,
                    r.method,
                    r.host,
                    url_safe(&r.url),
                    q(&r.ua),
                    r.host,
                    iso_time(r.ts),
                    r.status
                )
            },
            has: "uhb",
        },
        Sample {
            file: "aws_elb_classic.log",
            fmt: FMT_ELB,
            head: String::new(),
            line: |r, n| {
                format!(
                    "{}.000000Z web-elb {}:{} 10.0.0.1:80 0.000 {:.3} 0.000 {} {} {} {} \"{} https://{}:443{} HTTP/1.1\" {} ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2\n",
                    iso_time(r.ts),
                    r.ip,
                    40000 + n,
                    r.tt_ms as f64 / 1000.0,
                    r.status,
                    r.status,
                    r.cs_bytes,
                    r.bytes,
                    r.method,
                    r.host,
                    url_safe(&r.url),
                    q(&r.ua)
                )
            },
            has: "uhb",
        },
        Sample {
            file: "haproxy.log",
            fmt: FMT_HAPROXY,
            head: String::new(),
            line: |r, n| {
                let t = chrono::DateTime::from_timestamp(r.ts, 0).map(|d| (d.format("%b %e %H:%M:%S").to_string(), d.format("%d/%b/%Y:%H:%M:%S").to_string())).unwrap_or_default();
                format!("{} lb01 haproxy[2211]: {}:{} [{}.000] https-in~ web/s1 0/0/1/{}/{} {} {} - - ---- 3/3/0/0/0 0/0 \"{} {} HTTP/1.1\"\n", t.0, r.ip, 40000 + n, t.1, r.tt_ms.max(1) - 1, r.tt_ms.max(1), r.status, r.bytes, r.method, url_safe(&r.url))
            },
            has: "b",
        },
        Sample { file: "zeek_http.log", fmt: FMT_ZEEK, head: ZEEK_HEAD.into(), line: |r, n| zeek_line(r, n), has: "urhxb" },
        Sample {
            file: "zeek_http.json",
            fmt: FMT_ZEEK,
            head: String::new(),
            line: |r, n| {
                let v = serde_json::json!({"ts": r.ts as f64 + 0.25, "uid": format!("Cj{n:015}"), "id.orig_h": r.ip, "id.orig_p": 40000 + n, "id.resp_h": "10.0.0.5", "id.resp_p": 80, "trans_depth": 1, "method": r.method, "host": r.host, "uri": url_safe(&r.url), "referrer": dash(&r.referer), "version": "1.1", "user_agent": r.ua, "request_body_len": r.cs_bytes, "response_body_len": r.bytes, "status_code": r.status, "status_msg": "OK", "username": dash(&r.user), "resp_mime_types": ["text/html"]});
                format!("{v}\n")
            },
            has: "urhxb",
        },
        Sample { file: "pipe_with_header.log", fmt: FMT_DELIM, head: Out::Delimited.header(), line: |r, _| delim_line(r), has: "urhxb" },
        Sample {
            // no header line: read with --format pipe_example (config/formats.yaml)
            file: "pipe_example.log",
            fmt: FMT_DELIM,
            head: String::new(),
            line: |r, n| format!("{}Z|{}|{}|{}|{}|{}|{}|{}|sess-{n}\n", iso_time(r.ts), r.ip, r.method, url_safe(&r.url), r.status, r.bytes, r.ua.replace('|', "%7C"), if r.status >= 400 { "block" } else { "pass" }),
            has: "ub",
        },
    ]
}

/// A small, realistic set: a page view, a logon, SQL injection, a webshell and a scan.
pub fn sample_requests(t0: i64) -> Vec<Req> {
    let mut v = Vec::new();
    let mut r = Req::base(t0, "198.51.100.20".into());
    r.url = "/index.html".into();
    r.referer = "https://www.google.com/".into();
    v.push(r);
    let mut r = Req::base(t0 + 5, "198.51.100.21".into());
    r.method = "POST".into();
    r.url = "/account/login?returnUrl=%2Fhome".into();
    r.status = 302;
    r.user = "alice".into();
    v.push(r);
    let mut r = Req::base(t0 + 9, "203.0.113.66".into());
    r.url = "/products.php?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--".into();
    r.ua = "sqlmap/1.8.2#stable (https://sqlmap.org)".into();
    r.status = 500;
    v.push(r);
    let mut r = Req::base(t0 + 12, "203.0.113.67".into());
    r.method = "POST".into();
    r.url = "/uploads/cmd.php?c=id".into();
    r.ua = "curl/8.5.0".into();
    r.xff = "10.1.2.3".into();
    v.push(r);
    let mut r = Req::base(t0 + 15, "203.0.113.68".into());
    r.url = "/.env".into();
    r.status = 404;
    r.bytes = 0;
    r.ua = "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))".into();
    v.push(r);
    v
}

// ------------------------------------------------ rule triggers ----

/// What one field must hold, as found in a rule.
#[derive(Clone, Debug)]
enum Want {
    Lit(Op, String),
    Re(String, bool, bool),
    Ip(String),
    Num(String, f64),
    Exists,
    Null,
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick(&mut self, n: usize) -> usize {
        if n <= 1 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

/// Atoms that make `e` evaluate to `want`: `pos` must hold, `neg` must not. `seed` 0 always takes
/// the first way, others vary.
fn choose(e: &Expr, want: bool, rng: &mut Rng, seed: u64, pos: &mut Vec<u32>, neg: &mut Vec<u32>) -> bool {
    match e {
        Expr::Atom(a) => {
            if want {
                pos.push(*a);
            } else {
                neg.push(*a);
            }
            true
        }
        Expr::Const(b) => *b == want,
        Expr::Not(x) => choose(x, !want, rng, seed, pos, neg),
        Expr::And(xs) | Expr::Or(xs) => {
            let all = matches!(e, Expr::And(_)) == want;
            if all {
                xs.iter().all(|x| choose(x, want, rng, seed, pos, neg))
            } else {
                // one branch is enough: try them from a varying start
                let start = if seed == 0 { 0 } else { rng.pick(xs.len()) };
                for k in 0..xs.len() {
                    let x = &xs[(start + k) % xs.len()];
                    let (mp, mn) = (pos.len(), neg.len());
                    if choose(x, want, rng, seed, pos, neg) {
                        return true;
                    }
                    pos.truncate(mp);
                    neg.truncate(mn);
                }
                false
            }
        }
    }
}

/// Removes look-around groups, which the generator cannot reason about.
fn strip_lookaround(p: &str) -> String {
    let b: Vec<char> = p.chars().collect();
    let mut o = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '\\' && i + 1 < b.len() {
            o.push(b[i]);
            o.push(b[i + 1]);
            i += 2;
            continue;
        }
        let rest: String = b[i..b.len().min(i + 4)].iter().collect();
        // a positive look-around asks for text that must be there: generate it like a group
        if rest.starts_with("(?=") {
            o.push_str("(?:");
            i += 3;
            continue;
        }
        if rest.starts_with("(?<=") {
            o.push_str("(?:");
            i += 4;
            continue;
        }
        if rest.starts_with("(?!") || rest.starts_with("(?<!") {
            let mut depth = 0;
            let mut j = i;
            while j < b.len() {
                match b[j] {
                    '\\' => j += 1,
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        o.push(b[i]);
        i += 1;
    }
    o
}

const PREFER: &str = "abcdefghijklmnopqrstuvwxyz0123456789/._-= ABCDEFGHIJKLMNOPQRSTUVWXYZ";

fn class_char(c: &Class, rng: &mut Rng, seed: u64) -> Option<char> {
    let has = |ch: char| match c {
        Class::Unicode(u) => u.ranges().iter().any(|r| r.start() <= ch && ch <= r.end()),
        Class::Bytes(b) => b.ranges().iter().any(|r| r.start() as u32 <= ch as u32 && ch as u32 <= r.end() as u32),
    };
    let ok: Vec<char> = PREFER.chars().filter(|ch| has(*ch)).collect();
    if !ok.is_empty() {
        return Some(if seed == 0 { ok[0] } else { ok[rng.pick(ok.len().min(4))] });
    }
    match c {
        Class::Unicode(u) => u.ranges().iter().map(|r| r.start()).find(|ch| (*ch as u32) >= 0x20).or_else(|| u.ranges().first().map(|r| r.start())),
        Class::Bytes(b) => b.ranges().first().map(|r| r.start() as char),
    }
}

/// A string the regex matches (best effort), and whether it is anchored at the start and end.
fn gen_hir(h: &Hir, rng: &mut Rng, seed: u64, out: &mut String) {
    match h.kind() {
        HirKind::Look(l) => {
            if matches!(l, Look::WordAscii | Look::WordUnicode | Look::WordStartAscii | Look::WordStartUnicode | Look::WordEndAscii | Look::WordEndUnicode | Look::WordStartHalfAscii | Look::WordStartHalfUnicode | Look::WordEndHalfAscii | Look::WordEndHalfUnicode) {
                out.push(BOUNDARY);
            }
        }
        HirKind::Empty => {}
        HirKind::Literal(l) => out.push_str(&String::from_utf8_lossy(&l.0)),
        HirKind::Class(c) => {
            if let Some(ch) = class_char(c, rng, seed) {
                out.push(ch);
            }
        }
        HirKind::Repetition(r) => {
            let n = if seed == 0 || r.min > 0 { r.min.max(if r.max == Some(0) { 0 } else { r.min }) } else { r.min + (rng.pick(2) as u32).min(r.max.unwrap_or(u32::MAX) - r.min) };
            for _ in 0..n.min(400) {
                gen_hir(&r.sub, rng, seed, out);
            }
        }
        HirKind::Capture(c) => gen_hir(&c.sub, rng, seed, out),
        HirKind::Concat(xs) => {
            for x in xs {
                gen_hir(x, rng, seed, out);
            }
        }
        HirKind::Alternation(xs) => {
            let k = if seed == 0 { 0 } else { rng.pick(xs.len()) };
            gen_hir(&xs[k], rng, seed, out);
        }
    }
}

fn anchors(h: &Hir) -> (bool, bool) {
    let first = |h: &Hir| -> bool {
        match h.kind() {
            HirKind::Look(l) => matches!(l, Look::Start | Look::StartLF | Look::StartCRLF),
            _ => false,
        }
    };
    let last = |h: &Hir| -> bool {
        match h.kind() {
            HirKind::Look(l) => matches!(l, Look::End | Look::EndLF | Look::EndCRLF),
            _ => false,
        }
    };
    match h.kind() {
        HirKind::Concat(xs) => (xs.first().map(first).unwrap_or(false), xs.last().map(last).unwrap_or(false)),
        HirKind::Capture(c) => anchors(&c.sub),
        _ => (first(h), last(h)),
    }
}

const BOUNDARY: char = '\u{1}';

/// A word boundary between two word characters needs a separator; elsewhere it needs nothing.
fn resolve_boundaries(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let word = |x: Option<&char>| x.map(|x| x.is_alphanumeric() || *x == '_').unwrap_or(false);
    let mut o = String::new();
    for (i, ch) in c.iter().enumerate() {
        if *ch == BOUNDARY {
            let prev = c[..i].iter().rev().find(|x| **x != BOUNDARY);
            let next = c[i + 1..].iter().find(|x| **x != BOUNDARY);
            if word(prev) && word(next) && !o.ends_with(' ') {
                o.push(' ');
            }
        } else {
            o.push(*ch);
        }
    }
    o
}

fn gen_regex(p: &str, rng: &mut Rng, seed: u64) -> Option<(String, bool, bool)> {
    let h = regex_syntax::ParserBuilder::new().build().parse(p).or_else(|_| regex_syntax::ParserBuilder::new().build().parse(&strip_lookaround(p))).ok()?;
    let mut s = String::new();
    gen_hir(&h, rng, seed, &mut s);
    let s = resolve_boundaries(&s);
    let (a, b) = anchors(&h);
    Some((s, a, b))
}

/// Puts the wants of one field together: equals wins, then prefix + contains + suffix.
fn compose(w: &[Want], sep: &str) -> Option<String> {
    let mut pre = String::new();
    let mut mid: Vec<String> = Vec::new();
    let mut suf = String::new();
    for x in w {
        match x {
            Want::Lit(Op::Equals, v) | Want::Re(v, true, true) => return Some(v.clone()),
            Want::Lit(Op::StartsWith, v) | Want::Re(v, true, false) => {
                if v.len() > pre.len() {
                    pre = v.clone();
                }
            }
            Want::Lit(Op::EndsWith, v) | Want::Re(v, false, true) => {
                if v.len() > suf.len() {
                    suf = v.clone();
                }
            }
            Want::Lit(Op::Contains, v) | Want::Re(v, false, false) => {
                if !mid.iter().any(|m| m.to_ascii_lowercase().contains(&v.to_ascii_lowercase())) && !pre.to_ascii_lowercase().contains(&v.to_ascii_lowercase()) {
                    mid.push(v.clone());
                }
            }
            _ => {}
        }
    }
    if pre.is_empty() && mid.is_empty() && suf.is_empty() {
        return None;
    }
    Some(format!("{pre}{}{suf}", mid.join(sep)))
}

/// A request that should trigger `rule`, built from the atoms that make its condition true.
fn synth(rule: &Rule, atoms: &[AtomDef], seed: u64, ts: i64, ip: String) -> Option<(Req, BTreeSet<Src>)> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (seed.wrapping_mul(0x2545_f491_4f6c_dd1d)) ^ rule.id.len() as u64);
    let mut picked = Vec::new();
    let mut negs = Vec::new();
    if !choose(&rule.cond, true, &mut rng, seed, &mut picked, &mut negs) {
        return None;
    }
    // a test that must be false on a field that must then be present ("not null")
    for a in &negs {
        let d = &atoms[*a as usize];
        if matches!(d.matcher, Matcher::Null | Matcher::Exists(false)) {
            picked.push(u32::MAX - *a);
        }
    }
    let mut by: HashMap<(Src, u8), Vec<Want>> = HashMap::new(); // view: 0 full 1 path 2 query 3 ext
    let mut srcs = BTreeSet::new();
    for a in picked {
        let not_null = a > atoms.len() as u32;
        let d = &atoms[if not_null { (u32::MAX - a) as usize } else { a as usize }];
        let view = match d.view {
            View::Full => 0u8,
            View::Path => 1,
            View::Query => 2,
            View::Ext => 3,
        };
        let pick = |vals: &Vec<String>, rng: &mut Rng| -> usize { if seed == 0 { 0 } else { rng.pick(vals.len()) } };
        let mut ws: Vec<Want> = Vec::new();
        match &d.matcher {
            Matcher::Lit { op, values, all, .. } => {
                if values.is_empty() {
                    continue;
                }
                if *all {
                    ws.extend(values.iter().map(|v| Want::Lit(*op, v.clone())));
                } else {
                    let k = pick(values, &mut rng);
                    ws.push(Want::Lit(*op, values[k].clone()));
                }
            }
            Matcher::Re { res, all } => {
                if res.is_empty() {
                    continue;
                }
                let idx: Vec<usize> = if *all { (0..res.len()).collect() } else { vec![pick(res, &mut rng)] };
                for k in idx {
                    let (s, a0, a1) = gen_regex(&res[k], &mut rng, seed)?;
                    ws.push(Want::Re(s, a0, a1));
                }
            }
            Matcher::Cidr(nets) => {
                if let Some(n) = nets.first() {
                    ws.push(Want::Ip(host_in(n)));
                }
            }
            Matcher::Num(c, v) => ws.push(Want::Num(c.clone(), *v)),
            Matcher::Exists(true) => ws.push(Want::Exists),
            Matcher::Exists(false) | Matcher::Null => ws.push(if not_null { Want::Exists } else { Want::Null }),
        }
        srcs.insert(d.src);
        by.entry((d.src, view)).or_default().extend(ws);
    }
    let mut r = Req::base(ts, ip);
    let placement = seed % 3;
    let mut path_w: Vec<Want> = by.remove(&(Src::Url, 1)).unwrap_or_default();
    let mut query_w: Vec<Want> = by.remove(&(Src::Url, 2)).unwrap_or_default();
    let ext_w: Vec<Want> = by.remove(&(Src::Url, 3)).unwrap_or_default();
    let mut full_w: Vec<Want> = by.remove(&(Src::Url, 0)).unwrap_or_default();
    // keyword tests (url, user agent, referrer): in the URL, or the user agent on later tries
    let kw: Vec<Want> = [0u8, 1, 2, 3].iter().flat_map(|v| by.remove(&(Src::Keyword, *v)).unwrap_or_default()).collect();
    let mut kw_ua: Vec<Want> = Vec::new();
    if seed % 2 == 0 {
        full_w.extend(kw);
    } else {
        kw_ua = kw;
    }
    // a whole-URL value: the path side when it looks like a path, the query side otherwise
    let mut full_fixed: Option<String> = None;
    let mut need_q = false;
    for w in full_w {
        match &w {
            Want::Lit(Op::Equals, v) | Want::Re(v, true, true) => full_fixed = Some(v.clone()),
            Want::Lit(Op::StartsWith, v) | Want::Re(v, true, false) => match v.find('?') {
                Some(i) => {
                    need_q = true;
                    path_w.push(Want::Lit(Op::StartsWith, v[..i].to_string()));
                    query_w.insert(0, Want::Lit(Op::StartsWith, v[i + 1..].to_string()));
                }
                None => path_w.push(w.clone()),
            },
            Want::Lit(_, v) | Want::Re(v, _, _) => {
                let to_path = match placement {
                    0 => v.starts_with('/') || v.starts_with('.') || !v.contains(['=', '&', '(', '\'', ' ', '<', '"']),
                    1 => true,
                    _ => false,
                };
                if v.contains('?') && !matches!(w, Want::Lit(Op::EndsWith, _)) {
                    let i = v.find('?').unwrap();
                    need_q = true;
                    path_w.push(Want::Lit(Op::EndsWith, v[..i].to_string()));
                    query_w.insert(0, Want::Lit(Op::StartsWith, v[i + 1..].to_string()));
                } else if to_path {
                    path_w.push(w.clone());
                } else {
                    query_w.push(w.clone());
                }
            }
            _ => {}
        }
    }
    if let Some(f) = full_fixed {
        r.url = if f.starts_with('/') { f } else { format!("/{f}") };
    } else {
        let mut path = compose(&path_w, if seed < 3 { "" } else { "/" }).unwrap_or_else(|| "/".into());
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        for w in &ext_w {
            if let Want::Lit(_, e) | Want::Re(e, _, _) = w {
                let e = e.trim_start_matches('.');
                if !path.to_ascii_lowercase().ends_with(&format!(".{}", e.to_ascii_lowercase())) {
                    path = format!("{}{}.{e}", path.trim_end_matches('/'), if path.ends_with('/') || path == "/" { "/index" } else { "" });
                }
            }
        }
        r.url = match compose(&query_w, if seed < 3 { "" } else { "&" }) {
            Some(q) => format!("{path}?{q}"),
            // a real request with a ? carries a query; IIS logs an empty one as "-"
            None if need_q => format!("{path}?_=1"),
            None => path,
        };
    }
    let text = |src: Src, by: &mut HashMap<(Src, u8), Vec<Want>>| -> Vec<Want> { [0u8, 1, 2, 3].iter().flat_map(|v| by.remove(&(src, *v)).unwrap_or_default()).collect() };
    let mut ua = text(Src::Ua, &mut by);
    ua.extend(kw_ua);
    if ua.iter().any(|x| matches!(x, Want::Null)) {
        r.ua = "-".into();
    } else if !ua.is_empty() {
        let mut v = compose(&ua, " ").unwrap_or_else(|| BROWSER.into());
        // log formats that trim their fields would lose a leading or trailing space
        if v.starts_with(char::is_whitespace) {
            v = format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64){v}");
        }
        if v.ends_with(char::is_whitespace) {
            v.push_str("1.0");
        }
        r.ua = v;
    }
    for (src, slot) in [(Src::Ref, &mut r.referer), (Src::Host, &mut r.host), (Src::User, &mut r.user), (Src::Xff, &mut r.xff)] {
        let w = text(src, &mut by);
        if w.iter().any(|x| matches!(x, Want::Exists)) {
            *slot = match src {
                Src::Ref => "https://www.example.com/".into(),
                Src::Xff => "198.51.100.9".into(),
                Src::User => "validator".into(),
                _ => "www.example.com".into(),
            };
        }
        if w.iter().any(|x| matches!(x, Want::Null)) {
            *slot = "-".into();
        } else if let Some(v) = compose(&w, "") {
            *slot = v.trim().to_string();
        } else if let Some(Want::Ip(v)) = w.iter().find(|x| matches!(x, Want::Ip(_))) {
            *slot = v.clone();
        }
    }
    let m = text(Src::Method, &mut by);
    if let Some(v) = compose(&m, "") {
        r.method = v.to_ascii_uppercase();
    }
    for w in text(Src::Ip, &mut by) {
        match w {
            Want::Ip(v) | Want::Lit(Op::Equals, v) => r.ip = v,
            _ => {}
        }
    }
    let st = text(Src::Status, &mut by);
    if let Some(v) = compose(&st, "") {
        r.status = v.trim().parse().unwrap_or(200);
    }
    for w in &st {
        if let Want::Num(c, v) = w {
            r.status = num_for(c, *v) as u16;
        }
    }
    for (src, slot) in [(Src::Bytes, &mut r.bytes), (Src::CsBytes, &mut r.cs_bytes)] {
        for w in text(src, &mut by) {
            match w {
                Want::Num(c, v) => *slot = num_for(&c, v),
                Want::Lit(Op::Equals, v) => *slot = v.parse().unwrap_or(*slot),
                _ => {}
            }
        }
    }
    for w in text(Src::TimeTaken, &mut by) {
        if let Want::Num(c, v) = w {
            r.tt_ms = num_for(&c, v) as i32;
        }
    }
    for w in text(Src::SubStatus, &mut by) {
        match w {
            Want::Num(c, v) => r.substatus = num_for(&c, v) as i16,
            Want::Lit(Op::Equals, v) => r.substatus = v.parse().unwrap_or(r.substatus),
            _ => {}
        }
    }
    for w in text(Src::Win32, &mut by) {
        match w {
            Want::Num(c, v) => r.win32 = num_for(&c, v) as i32,
            Want::Lit(Op::Equals, v) => r.win32 = v.parse().unwrap_or(r.win32),
            _ => {}
        }
    }
    // a test that must be false: move a default value out of its way
    for a in &negs {
        let d = &atoms[*a as usize];
        let Matcher::Lit { op, values, .. } = &d.matcher else { continue };
        let (slot, others): (&mut String, &[&str]) = match d.src {
            Src::Host => (&mut r.host, &["files.example-cdn.top", "203.0.113.200", "-"]),
            Src::Ua => (&mut r.ua, &["curl/8.5.0", "python-requests/2.32.3", "-"]),
            Src::Ref => (&mut r.referer, &["-", "https://search.example.net/"]),
            _ => continue,
        };
        if values.iter().any(|v| lit_match(*op, slot, v)) {
            if let Some(o) = others.iter().find(|o| !values.iter().any(|v| lit_match(*op, o, v))) {
                *slot = o.to_string();
            }
        }
    }
    Some((r, srcs))
}

fn lit_match(op: Op, val: &str, v: &str) -> bool {
    let (a, b) = (val.to_ascii_lowercase(), v.to_ascii_lowercase());
    match op {
        Op::Contains => a.contains(&b),
        Op::StartsWith => a.starts_with(&b),
        Op::EndsWith => a.ends_with(&b),
        Op::Equals => a == b,
    }
}

fn num_for(c: &str, v: f64) -> i64 {
    match c {
        "gt" => v.floor() as i64 + 1,
        "gte" => v.ceil() as i64,
        "lt" => (v.ceil() as i64 - 1).max(0),
        _ => (v.floor() as i64).max(0),
    }
}

fn host_in(n: &Net) -> String {
    let a = n.addr + if n.prefix < 127 { 1 } else { 0 };
    crate::net::fmt_ip(a)
}

// ------------------------------------------------------------- runner ----

pub struct RuleResult {
    pub rule: usize,
    pub req: Option<Req>,
    /// per RULE_FORMATS: Some(true) fired, Some(false) did not, None not applicable
    pub per: [Option<bool>; 5],
    pub note: String,
}

struct Written {
    files: Vec<PathBuf>,
    /// per file: line number -> what was written there
    lines: Vec<HashMap<u32, usize>>,
}

fn write_set(dir: &Path, outs: &[(String, String, Vec<(usize, String)>)]) -> Result<Written> {
    std::fs::create_dir_all(dir)?;
    let mut files = Vec::new();
    let mut lines = Vec::new();
    for (file, head, rows) in outs {
        let p = dir.join(file);
        let mut text = head.clone();
        let mut map = HashMap::new();
        let mut n = head.lines().count() as u32;
        for (k, l) in rows {
            n += 1;
            map.insert(n, *k);
            text.push_str(l);
        }
        std::fs::write(&p, text)?;
        files.push(p);
        lines.push(map);
    }
    Ok(Written { files, lines })
}

fn read_back(w: &Written, custom: &[parse::Delim]) -> (Vec<Event>, Strings, Vec<load::FileInfo>) {
    let strings = Strings::new();
    let opts = load::Opts { client: ClientField::CIp, from: i64::MIN, to: i64::MAX, custom: Arc::new(custom.to_vec()) };
    let l = load::load(w.files.clone(), &strings, &opts, num_cpus::get().max(2), false);
    (l.events, strings, l.files)
}

pub struct FormatResult {
    pub file: String,
    pub format: String,
    pub written: usize,
    pub read: usize,
    pub right_format: usize,
    pub fields_ok: usize,
    pub problems: Vec<String>,
}

/// Writes the format samples to `dir` and reads them back.
pub fn check_formats(dir: &Path, custom: &[parse::Delim]) -> Result<Vec<FormatResult>> {
    let t0 = util::parse_any_time(b"2026-12-07T10:00:00Z").unwrap_or(0);
    let reqs = sample_requests(t0);
    let ss = samples();
    let outs: Vec<(String, String, Vec<(usize, String)>)> = ss.iter().map(|s| (s.file.to_string(), s.head.clone(), reqs.iter().enumerate().map(|(k, r)| (k, (s.line)(r, k + 1))).collect())).collect();
    let w = write_set(dir, &outs)?;
    let (events, strings, _) = read_back(&w, custom);
    let mut res: Vec<FormatResult> = ss.iter().map(|s| FormatResult { file: s.file.into(), format: FORMAT_NAMES[s.fmt as usize].into(), written: reqs.len(), read: 0, right_format: 0, fields_ok: 0, problems: vec![] }).collect();
    for e in &events {
        let f = e.file as usize;
        let Some(&k) = w.lines[f].get(&e.line) else { continue };
        let s = &ss[f];
        let r = &reqs[k];
        let x = &mut res[f];
        x.read += 1;
        if e.fmt == s.fmt {
            x.right_format += 1;
        } else {
            x.problems.push(format!("line {}: read as {}", e.line, FORMAT_NAMES[e.fmt as usize]));
        }
        let mut bad: Vec<String> = Vec::new();
        let g = |y: Sym| strings.get(y).to_string();
        let mut cmp = |name: &str, got: String, want: String| {
            if got != want {
                bad.push(format!("{name} {got:?} (wrote {want:?})"));
            }
        };
        cmp("time", util::fmt_ts(e.ts), util::fmt_ts(r.ts));
        cmp("ip", g(e.ip), r.ip.clone());
        cmp("method", g(e.method), r.method.clone());
        cmp("url", g(e.url), url_safe(&r.url));
        cmp("status", e.status.to_string(), r.status.to_string());
        if s.has.contains('b') {
            cmp("bytes", e.bytes.to_string(), r.bytes.to_string());
        }
        if s.has.contains('u') {
            cmp("user agent", g(e.ua), r.ua.clone());
        }
        if s.has.contains('r') {
            cmp("referrer", g(e.referer), r.referer.clone());
        }
        if s.has.contains('h') {
            cmp("host", g(e.host), r.host.clone());
        }
        if s.has.contains('x') {
            cmp("user", g(e.user), user_field(&r.user));
        }
        if bad.is_empty() {
            x.fields_ok += 1;
        } else {
            x.problems.push(format!("line {}: {}", e.line, bad.join(", ")));
        }
    }
    Ok(res)
}

/// Builds, writes and checks a trigger for every rule.
pub fn check_rules(dir: &Path, rules: &[Rule], atoms: &[AtomDef], engine: &crate::engine::Engine, custom: &[parse::Delim]) -> Result<Vec<RuleResult>> {
    let t0 = util::parse_any_time(b"2026-12-07T00:00:00Z").unwrap_or(0);
    let mut results: Vec<RuleResult> = rules.iter().enumerate().filter(|(_, r)| !r.behavior).map(|(i, _)| RuleResult { rule: i, req: None, per: [None; 5], note: String::new() }).collect();
    let mut srcs_of: Vec<BTreeSet<Src>> = vec![BTreeSet::new(); results.len()];
    let tries = 9u64;
    for seed in 0..tries {
        let todo: Vec<usize> = (0..results.len()).filter(|k| seed == 0 || results[*k].per.iter().any(|p| *p == Some(false)) || results[*k].req.is_none()).collect();
        if todo.is_empty() {
            break;
        }
        let mut cand: Vec<(usize, Req)> = Vec::new();
        for &k in &todo {
            let i = results[k].rule;
            let ts = t0 + k as i64 * 7;
            let ip = format!("198.18.{}.{}", k / 250, k % 250 + 1);
            match synth(&rules[i], atoms, seed, ts, ip) {
                Some((r, s)) => {
                    srcs_of[k] = s;
                    cand.push((k, r));
                }
                None => {
                    if seed == 0 {
                        results[k].note = "the rule tests a field web access logs do not have (see irtex list-rules --warnings), or its condition cannot be met".into();
                    }
                }
            }
        }
        if cand.is_empty() {
            continue;
        }
        // one file per format, one line per rule
        let outs: Vec<(String, String, Vec<(usize, String)>)> = RULE_FORMATS
            .iter()
            .map(|o| (o.file().to_string(), o.header(), cand.iter().enumerate().map(|(n, (k, r))| (*k, o.line(r, n + 1))).collect()))
            .collect();
        let tmp = dir.join(format!(".try{seed}"));
        let w = write_set(&tmp, &outs)?;
        let (events, strings, _) = read_back(&w, custom);
        let hits = engine.detect(&events, &strings);
        let mut fired: HashMap<(usize, usize), bool> = HashMap::new();
        for (ei, e) in events.iter().enumerate() {
            let f = e.file as usize;
            if let Some(&k) = w.lines[f].get(&e.line) {
                let rid = results[k].rule as u32;
                let v = fired.entry((k, f)).or_insert(false);
                *v |= hits.of(ei).contains(&rid);
            }
        }
        for (k, r) in &cand {
            let rule = &rules[results[*k].rule];
            let mut per = [None; 5];
            for (fi, o) in RULE_FORMATS.iter().enumerate() {
                let applies = (rule.formats == 0 || rule.formats >> o.fmt() & 1 == 1) && srcs_of[*k].iter().all(|s| o.carries(*s));
                if applies {
                    per[fi] = Some(*fired.get(&(*k, fi)).unwrap_or(&false));
                }
            }
            let score = |p: &[Option<bool>; 5]| p.iter().filter(|x| **x == Some(true)).count();
            let old = &results[*k];
            if old.req.is_none() || score(&per) > score(&old.per) {
                results[*k].per = per;
                results[*k].req = Some(r.clone());
                results[*k].note.clear();
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
    // the final files: the best request of every rule, in every format
    let keep: Vec<&RuleResult> = results.iter().filter(|r| r.req.is_some()).collect();
    let outs: Vec<(String, String, Vec<(usize, String)>)> = RULE_FORMATS
        .iter()
        .enumerate()
        .map(|(fi, o)| {
            (
                o.file().to_string(),
                o.header(),
                keep.iter().enumerate().filter(|(_, r)| r.per[fi].is_some()).map(|(n, r)| (n, o.line(r.req.as_ref().unwrap(), n + 1))).collect(),
            )
        })
        .collect();
    write_set(dir, &outs)?;
    for r in results.iter_mut() {
        if r.req.is_some() && r.per.iter().all(|p| p.is_none()) {
            r.note = "fields this rule tests are in none of the five formats".into();
        }
    }
    Ok(results)
}

pub fn write_csv(path: &Path, rules: &[Rule], res: &[RuleResult]) -> Result<()> {
    let mut w = crate::report::csv_writer(path)?;
    let mut head = vec!["RuleID", "Ruleset", "Level", "Result"];
    head.extend(RULE_FORMATS.iter().map(|o| o.name()));
    head.extend(["Method", "URL", "UserAgent", "Host", "Status", "Title", "Note", "File"]);
    w.write_record(&head)?;
    for x in res {
        let r = &rules[x.rule];
        let mut row: Vec<String> = vec![r.id.clone(), r.ruleset.clone(), r.level.upper().into(), verdict(x).into()];
        row.extend(x.per.iter().map(|p| match p {
            Some(true) => "fires".to_string(),
            Some(false) => "MISSED".to_string(),
            None => "n/a".to_string(),
        }));
        match &x.req {
            Some(q) => row.extend([q.method.clone(), url_safe(&q.url), q.ua.clone(), q.host.clone(), q.status.to_string()]),
            None => row.extend(["".to_string(), "".into(), "".into(), "".into(), "".into()]),
        }
        row.extend([r.title.clone(), x.note.clone(), r.path.clone()]);
        w.write_record(&row)?;
    }
    w.flush()?;
    Ok(())
}

pub fn verdict(x: &RuleResult) -> &'static str {
    let fired = x.per.iter().filter(|p| **p == Some(true)).count();
    let missed = x.per.iter().filter(|p| **p == Some(false)).count();
    match (x.req.is_some(), fired, missed) {
        (false, _, _) => "NOT GENERATED",
        (true, 0, 0) => "NO FORMAT",
        (true, 0, _) => "FAILED",
        (true, _, 0) => "OK",
        _ => "PARTIAL",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn regex_gen() {
        let mut rng = Rng(7);
        let (s, a, b) = gen_regex(r"(?i)^/wp-content/plugins/[a-z_-]+/.*\.php$", &mut rng, 0).unwrap();
        assert!(a && b);
        assert!(regex::Regex::new(r"(?i)^/wp-content/plugins/[a-z_-]+/.*\.php$").unwrap().is_match(&s), "{s}");
        let (s, _, _) = gen_regex(r"union\s+(all\s+)?select", &mut rng, 0).unwrap();
        assert!(regex::Regex::new(r"union\s+(all\s+)?select").unwrap().is_match(&s), "{s}");
        assert_eq!(strip_lookaround(r"a(?!b)c(?<=x\))d"), r"ac(?:x\))d");
        let (s, _, _) = gen_regex(r"(?i)java\b.+(?:runtime|processbuilder)", &mut rng, 0).unwrap();
        assert!(regex::Regex::new(r"(?i)java\b.+(?:runtime|processbuilder)").unwrap().is_match(&s), "{s}");
    }
    #[test]
    fn writers_escape() {
        let mut r = Req::base(0, "203.0.113.5".into());
        r.url = "/a b\"c".into();
        r.ua = "x \"y\" \\z".into();
        let l = combined_line(&r, false);
        let p = parse::parse_ncsa(l.trim_end()).unwrap();
        assert_eq!(p.url, "/a%20b%22c");
        assert_eq!(p.ua, "x \"y\" \\z");
    }
}
