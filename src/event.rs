//! The normalized request record. Strings are interned: a value that repeats across millions of
//! requests (a user agent, a URL, an IP) is stored once, and every check on it runs once.

use lasso::{Spur, ThreadedRodeo};

pub type Sym = Spur;

#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub ts: i64,      // seconds since the epoch, UTC
    pub ip: Sym,      // client (per --client)
    pub method: Sym,  // upper case
    pub url: Sym,     // path?query as logged
    pub ua: Sym,
    pub referer: Sym,
    pub host: Sym,
    pub user: Sym,
    pub xff: Sym,
    /// important fields of custom formats and Zeek ("name=value; ..."), "-" when none
    pub extra: Sym,
    pub bytes: i64,   // response bytes, -1 = not logged
    pub cs_bytes: i64, // request bytes, -1 = not logged
    pub tt_ms: i32,   // time taken in ms, -1 = not logged
    pub status: u16,  // 0 = not logged
    pub substatus: i16,
    pub win32: i32,
    pub file: u32,
    pub line: u32,
    pub fmt: u8,
}

/// Formats we read; index into FORMAT_NAMES.
pub const FMT_W3C: u8 = 0;
pub const FMT_HTTPERR: u8 = 1;
pub const FMT_CLOUDFRONT: u8 = 2;
pub const FMT_COMBINED: u8 = 3;
pub const FMT_COMMON: u8 = 4;
pub const FMT_VHOST: u8 = 5;
pub const FMT_ISO_CUSTOM: u8 = 6;
pub const FMT_JSON: u8 = 7;
pub const FMT_ALB: u8 = 8;
pub const FMT_ELB: u8 = 9;
pub const FMT_HAPROXY: u8 = 10;
pub const FMT_ZEEK: u8 = 11;
pub const FMT_DELIM: u8 = 12;
pub const NFMT: usize = 13;
pub const FORMAT_NAMES: [&str; NFMT] = [
    "IIS W3C",
    "IIS HTTPERR",
    "AWS CloudFront",
    "Apache/Nginx combined",
    "Apache/Nginx common",
    "Apache/Nginx vhost_combined",
    "Apache custom (ISO time)",
    "JSON access log",
    "AWS ALB",
    "AWS Classic ELB",
    "HAProxy",
    "Zeek http.log",
    "Delimited (custom)",
];

/// The interner shared by every worker, plus the symbol of the "not logged" value.
pub struct Strings {
    pub rodeo: ThreadedRodeo,
    pub dash: Sym,
    pub empty_ua: Sym,
}

impl Strings {
    pub fn new() -> Self {
        let rodeo = ThreadedRodeo::new();
        let dash = rodeo.get_or_intern_static("-");
        let empty_ua = rodeo.get_or_intern_static("(not logged)");
        Strings { rodeo, dash, empty_ua }
    }
    #[inline]
    pub fn get(&self, s: Sym) -> &str {
        self.rodeo.resolve(&s)
    }
    #[inline]
    pub fn intern(&self, s: &str) -> Sym {
        if s.is_empty() {
            return self.dash;
        }
        self.rodeo.get_or_intern(s)
    }
}

impl Default for Strings {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
pub fn sym_idx(s: Sym) -> usize {
    use lasso::Key;
    s.into_usize()
}
