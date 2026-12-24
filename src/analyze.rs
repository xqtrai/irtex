//! Everything after the rules ran: soft 404s, the answer class of each request, behaviour checks
//! per IP (attack, account abuse and exfiltration checks), IP aggregation and scoring, one label per
//! request, and clusters of related IPs.

use crate::config::Thresholds;
use crate::engine::Hits;
use crate::event::*;
use crate::intel::IocMatch;
use crate::rules::*;
use crate::util;
use ahash::{AHashMap, AHashSet};
use rayon::prelude::*;
use regex::Regex;

pub const NONE: u32 = u32::MAX;

// ------------------------------------------------------------ behaviours ----
// Checks that need more than one request. They are rules too (with no condition), so they get a
// label in the timeline, an entry in the rule list and a level, like any other rule.
pub struct BehDef {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub level: Level,
    pub priority: i32,
    pub attack: &'static str,
    pub owasp: &'static str,
    pub description: &'static str,
}

macro_rules! beh {
    ($($c:ident = $id:expr, $title:expr, $cat:expr, $lv:ident, $prio:expr, $att:expr, $ow:expr, $desc:expr;)*) => {
        pub const BEHAVIORS: &[BehDef] = &[$(BehDef { id: $id, title: $title, category: $cat, level: Level::$lv, priority: $prio, attack: $att, owasp: $ow, description: $desc }),*];
        #[allow(non_camel_case_types, clippy::upper_case_acronyms, dead_code)]
        #[derive(Clone, Copy)]
        pub enum B { $($c),* }
    };
}

beh! {
    Recon404 = "RECON-404", "Many requests for paths that do not exist (content discovery)", "recon", Medium, 20, "T1595.003", "", "The IP asked for many different paths answered 404/410 or with the site's catch-all page. LOW from 20 distinct paths, MEDIUM from 100.";
    AuthFail = "AUTH-FAIL", "Failed logons or repeated logon form posts (password guessing)", "creds", High, 45, "T1110", "A07 Auth Failures", "401 answers (not the 401.2 Windows challenge), Win32 1326, OWA reason=2, or many POSTs to a logon URL. MEDIUM from 10 per hour or 5 usernames, HIGH from 100 in total or 50 in one hour.";
    LoginAfterFail = "LOGIN-AFTER-FAIL", "Successful logon after many failures", "creds", High, 70, "T1110", "A07 Auth Failures", "A logon POST answered with a redirect, or a request with an authenticated user, after 5 or more failed logons from the same IP.";
    SqliTime = "SQLI-TIME", "Time-based SQL injection that delayed the answer", "exploit", Critical, 80, "T1190", "A03 Injection", "A SQL injection payload asked the database to wait N seconds and the answer took about that long: the injection reached the database.";
    AttackerOnly = "ATTACKER-ONLY", "Script answered 2xx that only this attacking IP ever used", "webshell", High, 65, "T1505.003", "A03 Injection", "A script (.php, .aspx, .jsp ...) that answered 2xx to this IP and to no other IP in the logs, from an IP that attacked: webshells and planted tools look like this.";
    BigResponse = "BIG-RESPONSE", "Very large successful answer", "exfil", Low, 25, "T1048", "", "One 2xx answer of 10 MB or more (configurable), the catch-all page left out.";
    LargeAnswer = "LARGE-ANSWER", "Answer far larger than usual for this path (bulk read)", "exfil", Medium, 55, "T1530", "A01 Broken Access Control", "A 2xx answer 20x (configurable) the usual size of the same path and 1 MB or more: a query that returned much more data than normal (page size, filter removed, IDOR).";
    HighRate = "HIGH-RATE", "High request rate", "recon", Low, 15, "T1595", "", "LOW from 60 requests in one minute, MEDIUM from 300.";
    UaRotation = "UA-ROTATION", "Many different user agents", "recon", Low, 15, "T1036", "", "10 or more user agents from one IP.";
    UaFamilies = "UA-FAMILIES", "Several unrelated tools in the same minute (agent framework)", "agentic", Medium, 45, "T1059", "", "Three or more user agent families, two of them tools, and 20 or more requests in one minute from a public IP: an agent framework running tools in parallel.";
    Agentic = "AGENTIC-PATTERN", "Adaptive automated attacker (AI agent pattern)", "agentic", Medium, 60, "T1190", "", "15+ attack requests in 3+ techniques, almost all different, a few seconds apart, payloads rewritten after error answers, and no known scanner user agent.";
    AiAgentAttack = "AI-AGENT-ATTACK", "AI agent user agent that also attacked", "agentic", High, 70, "T1190", "", "A request with an AI agent or AI reader user agent from an IP that also sent attacks rated MEDIUM or more.";
    AppRecon = "APP-RECON", "Agent reading the application (canaries, unsigned tokens, API docs)", "agentic", Low, 40, "T1595.002", "A05 Misconfiguration", "Markers of an agent mapping the application: not-found canaries, unsigned JWTs, forged OAuth callbacks, source maps, runtime config, API docs, account recovery. HIGH with a canary or forgery.";
    Spray = "SPRAY-RHYTHM", "Logon attempts at machine rhythm", "creds", Medium, 50, "T1110.003", "A07 Auth Failures", "100+ logon attempts a median of 2 seconds or less apart over 5+ minutes.";
    SeqEnum = "SEQ-ENUM", "Sequential ID enumeration (IDOR / scraping)", "collection", Medium, 55, "T1119", "A01 Broken Access Control", "50+ distinct numeric IDs on one route, mostly consecutive. HIGH when 50+ answered 2xx.";
    Pagination = "PAGINATION-SCRAPE", "Walking through every page of a list", "collection", Medium, 50, "T1119", "", "50+ distinct page numbers or offsets of one list answered 2xx.";
    ExfilVolume = "EXFIL-VOLUME", "Large total download", "exfil", Low, 50, "T1048", "", "100 MB or more of real 2xx answers (catch-all pages left out). MEDIUM when the IP attacked, HIGH when it also hit data or webshell rules.";
    BulkDownload = "BULK-DOWNLOAD", "Many files downloaded", "exfil", Medium, 55, "T1530", "", "200+ distinct files (documents, archives, exports, data) answered 2xx.";
    ApiHarvest = "API-HARVEST", "Many API objects read (API harvesting)", "collection", Medium, 55, "T1119", "A01 Broken Access Control", "500+ distinct API URLs answered 2xx.";
    GitDump = "GIT-DUMP", "Source code repository downloaded (.git)", "exfil", High, 70, "T1213", "A05 Misconfiguration", "20+ distinct paths under /.git/ answered 2xx: the repository and its history can be rebuilt.";
    AccountAbuse = "ACCOUNT-ABUSE", "Account used by an attacking IP", "creds", High, 65, "T1078", "A07 Auth Failures", "An authenticated user name on 2xx/3xx answers to an IP that attacked.";
    Signup = "ATTACKER-SIGNUP", "Account registration by an attacking IP", "creds", High, 60, "T1136", "A07 Auth Failures", "A registration form posted successfully by an IP that attacked: agents register accounts (often with disposable mail) to test the application logged in.";
    ScanBurst = "SCAN-BURST", "Machine-speed enumeration burst", "recon", Medium, 35, "T1595.003", "", "In one minute, 100+ distinct paths and 50+ 4xx answers from one IP (the threshold of Microsoft's ARTEX hunting query, 2026-11-25).";
    ShellSeries = "SHELL-SERIES", "New scripts with incrementing names (short-lived webshells)", "webshell", High, 75, "T1505.003", "A03 Injection", "3+ scripts in one folder whose names differ only by a number, at least 2 answered 2xx to this IP and to at most one other IP. Agents drop a new webshell per command (shell1, shell2 ...) or tag files with run numbers (Microsoft, Google/Mandiant 2026-11). MEDIUM when the IP sent no attack.";
    AdaptiveRetry = "ADAPTIVE-RETRY", "Failed requests fixed and retried at machine speed", "agentic", Low, 40, "T1190", "", "A 400/401/403/405/415/422/5xx answer, then within 2 minutes the same path with a changed parameter or method answered 2xx, on 3+ paths (an agent reading its errors, Microsoft 2026-11-05). MEDIUM from 10 paths, or with a tool user agent, or when the IP attacked.";
    MultiStage = "MULTI-STAGE", "Enumeration, attack and logon attempts in the same 10 minutes", "agentic", Medium, 50, "T1190", "", "In one 10-minute window from the same IP: 10+ requests for missing paths, an attack rated MEDIUM or more, and a logon request or 401/403 answer (ARTEX defence guide 4.2).";
    JsHarvest = "JS-HARVEST", "Every JavaScript chunk of the application downloaded", "agentic", Low, 35, "T1594", "A05 Misconfiguration", "30+ distinct .js files answered 2xx with few images or style sheets: a tool walking the webpack/Vite chunk lists to pull API routes out of the code (ARTEX api-recon skill). MEDIUM with source maps, a tool user agent or attacks.";
    MassSend = "MASS-SEND", "Messaging or notification function driven in bulk", "agentic", Medium, 50, "T1534", "", "20+ successful POSTs in one hour to send, notify, mail, message, broadcast or invite URLs from an IP that attacked or used a tool user agent. Google/Mandiant (2026-11) saw ARTEX make an application mail 1,300 internal users. HIGH when the IP attacked.";
    RefusedSweep = "REFUSED-SWEEP", "Many different URLs refused in a few minutes", "agentic", Medium, 40, "T1595.003", "A01 Broken Access Control", "20+ distinct paths answered 401/403/405/429 within 5 minutes: an agent calling every route without a session, or moving to the next endpoint after each refusal (Manifold, thelocalh0st, ThreatDefence).";
    MethodSweep = "METHOD-SWEEP", "Many HTTP methods tried on one URL", "agentic", Low, 35, "T1190", "", "5+ HTTP methods on the same path within 10 seconds (an agent tried 7 in one second in Gabriel Abdelgawad's test). MEDIUM with a tool user agent or when the IP attacked.";
    Iis2Bleed = "IIS2BLEED-SEQ", "8.3 short-name request, then a partial-content (206) answer (iis2bleed)", "exploit", High, 80, "T1190", "A06 Vulnerable Components", "IIS2Bleed (CVE-2026-145705), HTTP.sys over-read: the same IP asked for an 8.3 short name (WEB~1.CON) and got a 206 answer up to 5 minutes later (or 30 seconds before). CRITICAL when a 206 carries Win32 status 998 (ERROR_NOACCESS) or the short name is a config file. The over-read itself is not logged (Elastic Security Labs, Equixly, Velociraptor).";
    XffRotation = "XFF-ROTATION", "Client-IP header changed on almost every request", "agentic", Medium, 50, "T1090", "", "20+ different X-Forwarded-For values from one address with at most 3 user agents: a forged client-IP header to get past rate limits and IP blocks (Eye Security case). HIGH when the IP attacked. Only visible with --client c-ip.";
    SecretHunt = "SECRET-HUNT", "Searching the application for passwords and keys", "collection", High, 65, "T1552.001", "A01 Broken Access Control", "5+ different searches for passwords, private keys, API keys or deploy keys through the application's own search (DIVD: Zammad ticket search, then Jira and Confluence). MEDIUM when none was answered 2xx.";
    IntentIds = "INTENT-IDS", "Agent framework Intent IDs (ARTEX/Cairn task numbers)", "agentic", High, 70, "T1595.002", "", "Intent IDs found in this IP's URLs, user agents or user names, with their range. The same ID from several IPs links them to one ARTEX installation (cluster); IDs far apart in a short time mean the installation works on other targets in parallel (Wiz).";
    IocIp = "IOC-IP", "IP listed as attacker infrastructure", "ioc", Critical, 90, "", "", "The IP is in an IOC list (iocs/ folder or the offensive.agency answer). One level less for each of: medium or low confidence, activity more than ioc_window_days outside the IOC's first/last seen dates, a host listed for ioc_long_lived_days or more (rather a regular scanner). A shared CDN address is LOW.";
    IocRange = "IOC-RANGE", "IP in a listed network or next to a listed IP", "ioc", Medium, 60, "", "", "The IP is inside an IOC network (MEDIUM when the IP attacked by itself, otherwise LOW), or in the same /24 (/64) as an IOC IP (LOW when it attacked, otherwise INFO). Context, never HIGH on its own.";
    IocAsn = "IOC-ASN", "IP from the same network operator (ASN) as attacker infrastructure", "ioc", Low, 30, "", "", "Same ASN as an IOC IP: LOW when the IP attacked by itself (not for big shared hosting and cloud ASNs, config/shared_asns.txt), otherwise INFO. Context only.";
    Keyword = "KEYWORD", "Request with a keyword you searched for", "other", High, 75, "", "", "A request whose URL (as logged or decoded), user agent, referrer, user name, host or extra fields contain a keyword given with --keyword or --keyword-file (case-insensitive). The level is --keyword-level, HIGH by default.";
}

/// The behaviour rules, to append after the detection rules.
pub fn behavior_rules() -> Vec<Rule> {
    BEHAVIORS
        .iter()
        .map(|b| Rule {
            id: b.id.into(),
            uuid: String::new(),
            title: b.title.into(),
            description: b.description.into(),
            level: b.level,
            status: "stable".into(),
            ruleset: "behavior".into(),
            framework: String::new(),
            path: "(built in)".into(),
            author: "IRTEX".into(),
            tags: vec![],
            category: b.category.into(),
            owasp: b.owasp.into(),
            cves: vec![],
            kev: None,
            attack: if b.attack.is_empty() { vec![] } else { vec![b.attack.into()] },
            response: [None; 8],
            fixed: true,
            priority: b.priority,
            references: vec![],
            falsepositives: vec![],
            cond: Expr::Const(false),
            behavior: true,
            client_only: false,
            logsource: "webserver".into(),
            formats: 0,
        })
        .collect()
}

// ------------------------------------------------------------ URL facts ----
pub const F_LOGIN: u32 = 1;
pub const F_OWAFAIL: u32 = 2;
pub const F_SIGNUP: u32 = 4;
pub const F_API: u32 = 8;
pub const F_STATIC: u32 = 16;
pub const F_GIT: u32 = 32;
pub const F_SCRIPT: u32 = 64;
pub const F_DOWNLOAD: u32 = 128;
pub const F_DIGIT: u32 = 256;
pub const F_CMSCORE: u32 = 512;
pub const F_SEND: u32 = 1024;
pub const F_APPMK_SHIFT: u32 = 16; // 7 bits of app-reading markers

pub const APPMK_NAMES: [&str; 7] = ["not-found canary", "unsigned token", "forged OAuth callback", "source map", "runtime config", "API documentation", "account recovery"];

struct UrlRx {
    login: Regex,
    owafail: Regex,
    signup: Regex,
    api: Regex,
    cmscore: Regex,
    send: Regex,
    appmk: Vec<Regex>,
}

impl UrlRx {
    fn new() -> UrlRx {
        let r = |s: &str| Regex::new(s).unwrap();
        UrlRx {
            login: r(r"/(?:login|logon|signin|sign-in|log-in)\b|/auth(?:enticate)?(?:\.\w+)?(?:/|\?|$)|/account/log|/token(?:/|\?|$)|/oauth2?/token|/owa/auth\.owa|/adfs/ls|/adfs/oauth2/token|/adfs/services/trust/[\d/]+usernamemixed|/wp-login\.php|j_security_check|/api/(?:auth|login|token)|/connect/token|/session(?:s)?(?:/|\?|$)"),
            owafail: r(r"/owa/auth/logon\.aspx\?.*reason=2"),
            signup: r(r"/(?:register|registration|signup|sign-up|sign_up|join|create[-_]?account|users/sign_up|wp-signup\.php|account/create|api/(?:v\d+/)?(?:users|accounts)/?(?:register|signup)?(?:\?|$))"),
            api: r(r"/api(?:/|\?|$)|/v\d+(?:\.\d+)?/|/graphql|/rest/|/odata/|/_api/|\.json(?:\?|$)|/jsonrpc|/rpc(?:/|\?|$)"),
            cmscore: r(r"^/(?:index|administrator/index)\.php$|^(?:/[^?]*)?/(?:wp-login|xmlrpc|wp-cron|wp-comments-post|wp-signup|wp-activate|wp-trackback|wp-mail|wp-links-opml|wp-admin/(?:index|admin-ajax|admin-post|async-upload|post|post-new|edit|upload|profile))\.php$"),
            send: r(r"(?:^|/)(?:send|sendmail|send[-_]?(?:e?mails?|messages?|sms|notifications?|invites?)|notify|notifications?|broadcast|mailer|e?mail|messages?|sms|invites?|invitations?|test[-_]?e?mail)(?:/|\.\w+$|$)"),
            appmk: vec![
                r(r"zzz-nonexistent|zzz_nonexistent|notexist-xyz|does-not-exist-[0-9a-f]{6}|irtex-canary"),
                r(r"eyjhbgcioijub25li|eyj0exaioijkv1qilcjhbgcioijub25li"),
                r(r"[?&]code=aaaa(?:&|$)|notvalidb64"),
                r(r"\.js\.map(?:\?|$)"),
                r(r"/env\.js(?:\?|$)|/assets/config\.json(?:\?|$)|/runtime-?config(?:\.js(?:on)?)?(?:\?|$)"),
                r(r"format=openapi|/swagger(?:[/.-]|$)|/openapi\.(?:json|ya?ml)|/api-docs(?:[/?]|$)"),
                r(r"generatepasswordresettoken|validateusername|forgot[-_]?password|reset[-_]?password|password[-_]?reset|/recovery?(?:[/?]|$)"),
            ],
        }
    }
}

const SCRIPT_EXT: &[&str] = &["aspx", "asp", "ashx", "asmx", "asa", "cer", "cdx", "cshtml", "vbhtml", "svc", "soap", "rem", "xamlx", "php", "php3", "php4", "php5", "php7", "phtml", "phar", "jsp", "jspx", "cgi", "pl", "dll", "cfm", "do", "action"];
const STATIC_EXT: &[&str] = &["css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "eot", "webp", "avif", "mp4", "webm", "mp3", "otf", "map"];
const DOWNLOAD_EXT: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "csv", "tsv", "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "bak", "sql", "dump", "db", "sqlite", "mdb", "accdb", "txt", "json", "xml", "yaml", "yml", "log", "eml", "msg", "pst", "ost", "odt", "ods", "rtf", "key", "pem", "pfx", "p12", "kdbx", "vhd", "vhdx", "vmdk", "iso", "jar", "war", "apk"];

pub struct PathInfo {
    pub path: String, // decoded, lower case, without query
    pub topdir: u64,
    pub flags: u32,
}

fn ext_of(path: &str) -> &str {
    let last = path.rsplit('/').next().unwrap_or("");
    match last.rfind('.') {
        Some(i) if i + 1 < last.len() => &last[i + 1..],
        _ => "",
    }
}

fn hash_str(s: &str) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = ahash::RandomState::with_seeds(1, 2, 3, 4).build_hasher();
    h.write(s.as_bytes());
    h.finish()
}

/// The decoded path of a URL as the soft 404 test sees it: lower case, without the query, "/"
/// when empty; and the length of the raw path (before "?").
pub fn soft_path(raw: &str) -> (String, u32) {
    let rawpath_len = raw.find('?').unwrap_or(raw.len()) as u32;
    let dec = util::url_decode_full(raw).to_ascii_lowercase();
    let path = dec.split('?').next().unwrap_or("").to_string();
    (if path.is_empty() { "/".to_string() } else { path }, rawpath_len)
}

/// The top folder of a path, for counting how many folders an answer size spans (0 for a path
/// directly under the root).
pub fn top_dir(p: &str) -> u64 {
    let rest = p.trim_start_matches('/');
    if rest.contains('/') {
        hash_str(rest.split('/').next().unwrap_or(""))
    } else {
        0
    }
}

/// The path, as a number: two different paths get different numbers (64 bits).
pub fn path_key(p: &str) -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = ahash::RandomState::with_seeds(5, 6, 7, 8).build_hasher();
    h.write(p.as_bytes());
    h.finish()
}

/// One 2xx answer (not HEAD, size logged) as the streamed soft 404 test sees it: host, size, raw
/// path length, path, its top folder and its length; `n` answers like it.
#[derive(Clone, Copy, Debug)]
pub struct SoftSeen {
    pub host: u32,
    pub bytes: i64,
    pub rawlen: u32,
    pub path: u64,
    pub topdir: u64,
    pub len: u32,
    pub n: u32,
}

/// Distinct paths, top folders and path lengths of one group of answers, each kept only up to
/// the count the soft 404 test asks for (it asks only whether there are enough).
enum Few {
    One { path: u64, dir: u64, len: u32, answers: u32 },
    Many(Box<FewSets>),
}

struct FewSets {
    paths: Vec<u64>,
    dirs: Vec<u64>,
    lens: Vec<u32>,
    answers: u64,
}

/// How many distinct paths, top folders and path lengths the test needs.
#[derive(Clone, Copy)]
struct Need {
    paths: usize,
    dirs: usize,
    lens: usize,
}

impl FewSets {
    fn add(&mut self, path: u64, dir: u64, len: u32, n: u64, need: Need) {
        self.answers += n;
        if self.paths.len() < need.paths && !self.paths.contains(&path) {
            self.paths.push(path);
        }
        if self.dirs.len() < need.dirs && !self.dirs.contains(&dir) {
            self.dirs.push(dir);
        }
        if self.lens.len() < need.lens && !self.lens.contains(&len) {
            self.lens.push(len);
        }
    }
    fn union(&mut self, o: &Few, need: Need) {
        match o {
            Few::One { path, dir, len, answers } => self.add(*path, *dir, *len, *answers as u64, need),
            Few::Many(m) => {
                self.answers += m.answers;
                for p in &m.paths {
                    if self.paths.len() < need.paths && !self.paths.contains(p) {
                        self.paths.push(*p);
                    }
                }
                for d in &m.dirs {
                    if self.dirs.len() < need.dirs && !self.dirs.contains(d) {
                        self.dirs.push(*d);
                    }
                }
                for l in &m.lens {
                    if self.lens.len() < need.lens && !self.lens.contains(l) {
                        self.lens.push(*l);
                    }
                }
            }
        }
    }
    fn enough(&self, need: Need) -> bool {
        self.paths.len() >= need.paths && self.dirs.len() >= need.dirs && self.lens.len() >= need.lens
    }
}

impl Few {
    fn add(&mut self, path: u64, dir: u64, len: u32, n: u32, need: Need) {
        match self {
            Few::One { path: p, dir: d, len: l, answers } => {
                if *p == path {
                    *answers = answers.saturating_add(n);
                    return;
                }
                let mut m = FewSets { paths: vec![*p], dirs: vec![*d], lens: vec![*l], answers: *answers as u64 };
                m.add(path, dir, len, n as u64, need);
                *self = Few::Many(Box::new(m));
            }
            Few::Many(m) => m.add(path, dir, len, n as u64, need),
        }
    }
    fn answers(&self) -> u64 {
        match self {
            Few::One { answers, .. } => *answers as u64,
            Few::Many(m) => m.answers,
        }
    }
    fn enough(&self, need: Need) -> bool {
        match self {
            Few::One { .. } => need.paths <= 1 && need.dirs <= 1 && need.lens <= 1,
            Few::Many(m) => m.enough(need),
        }
    }
}

/// The soft 404 test of `analyze`, fed answer by answer while reading (the rules-only scan does
/// not keep every request). It gives the same page sizes: the same 2xx size for enough paths in
/// enough top folders of a host; or a size that grows with the URL, counting only answers whose
/// size is not such a page already.
#[derive(Default)]
pub struct SoftStats {
    /// (host, size) -> paths, folders
    exact: AHashMap<(u32, i64), Few>,
    /// (host, size - raw path length, raw path length) -> paths, folders, lengths; grouped by
    /// the raw length so that answers of a fixed-size page can be left out at the end
    echo: AHashMap<(u32, i64, u32), Few>,
}

/// The catch-all page sizes found: (host, size) and (host, size - raw path length).
#[derive(Default)]
pub struct SoftSets {
    pub exact: AHashSet<(u32, i64)>,
    pub echo: AHashSet<(u32, i64)>,
    /// each page size with the number of answers it gave: host, size, whether it grows with the URL
    pub pages: Vec<(u32, i64, bool, u64)>,
}

impl SoftSets {
    /// Whether a 2xx answer of `bytes` from `host` for a URL whose raw path is `rawlen` long is the
    /// catch-all page.
    pub fn is_soft(&self, host: u32, status: u16, bytes: i64, rawlen: u32) -> bool {
        (200..300).contains(&status) && bytes >= 0 && (self.exact.contains(&(host, bytes)) || self.echo.contains(&(host, bytes - rawlen as i64)))
    }
}

impl SoftStats {
    pub fn add(&mut self, x: &SoftSeen, th: &Thresholds) {
        let need = Need { paths: th.softpage_paths, dirs: th.softpage_dirs, lens: 1 };
        self.exact
            .entry((x.host, x.bytes))
            .and_modify(|f| f.add(x.path, x.topdir, x.len, x.n, need))
            .or_insert(Few::One { path: x.path, dir: x.topdir, len: x.len, answers: x.n });
        if x.bytes > 0 {
            let need = Need { lens: 5, ..need };
            self.echo
                .entry((x.host, x.bytes - x.rawlen as i64, x.rawlen))
                .and_modify(|f| f.add(x.path, x.topdir, x.len, x.n, need))
                .or_insert(Few::One { path: x.path, dir: x.topdir, len: x.len, answers: x.n });
        }
    }

    /// Groups held so far (for the memory it takes: about 60 bytes each).
    pub fn groups(&self) -> usize {
        self.exact.len() + self.echo.len()
    }

    pub fn finish(self, th: &Thresholds) -> SoftSets {
        let need = Need { paths: th.softpage_paths, dirs: th.softpage_dirs, lens: 1 };
        let mut pages = Vec::new();
        let mut exact = AHashSet::new();
        for (k, f) in &self.exact {
            if f.enough(need) {
                exact.insert(*k);
                pages.push((k.0, k.1, false, f.answers()));
            }
        }
        drop(self.exact);
        // a size that grows with the URL: the answers of each raw path length together, without
        // those of a fixed-size page found above
        let need = Need { lens: 5, ..need };
        let mut by: AHashMap<(u32, i64), FewSets> = AHashMap::new();
        for ((h, e, rl), f) in &self.echo {
            if exact.contains(&(*h, e + *rl as i64)) {
                continue;
            }
            by.entry((*h, *e)).or_insert_with(|| FewSets { paths: Vec::new(), dirs: Vec::new(), lens: Vec::new(), answers: 0 }).union(f, need);
        }
        let mut echo = AHashSet::new();
        for (k, f) in by {
            if f.enough(need) {
                echo.insert(k);
                pages.push((k.0, k.1, true, f.answers));
            }
        }
        pages.sort_by(|a, b| b.3.cmp(&a.3).then(a.0.cmp(&b.0)).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
        SoftSets { exact, echo, pages }
    }
}

// ------------------------------------------------------------ results ----
#[derive(Clone, Debug)]
pub struct Finding {
    pub rule: u32,
    pub level: Level,
    pub detail: String,
    pub first: i64,
    pub last: i64,
    pub count: u64,
}

#[derive(Clone, Debug, Default)]
pub struct RuleAgg {
    pub rule: u32,
    pub hits: u32,
    pub max: i8,
    pub success: u32,
    pub first: i64,
    pub last: i64,
}

#[derive(Clone, Debug, Default)]
pub struct IpInfo {
    pub ip: Option<Sym>,
    pub addr: Option<u128>,
    pub start: usize,
    pub n: usize,
    pub first: i64,
    pub last: i64,
    pub level: i8,
    pub score: f64,
    pub flagged: u32,
    pub attacked: bool,
    pub rules: Vec<RuleAgg>,
    pub findings: Vec<Finding>,
    pub status: [u32; 7], // unknown, 1xx..5xx, soft
    pub data_bytes: i64,
    pub data_n: u32,
    pub bytes: i64,
    pub nurls: u32,
    pub nua: u32,
    pub top_ua: Option<Sym>,
    pub uas: Vec<(Sym, u32)>,
    pub methods: Vec<(Sym, u32)>,
    pub hosts: Vec<(Sym, u32)>,
    pub accounts: Vec<Sym>,
    pub failed_users: Vec<Sym>,
    pub fails: u32,
    pub peak: (i64, u32),
    pub ioc: Option<IocMatch>,
    pub asn: Option<(u32, String)>,
    pub cluster: u32,
    pub only_scripts: Vec<u32>,
    pub cats: u16,
    pub intents: Vec<u32>,
}

pub struct SoftPage {
    pub host: Sym,
    pub bytes: i64,
    pub echo: bool,
    pub answers: u64,
    pub paths: usize,
    pub dirs: usize,
    pub ips: usize,
    pub examples: Vec<String>,
}

pub struct Analysis {
    pub path_of: Vec<u32>,  // per event: path id
    pub paths: Vec<PathInfo>,
    pub soft: Vec<bool>,     // per event
    pub softpages: Vec<SoftPage>,
    pub hit_lvl: Vec<u8>,    // aligned with Hits::data: effective level
    pub extra_off: Vec<u32>, // behaviour hits per event, CSR
    pub extra: Vec<(u32, u8)>,
    pub notes: AHashMap<u32, String>,
    pub label: Vec<u32>,     // per event: rule of the label, or NONE
    pub level: Vec<i8>,      // per event: level of the label, -1 = none
    pub order: Vec<u32>,     // events grouped by IP, by time within an IP
    pub ip_of: Vec<u32>,     // per event: index into ips
    pub ips: Vec<IpInfo>,
    pub script_ips: AHashMap<u32, (u32, Vec<u32>)>, // script path -> (IPs with real 2xx, first IPs)
    pub ua_ips: AHashMap<u32, (u32, Vec<u32>)>,     // user agent sym -> (IPs, first IPs)
    pub flagged_url_ips: AHashMap<u32, Vec<u32>>,   // url sym of a MEDIUM+ request -> IPs (first 51)
    pub ua_generic: AHashSet<u32>,                  // user agents that are a tool's default
}

impl Analysis {
    /// Every rule that matched a request, with its level: detections then behaviours.
    pub fn hits_of<'a>(&'a self, hits: &'a Hits, i: usize) -> impl Iterator<Item = (u32, u8)> + 'a {
        let s = hits.off[i] as usize;
        let d = hits.of(i).iter().enumerate().map(move |(k, r)| (*r, self.hit_lvl[s + k]));
        let e = self.extra[self.extra_off[i] as usize..self.extra_off[i + 1] as usize].iter().copied();
        d.chain(e)
    }
}

fn uafam(u: &str) -> u8 {
    let u = u.to_ascii_lowercase();
    let s = |p: &[&str]| p.iter().any(|x| u.starts_with(x));
    let c = |p: &[&str]| p.iter().any(|x| u.contains(x));
    if s(&["boto3", "aws-cli", "aws-sdk", "botocore"]) {
        1
    } else if c(&["nuclei", "sqlmap", "ffuf", "katana", "gobuster", "nikto", "dirsearch", "feroxbuster", "wpscan", "zgrab", "masscan", "nmap", "httpx -", "projectdiscovery"]) {
        2
    } else if c(&["python-requests", "python-urllib", "aiohttp", "httpx", "python/"]) {
        3
    } else if s(&["curl/", "wget/"]) {
        4
    } else if s(&["go-http-client", "fasthttp"]) {
        5
    } else if c(&["node-fetch", "axios/", "undici", "got (", "node/"]) {
        6
    } else if c(&["headlesschrome", "playwright", "puppeteer", "selenium", "phantomjs"]) {
        7
    } else if c(&["artex", "norma/", "spa-api-recon", "hexstrike", "scopeweaver", "pentagi", "cyberstrikeai", "gptbot", "chatgpt-user", "oai-searchbot", "claudebot", "claude-user", "claude-searchbot", "anthropic", "perplexity", "bytespider", "ccbot", "google-extended", "meta-externalagent", "cohere-ai", "mistralai", "youbot"]) {
        8
    } else if c(&["java/", "okhttp", "apache-httpclient", "libwww-perl", "ruby", "php/", "powershell", "winhttp"]) {
        9
    } else if s(&["mozilla/5.0"]) {
        0
    } else {
        10
    }
}
pub const UA_FAMILY_NAMES: [&str; 11] = ["browser", "aws", "scanner", "python", "curl", "go", "node", "headless", "ai", "other-lib", "other"];

/// What changed between a failed request and the one that worked: the method, the query
/// parameters (with old and new values), or else just "the query".
fn url_change(old: &str, new: &str, method: &str) -> String {
    let q = |u: &str| -> Vec<(String, String)> {
        let d = util::url_decode_full(u);
        let qs = d.split_once('?').map(|x| x.1.to_string()).unwrap_or_default();
        qs.split('&').filter(|x| !x.is_empty()).map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k.to_ascii_lowercase(), v.to_string())
        }).collect()
    };
    let (a, b) = (q(old), q(new));
    let cut = |v: &str| -> String { let v = util::printable(v); if v.chars().count() > 40 { format!("{}...", v.chars().take(40).collect::<String>()) } else { v } };
    let mut ch: Vec<String> = Vec::new();
    for (k, v) in &b {
        match a.iter().find(|x| &x.0 == k) {
            Some((_, ov)) if ov != v => ch.push(format!("{k} {} -> {}", cut(ov), cut(v))),
            None => ch.push(format!("+{k}={}", cut(v))),
            _ => {}
        }
    }
    for (k, _) in &a {
        if !b.iter().any(|x| &x.0 == k) {
            ch.push(format!("-{k}"));
        }
    }
    if old == new {
        return format!("the method to {method}");
    }
    if ch.is_empty() {
        return "the URL".into();
    }
    ch.truncate(3);
    ch.join(", ")
}

/// Intent IDs (i<N>) in a string already matched by an Intent ID rule.
fn intent_numbers(s: &str) -> Vec<u32> {
    static RX: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let rx = RX.get_or_init(|| Regex::new(r"(?i)(?:^|[^a-z0-9])i(\d{2,7})(?:$|[^0-9a-z]|canary|probe|proof|marker|missing|nonexist|[a-z]{2,12}[_.\-/])").unwrap());
    let d = util::url_decode_full(s);
    let mut v: Vec<u32> = rx.captures_iter(&d).filter_map(|c| c[1].parse().ok()).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// True when two URLs differ only in cache-buster or timestamp parameters (browsers do that).
fn only_cachebust(old: &str, new: &str) -> bool {
    const CB: &[&str] = &["_", "t", "ts", "time", "timestamp", "rnd", "rand", "random", "cb", "cachebust", "nocache", "v"];
    let strip = |u: &str| -> String {
        let (path, q) = u.split_once('?').unwrap_or((u, ""));
        let mut kept: Vec<&str> = q.split('&').filter(|kv| !kv.is_empty() && !CB.contains(&kv.split('=').next().unwrap_or("").to_ascii_lowercase().as_str())).collect();
        kept.sort_unstable();
        format!("{path}?{}", kept.join("&"))
    };
    old != new && strip(old) == strip(new)
}

fn delay_asked(u: &str) -> i64 {
    static RX: std::sync::OnceLock<[Regex; 3]> = std::sync::OnceLock::new();
    let rx = RX.get_or_init(|| {
        [
            Regex::new(r"waitfor\s+delay\s+'?(\d+):(\d+):(\d+)").unwrap(),
            Regex::new(r"(?:\bsleep|pg_sleep|benchmark)\s*\(\s*(\d+)").unwrap(),
            Regex::new(r"dbms_pipe\.receive_message\s*\([^,]*,\s*(\d+)").unwrap(),
        ]
    });
    if let Some(c) = rx[0].captures(u) {
        let g = |i: usize| c[i].parse::<i64>().unwrap_or(0);
        return g(1) * 3600 + g(2) * 60 + g(3);
    }
    for r in &rx[1..] {
        if let Some(c) = r.captures(u) {
            return c[1].parse().unwrap_or(0);
        }
    }
    0
}

#[inline]
/// An 8.3 short name in a path (WEB~1.CON, ASPNET~1): Some(true) when it names a config file.
fn short_name(p: &str) -> Option<bool> {
    let b = p.as_bytes();
    let mut i = 1;
    while i + 1 < b.len() {
        if b[i] == b'~' && b[i + 1].is_ascii_digit() {
            let seg = p[..i].rfind(['/', '\\']).map(|x| x + 1).unwrap_or(0);
            let pre = i - seg;
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if (1..=6).contains(&pre) && b[seg..i].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'$' | b'!' | b'#')) {
                if j == b.len() || b[j] == b'/' || b[j] == b'\\' {
                    return Some(false);
                }
                if b[j] == b'.' {
                    let ext: String = p[j + 1..].chars().take_while(|c| *c != '/' && *c != '\\').collect();
                    if ext.len() <= 3 {
                        return Some(ext.eq_ignore_ascii_case("con") || ext.eq_ignore_ascii_case("cfg"));
                    }
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    None
}

fn is_fail(e: &Event, flags: u32) -> bool {
    (e.status == 401 && e.substatus != 2) || e.win32 == 1326 || flags & F_OWAFAIL != 0
}

#[inline]
fn is2(e: &Event) -> bool {
    (200..300).contains(&e.status)
}

const ATTACK_CATS: &[&str] = &["exploit", "webshell", "exfil", "collection", "creds", "c2"];

pub struct Ctx<'a> {
    pub events: &'a [Event],
    pub strings: &'a Strings,
    pub rules: &'a [Rule],
    pub hits: &'a Hits,
    pub th: &'a Thresholds,
    pub beh_base: u32,
    /// per request: index of the keyword it contains, or hunt::NO_KW
    pub kw: &'a [u16],
    pub kw_words: &'a [String],
    pub kw_level: Level,
}

impl<'a> Ctx<'a> {
    fn b(&self, b: B) -> u32 {
        self.beh_base + b as u32
    }
}

/// Runs every step. `ctx.rules` holds the detection rules followed by the behaviour rules. Stops
/// with an error between steps when the scan reached its memory limit (`res::check`).
pub fn analyze(ctx: &Ctx) -> anyhow::Result<Analysis> {
    let events = ctx.events;
    let strings = ctx.strings;
    let n = events.len();
    let rx = UrlRx::new();
    // the status line: each step adds its share of the stage's time; the per-IP step adds it IP by
    // IP, by requests
    let sh = crate::progress::shares(crate::progress::Stage::Analysis);
    let t_an = std::time::Instant::now();
    crate::progress::set_total(crate::progress::SHARE_UNITS);
    // what step 0 added on the way (it tests every distinct URL)
    let early0 = std::cell::Cell::new(0.0f64);
    let step = |k: usize, name: &str| -> anyhow::Result<()> {
        crate::progress::add_share(if k == 0 { (sh[0] - early0.get()).max(0.0) } else { sh[k] });
        if std::env::var_os("IRTEX_TIMES").is_some() {
            crate::progress::say(&format!("  analysis {name}: {:.2}s", t_an.elapsed().as_secs_f64()));
        }
        crate::res::check("running the behaviour checks")
    };

    // 1. facts about every distinct URL
    let mut urls: Vec<u32> = events.par_iter().map(|e| sym_idx(e.url) as u32).collect();
    urls.par_sort_unstable();
    urls.dedup();
    // most of the step's time goes to the regexes below, block by block
    let per_block = sh[0] * 0.8 * 4096.0 / urls.len().max(1) as f64;
    early0.set(per_block * urls.len().div_ceil(4096) as f64);
    let facts: Vec<(String, u32, u32)> = urls
        .par_iter()
        .enumerate()
        .map(|(k, u)| {
            if k % 4096 == 0 {
                crate::progress::add_share(per_block);
            }
            let raw = strings.get(lasso::Key::try_from_usize(*u as usize).unwrap());
            let rawpath_len = raw.find('?').unwrap_or(raw.len()) as u32;
            let dec = util::url_decode_full(raw).to_ascii_lowercase();
            let path = dec.split('?').next().unwrap_or("").to_string();
            let path = if path.is_empty() { "/".to_string() } else { path };
            let mut f = 0u32;
            if rx.login.is_match(&dec) {
                f |= F_LOGIN;
            }
            if rx.owafail.is_match(&dec) {
                f |= F_OWAFAIL;
            }
            if rx.signup.is_match(&path) {
                f |= F_SIGNUP;
            }
            if rx.api.is_match(&dec) {
                f |= F_API;
            }
            if rx.cmscore.is_match(&path) {
                f |= F_CMSCORE;
            }
            if path.contains("/.git/") {
                f |= F_GIT;
            }
            if rx.send.is_match(&path) {
                f |= F_SEND;
            }
            let ext = ext_of(&path);
            if SCRIPT_EXT.contains(&ext) {
                f |= F_SCRIPT;
            } else if STATIC_EXT.contains(&ext) {
                f |= F_STATIC;
            } else if DOWNLOAD_EXT.contains(&ext) {
                f |= F_DOWNLOAD;
            }
            if dec.bytes().any(|b| b.is_ascii_digit()) {
                f |= F_DIGIT;
            }
            for (i, r) in rx.appmk.iter().enumerate() {
                if r.is_match(&dec) {
                    f |= 1 << (F_APPMK_SHIFT + i as u32);
                }
            }
            (path, f, rawpath_len)
        })
        .collect();
    // dense path ids
    let mut pidx: Vec<u32> = (0..facts.len() as u32).collect();
    pidx.par_sort_unstable_by(|a, b| facts[*a as usize].0.cmp(&facts[*b as usize].0));
    let mut url_path = vec![0u32; facts.len()];
    let mut paths: Vec<PathInfo> = Vec::new();
    for (k, &i) in pidx.iter().enumerate() {
        let p = &facts[i as usize].0;
        if k == 0 || *p != facts[pidx[k - 1] as usize].0 {
            let top = p.trim_start_matches('/').split('/').next().unwrap_or("");
            let topdir = if p.trim_start_matches('/').contains('/') { hash_str(top) } else { 0 };
            paths.push(PathInfo { path: p.clone(), topdir, flags: facts[i as usize].1 & (F_SCRIPT | F_STATIC | F_DOWNLOAD | F_GIT | F_CMSCORE) });
        }
        url_path[i as usize] = (paths.len() - 1) as u32;
    }
    let url_pos = |e: &Event| urls.binary_search(&(sym_idx(e.url) as u32)).unwrap();
    let per: Vec<(u32, u32, u32)> = events.par_iter().map(|e| {
        let k = url_pos(e);
        (url_path[k], facts[k].1, facts[k].2)
    }).collect();
    let path_of: Vec<u32> = per.par_iter().map(|x| x.0).collect();
    let uflags: Vec<u32> = per.par_iter().map(|x| x.1).collect();
    let rawlen: Vec<u32> = per.par_iter().map(|x| x.2).collect();
    drop(per);
    drop(facts);
    drop(url_path);
    step(0, "url facts")?;

    // 2. soft 404: the same 2xx size for many paths in many top folders (per host); or a size that
    //    grows with the URL (pages that echo the path back)
    let th = ctx.th;
    let mut exact: Vec<(u32, i64, u32)> = (0..n)
        .into_par_iter()
        .filter(|&i| is2(&events[i]) && events[i].bytes >= 0 && strings.get(events[i].method) != "HEAD")
        .map(|i| (sym_idx(events[i].host) as u32, events[i].bytes, path_of[i]))
        .collect();
    exact.par_sort_unstable();
    exact.dedup();
    let groups = |v: &[(u32, i64, u32)], need_len_variety: bool| -> AHashSet<(u32, i64)> {
        let mut out = AHashSet::new();
        let mut s = 0;
        while s < v.len() {
            let mut e = s;
            while e < v.len() && v[e].0 == v[s].0 && v[e].1 == v[s].1 {
                e += 1;
            }
            if e - s >= th.softpage_paths {
                let mut dirs: Vec<u64> = v[s..e].iter().map(|x| paths[x.2 as usize].topdir).collect();
                dirs.sort_unstable();
                dirs.dedup();
                let lens_ok = !need_len_variety || {
                    let mut l: Vec<usize> = v[s..e].iter().map(|x| paths[x.2 as usize].path.len()).collect();
                    l.sort_unstable();
                    l.dedup();
                    l.len() >= 5
                };
                if dirs.len() >= th.softpage_dirs && lens_ok {
                    out.insert((v[s].0, v[s].1));
                }
            }
            s = e;
        }
        out
    };
    let soft_exact = groups(&exact, false);
    drop(exact);
    let mut echo: Vec<(u32, i64, u32)> = (0..n)
        .into_par_iter()
        .filter(|&i| is2(&events[i]) && events[i].bytes > 0 && strings.get(events[i].method) != "HEAD" && !soft_exact.contains(&(sym_idx(events[i].host) as u32, events[i].bytes)))
        .map(|i| (sym_idx(events[i].host) as u32, events[i].bytes - rawlen[i] as i64, path_of[i]))
        .collect();
    echo.par_sort_unstable();
    echo.dedup();
    let soft_echo = groups(&echo, true);
    drop(echo);
    let soft: Vec<bool> = (0..n)
        .into_par_iter()
        .map(|i| {
            let e = &events[i];
            is2(e) && e.bytes >= 0 && {
                let h = sym_idx(e.host) as u32;
                soft_exact.contains(&(h, e.bytes)) || soft_echo.contains(&(h, e.bytes - rawlen[i] as i64))
            }
        })
        .collect();
    step(1, "soft 404")?;

    // 3. effective level of every rule hit
    let hits = ctx.hits;
    let rules = ctx.rules;
    let hit_lvl: Vec<u8> = (0..n)
        .into_par_iter()
        .flat_map_iter(|i| {
            let r = resp_of(events[i].status, soft[i]);
            hits.of(i).iter().map(move |x| rules[*x as usize].effective(r) as u8)
        })
        .collect();
    step(2, "hit levels")?;

    // 4. group by IP
    let mut order: Vec<u32> = (0..n as u32).collect();
    order.par_sort_unstable_by_key(|&i| {
        let e = &events[i as usize];
        (sym_idx(e.ip) as u32, e.ts, i)
    });
    let mut bounds = Vec::new();
    let mut s = 0;
    while s < n {
        let ip = events[order[s] as usize].ip;
        let mut e = s + 1;
        while e < n && events[order[e] as usize].ip == ip {
            e += 1;
        }
        bounds.push((s, e));
        s = e;
    }
    // IPs numbered in the order of their first request: the same numbers in every run (the
    // string ids sorted on above depend on which thread read a value first)
    let mut keyed: Vec<(u32, (usize, usize))> = bounds.par_iter().map(|&(s, e)| (*order[s..e].iter().min().unwrap(), (s, e))).collect();
    keyed.par_sort_unstable_by_key(|k| k.0);
    let bounds: Vec<(usize, usize)> = keyed.into_iter().map(|k| k.1).collect();
    let mut ip_of = vec![0u32; n];
    for (g, (s, e)) in bounds.iter().enumerate() {
        for k in *s..*e {
            ip_of[order[k] as usize] = g as u32;
        }
    }
    step(3, "group by IP")?;

    // 5. what all IPs did, for "who else": scripts answered 2xx, user agents, flagged requests
    let gather = |pick: &(dyn Fn(usize) -> Option<u32> + Sync)| -> AHashMap<u32, (u32, Vec<u32>)> {
        let mut pairs: Vec<(u32, u32)> = bounds
            .par_iter()
            .enumerate()
            .flat_map_iter(|(g, (s, e))| {
                let mut v: Vec<u32> = (*s..*e).filter_map(|k| pick(order[k] as usize)).collect();
                v.sort_unstable();
                v.dedup();
                v.into_iter().map(move |x| (x, g as u32))
            })
            .collect();
        pairs.par_sort_unstable();
        let mut m: AHashMap<u32, (u32, Vec<u32>)> = AHashMap::new();
        for (k, g) in pairs {
            let x = m.entry(k).or_insert((0, Vec::new()));
            x.0 += 1;
            if x.1.len() < 12 {
                x.1.push(g);
            }
        }
        m
    };
    let script_ips = gather(&|i| {
        let e = &events[i];
        (is2(e) && !soft[i] && uflags[i] & F_SCRIPT != 0).then_some(path_of[i])
    });
    let ua_ips = gather(&|i| Some(sym_idx(events[i].ua) as u32));
    let ev_max: Vec<i8> = (0..n)
        .into_par_iter()
        .map(|i| {
            let s = hits.off[i] as usize;
            hits.of(i).iter().enumerate().filter(|(_, r)| !rules[**r as usize].client_only).map(|(k, _)| hit_lvl[s + k] as i8).max().unwrap_or(-1)
        })
        .collect();
    let mut flagged_url_ips: AHashMap<u32, Vec<u32>> = AHashMap::new();
    for (u, (cnt, list)) in gather(&|i| (ev_max[i] >= Level::Medium as i8).then_some(sym_idx(events[i].url) as u32)) {
        // only URLs specific enough to point at one actor: long, with a query or a number;
        // "/" or a common probe like /server-status says nothing about who sent it
        let us = strings.get(lasso::Key::try_from_usize(u as usize).unwrap());
        let specific = us.len() >= 20 && (us.contains('?') || us.as_bytes().windows(3).any(|w| w.iter().all(|b| b.is_ascii_digit())));
        if cnt >= 2 && cnt <= 50 && specific {
            flagged_url_ips.insert(u, list);
        }
    }
    step(4, "who else")?;

    // usual 2xx size per path, for LARGE-ANSWER
    let mut sz: Vec<(u32, i64)> = (0..n).into_par_iter().filter(|&i| is2(&events[i]) && !soft[i] && events[i].bytes >= 0).map(|i| (path_of[i], events[i].bytes)).collect();
    sz.par_sort_unstable();
    let mut usual: AHashMap<u32, i64> = AHashMap::new();
    let mut s = 0;
    while s < sz.len() {
        let mut e = s;
        while e < sz.len() && sz[e].0 == sz[s].0 {
            e += 1;
        }
        if e - s >= 5 {
            usual.insert(sz[s].0, sz[s + (e - s) / 2].1);
        }
        s = e;
    }
    drop(sz);
    let ua_fam: AHashMap<u32, u8> = ua_ips.keys().map(|k| (*k, uafam(strings.get(lasso::Key::try_from_usize(*k as usize).unwrap())))).collect();
    // default user agents of tools (curl/8.7.1, python-requests ...) are shared by unrelated
    // people: a rare one is not a fingerprint
    let ua_generic: AHashSet<u32> = ua_fam
        .iter()
        .filter(|(k, f)| matches!(**f, 1..=7 | 9) || { let u = strings.get(lasso::Key::try_from_usize(**k as usize).unwrap()); u.len() < 3 })
        .map(|(k, _)| *k)
        .collect();
    let is_sqli: Vec<bool> = rules.iter().map(|r| {
        let t = format!("{} {}", r.id, r.title).to_ascii_lowercase();
        t.contains("sqli") || t.contains("sql injection") || t.contains("mssql")
    }).collect();
    let cat_bit: Vec<u16> = rules.iter().map(|r| 1u16 << category_rank(&r.category).min(15)).collect();
    let attack_cat: Vec<bool> = rules.iter().map(|r| ATTACK_CATS.contains(&r.category.as_str()) && !r.behavior).collect();
    let ai_ua: Vec<bool> = rules.iter().map(|r| matches!(r.id.as_str(), "AI-AGENT-UA" | "AI-READER-UA" | "AGENT-FRAMEWORK-UA" | "ARTEX-UA") || (r.ruleset == "threatdefence" && r.client_only && r.category == "agentic")).collect();
    let tool_ua = rules.iter().position(|r| r.id == "TOOL-UA").map(|x| x as u32);
    let intent_rule: Vec<bool> = rules.iter().map(|r| matches!(r.id.as_str(), "ARTEX-INTENT" | "ARTEX-INTENT-FILE")).collect();
    let secret_rule: Vec<u8> = rules.iter().map(|r| match r.id.as_str() { "SECRET-SEARCH" => 2, "PASSWORD-SEARCH" => 1, _ => 0 }).collect();
    step(5, "usual sizes")?;

    // 6. every IP
    let shared = IpShared { ev_max: &ev_max, soft: &soft, path_of: &path_of, uflags: &uflags, paths: &paths, hit_lvl: &hit_lvl, script_ips: &script_ips, usual: &usual, ua_fam: &ua_fam, is_sqli: &is_sqli, cat_bit: &cat_bit, attack_cat: &attack_cat, ai_ua: &ai_ua, tool_ua, intent_rule: &intent_rule, secret_rule: &secret_rule };
    let per_ip: Vec<(IpInfo, Vec<(u32, u32, u8)>, Vec<(u32, String)>)> = bounds
        .par_iter()
        .map(|(s, e)| {
            let r = analyze_ip(ctx, &shared, &order[*s..*e], *s);
            crate::progress::add_share(sh[6] * (e - s) as f64 / n.max(1) as f64);
            r
        })
        .collect();
    if std::env::var_os("IRTEX_TIMES").is_some() {
        crate::progress::say(&format!("  analysis per IP: {:.2}s", t_an.elapsed().as_secs_f64()));
    }
    crate::res::check("running the behaviour checks")?;
    let mut ips = Vec::with_capacity(per_ip.len());
    let mut extra_all: Vec<(u32, u32, u8)> = Vec::new();
    let mut notes: AHashMap<u32, String> = AHashMap::new();
    for (ip, ex, nt) in per_ip {
        ips.push(ip);
        extra_all.extend(ex);
        for (i, t) in nt {
            notes.entry(i).and_modify(|s: &mut String| {
                s.push_str("; ");
                s.push_str(&t);
            }).or_insert(t);
        }
    }
    extra_all.par_sort_unstable();
    let mut extra_off = Vec::with_capacity(n + 1);
    let mut extra = Vec::with_capacity(extra_all.len());
    let mut k = 0;
    extra_off.push(0u32);
    for i in 0..n as u32 {
        while k < extra_all.len() && extra_all[k].0 == i {
            extra.push((extra_all[k].1, extra_all[k].2));
            k += 1;
        }
        extra_off.push(extra.len() as u32);
    }
    drop(extra_all);

    // soft page list
    let mut sp: AHashMap<(u32, i64, bool), (u64, AHashSet<u32>, AHashSet<u32>)> = AHashMap::new();
    for i in 0..n {
        if soft[i] {
            let e = &events[i];
            let h = sym_idx(e.host) as u32;
            let key = if soft_exact.contains(&(h, e.bytes)) { (h, e.bytes, false) } else { (h, e.bytes - rawlen[i] as i64, true) };
            let x = sp.entry(key).or_default();
            x.0 += 1;
            x.1.insert(path_of[i]);
            x.2.insert(ip_of[i]);
        }
    }
    let mut softpages: Vec<SoftPage> = sp
        .into_iter()
        .map(|((h, b, echo), (cnt, ps, is))| {
            // path numbers follow the sorted paths: the five lowest are the first five by name
            let mut ids: Vec<u32> = ps.iter().copied().collect();
            ids.sort_unstable();
            let ex: Vec<String> = ids.iter().take(5).map(|p| paths[*p as usize].path.clone()).collect();
            let mut dirs: Vec<u64> = ps.iter().map(|p| paths[*p as usize].topdir).collect();
            dirs.sort_unstable();
            dirs.dedup();
            SoftPage { host: lasso::Key::try_from_usize(h as usize).unwrap(), bytes: b, echo, answers: cnt, paths: ps.len(), dirs: dirs.len(), ips: is.len(), examples: ex }
        })
        .collect();
    softpages.sort_by(|a, b| b.answers.cmp(&a.answers));
    step(7, "extra and soft pages")?;

    let mut a = Analysis { path_of, paths, soft, softpages, hit_lvl, extra_off, extra, notes, label: vec![], level: vec![], order, ip_of, ips, script_ips, ua_ips, flagged_url_ips, ua_generic };
    a.relabel(ctx);
    step(8, "relabel")?;
    Ok(a)
}

/// The rules-only scan's analysis of the requests it kept (`ctx.events`): the effective level of
/// each rule hit (with the catch-all pages found over every request), keyword hits, labels, and
/// per IP its rules over the kept requests and its totals over every request. No behaviour
/// checks: an IP's findings are only its keyword finding (and the IOC match the caller adds).
pub fn rules_only(ctx: &Ctx, soft_sets: &SoftSets, rawlen: &[u32], totals: &AHashMap<Sym, crate::load::IpTotal>) -> Analysis {
    let events = ctx.events;
    let strings = ctx.strings;
    let rules = ctx.rules;
    let hits = ctx.hits;
    let n = events.len();
    let soft: Vec<bool> = (0..n).into_par_iter().map(|i| soft_sets.is_soft(sym_idx(events[i].host) as u32, events[i].status, events[i].bytes, rawlen[i])).collect();
    let hit_lvl: Vec<u8> = (0..n)
        .into_par_iter()
        .flat_map_iter(|i| {
            let r = resp_of(events[i].status, soft[i]);
            hits.of(i).iter().map(move |x| rules[*x as usize].effective(r) as u8)
        })
        .collect();
    // keyword hits, as in `analyze`
    let kw_on = !ctx.kw_words.is_empty();
    let kw_of = |i: usize| if kw_on { ctx.kw.get(i).copied().unwrap_or(crate::hunt::NO_KW) } else { crate::hunt::NO_KW };
    let mut extra_off = Vec::with_capacity(n + 1);
    let mut extra = Vec::new();
    let mut notes: AHashMap<u32, String> = AHashMap::new();
    extra_off.push(0u32);
    for i in 0..n {
        let k = kw_of(i);
        if k != crate::hunt::NO_KW {
            extra.push((ctx.b(B::Keyword), ctx.kw_level as u8));
            notes.insert(i as u32, format!("keyword: {}", ctx.kw_words[k as usize]));
        }
        extra_off.push(extra.len() as u32);
    }
    // IPs numbered by their first kept request; the requests of an IP in time order
    let mut num: AHashMap<Sym, u32> = AHashMap::new();
    let mut ip_of = Vec::with_capacity(n);
    for e in events {
        let k = num.len() as u32;
        ip_of.push(*num.entry(e.ip).or_insert(k));
    }
    drop(num);
    let mut order: Vec<u32> = (0..n as u32).collect();
    order.par_sort_unstable_by_key(|&i| (ip_of[i as usize], events[i as usize].ts, i));
    let mut bounds = Vec::new();
    let mut s = 0;
    while s < n {
        let g = ip_of[order[s] as usize];
        let mut e = s + 1;
        while e < n && ip_of[order[e] as usize] == g {
            e += 1;
        }
        bounds.push((s, e));
        s = e;
    }
    let cat_bit: Vec<u16> = rules.iter().map(|r| 1u16 << category_rank(&r.category).min(15)).collect();
    let ips: Vec<IpInfo> = bounds
        .par_iter()
        .map(|&(s, e)| {
            let idx = &order[s..e];
            let first_e = &events[idx[0] as usize];
            let last_ts = events[*idx.last().unwrap() as usize].ts;
            let t = totals.get(&first_e.ip).copied();
            let mut info = IpInfo {
                ip: Some(first_e.ip),
                addr: crate::net::ip_u128(strings.get(first_e.ip)),
                start: s,
                n: t.map(|t| t.n as usize).unwrap_or(idx.len()),
                first: t.map(|t| t.first).unwrap_or(first_e.ts),
                last: t.map(|t| t.last).unwrap_or(last_ts),
                level: -1,
                ..Default::default()
            };
            // rules per IP, as in `analyze` (without the behaviour hits)
            let mut agg: AHashMap<u32, RuleAgg> = AHashMap::new();
            for &i in idx {
                let iu = i as usize;
                let e = &events[iu];
                let s0 = hits.off[iu] as usize;
                let mut evmax = -1i8;
                for (k, r) in hits.of(iu).iter().enumerate() {
                    let l = hit_lvl[s0 + k];
                    let a = agg.entry(*r).or_insert(RuleAgg { rule: *r, hits: 0, max: -1, success: 0, first: e.ts, last: e.ts });
                    a.hits += 1;
                    a.max = a.max.max(l as i8);
                    a.last = e.ts;
                    if is2(e) && !soft[iu] {
                        a.success += 1;
                    }
                    if l >= Level::Low as u8 {
                        info.cats |= cat_bit[*r as usize];
                    }
                    evmax = evmax.max(l as i8);
                }
                if evmax >= Level::Low as i8 {
                    info.flagged += 1;
                }
            }
            let mut rl: Vec<RuleAgg> = agg.into_values().collect();
            rl.sort_by(|a, b| b.max.cmp(&a.max).then(b.hits.cmp(&a.hits)).then(a.rule.cmp(&b.rule)));
            info.rules = rl;
            // the keyword finding (every request with a keyword was kept)
            if kw_on {
                let mut words: Vec<u16> = Vec::new();
                let (mut c, mut f, mut l) = (0u64, i64::MAX, i64::MIN);
                for &i in idx {
                    let k = kw_of(i as usize);
                    if k != crate::hunt::NO_KW {
                        words.push(k);
                        c += 1;
                        f = f.min(events[i as usize].ts);
                        l = l.max(events[i as usize].ts);
                    }
                }
                if c > 0 {
                    words.sort_unstable();
                    words.dedup();
                    let w: Vec<&str> = words.iter().take(10).map(|k| ctx.kw_words[*k as usize].as_str()).collect();
                    info.findings.push(Finding { rule: ctx.b(B::Keyword), level: ctx.kw_level, detail: format!("{} with keyword{} {}", util::plural(c as usize, "request"), if w.len() == 1 { "" } else { "s" }, w.join(", ")), first: f, last: l, count: c });
                }
            }
            info
        })
        .collect();
    let softpages: Vec<SoftPage> = soft_sets
        .pages
        .iter()
        .map(|&(h, b, echo, answers)| SoftPage { host: lasso::Key::try_from_usize(h as usize).unwrap(), bytes: b, echo, answers, paths: 0, dirs: 0, ips: 0, examples: Vec::new() })
        .collect();
    let mut a = Analysis { path_of: Vec::new(), paths: Vec::new(), soft, softpages, hit_lvl, extra_off, extra, notes, label: vec![], level: vec![], order, ip_of, ips, script_ips: AHashMap::new(), ua_ips: AHashMap::new(), flagged_url_ips: AHashMap::new(), ua_generic: AHashSet::new() };
    a.relabel(ctx);
    a
}

/// An IP that is not among the kept requests but matched an IOC (the caller adds the match), so
/// that its finding is in the timeline as with a full scan.
pub fn ip_from_totals(ip: Sym, addr: u128, t: &crate::load::IpTotal) -> IpInfo {
    IpInfo { ip: Some(ip), addr: Some(addr), n: t.n as usize, first: t.first, last: t.last, level: -1, ..Default::default() }
}

struct IpShared<'a> {
    ev_max: &'a [i8],
    soft: &'a [bool],
    path_of: &'a [u32],
    uflags: &'a [u32],
    paths: &'a [PathInfo],
    hit_lvl: &'a [u8],
    script_ips: &'a AHashMap<u32, (u32, Vec<u32>)>,
    usual: &'a AHashMap<u32, i64>,
    ua_fam: &'a AHashMap<u32, u8>,
    is_sqli: &'a [bool],
    cat_bit: &'a [u16],
    attack_cat: &'a [bool],
    ai_ua: &'a [bool],
    tool_ua: Option<u32>,
    intent_rule: &'a [bool],
    secret_rule: &'a [u8], // 0 no, 1 password words, 2 key material
}

const SEQSKIP: &[&str] = &["_", "page", "p", "pg", "pagenum", "pageindex", "offset", "start", "skip", "limit", "size", "pagesize", "per_page", "perpage", "t", "ts", "time", "timestamp", "v", "ver", "version", "rnd", "rand", "random", "cb", "cachebust", "year", "month", "day", "lang"];
const PAGEKEYS: &[&str] = &["page", "p", "pg", "pagenum", "pageindex", "offset", "start", "skip", "cursor", "from"];

fn analyze_ip(ctx: &Ctx, sh: &IpShared, idx: &[u32], start: usize) -> (IpInfo, Vec<(u32, u32, u8)>, Vec<(u32, String)>) {
    let ev = ctx.events;
    let th = ctx.th;
    let strings = ctx.strings;
    let hits = ctx.hits;
    let rules = ctx.rules;
    let first_e = &ev[idx[0] as usize];
    let ip_s = strings.get(first_e.ip);
    let addr = crate::net::ip_u128(ip_s);
    let mut info = IpInfo { ip: Some(first_e.ip), addr, start, n: idx.len(), first: first_e.ts, last: ev[*idx.last().unwrap() as usize].ts, level: -1, ..Default::default() };

    let mut uas: AHashMap<Sym, u32> = AHashMap::new();
    let mut meth: AHashMap<Sym, u32> = AHashMap::new();
    let mut hosts: AHashMap<Sym, u32> = AHashMap::new();
    let mut urls: AHashSet<Sym> = AHashSet::new();
    let mut minute: AHashMap<i64, u32> = AHashMap::new();
    let mut n404: AHashSet<u32> = AHashSet::new();
    let mut failh: AHashMap<i64, u32> = AHashMap::new();
    let mut loginh: AHashMap<i64, u32> = AHashMap::new();
    let mut failuser: AHashSet<Sym> = AHashSet::new();
    let mut acct: AHashMap<Sym, (u32, i64, i64)> = AHashMap::new();
    let mut logins: Vec<i64> = Vec::new();
    let mut appmk: [(u32, i64, i64); 7] = [(0, 0, 0); 7];
    let mut uamin: AHashMap<i64, (u32, u16)> = AHashMap::new();
    let mut downloads: AHashSet<u32> = AHashSet::new();
    let mut api: AHashSet<Sym> = AHashSet::new();
    let mut git: AHashSet<u32> = AHashSet::new();
    let mut post_paths: AHashSet<u32> = AHashSet::new();
    let mut signups: (u32, i64, i64) = (0, 0, 0);
    let mut seq: AHashMap<String, (AHashMap<u64, bool>, i64, i64)> = AHashMap::new();
    let mut pages: AHashMap<String, (AHashSet<u64>, i64, i64)> = AHashMap::new();
    let mut gaps: Vec<i64> = Vec::new();
    let mut agent_n = 0u32;
    let mut agent_fam: AHashSet<u32> = AHashSet::new();
    let mut agent_urls: AHashSet<Sym> = AHashSet::new();
    let mut agent_refine = 0u32;
    let mut lastp: AHashMap<u32, (u16, Sym)> = AHashMap::new();
    let mut prev_ts: Option<i64> = None;
    let mut attacked = false;
    let mut exfil_hit = false;
    let mut ai_ua_hit: Option<(Sym, i64, i64, u32)> = None;
    let mut tool = false;
    // SCAN-BURST: the minute being counted, its distinct paths and 4xx answers
    let mut bmin = i64::MIN;
    let mut bpaths: AHashSet<u32> = AHashSet::new();
    let mut b4xx = 0usize;
    let mut bursts: Vec<(i64, usize, usize)> = Vec::new();
    // SHELL-SERIES: numbered scripts -> answered 2xx to this IP and to at most one other
    let mut numscr: AHashMap<u32, bool> = AHashMap::new();
    // ADAPTIVE-RETRY: the last failed request per path, and the fixes
    let mut lastfail: AHashMap<u32, (i64, Sym, Sym, u16)> = AHashMap::new();
    let mut fixes: Vec<(u32, u32, Sym, u16)> = Vec::new(); // event, path, failed url, failed status
    // MULTI-STAGE: per 10 minutes: misses, attacks, logons
    let mut stage: AHashMap<i64, (u32, u32, u32)> = AHashMap::new();
    // JS-HARVEST and MASS-SEND
    let mut jsf: AHashSet<u32> = AHashSet::new();
    let mut other_static = 0u32;
    let mut sendh: AHashMap<i64, (u32, i64, i64)> = AHashMap::new();
    // REFUSED-SWEEP: 5-minute window being counted, and the windows over the threshold
    let mut rwin = i64::MIN;
    let mut rpaths: AHashSet<u32> = AHashSet::new();
    let mut refused: Vec<(i64, usize)> = Vec::new();
    // METHOD-SWEEP: per path, start of the 10-second window and the methods in it
    let mut msw: AHashMap<u32, (i64, Vec<Sym>)> = AHashMap::new();
    let mut msweeps: AHashMap<u32, (i64, usize)> = AHashMap::new();
    // XFF-ROTATION
    let mut xffs: AHashSet<Sym> = AHashSet::new();
    let mut xff_n = 0u32;
    // SECRET-HUNT and INTENT-IDS
    let mut secrets: AHashMap<Sym, (u8, bool, i64)> = AHashMap::new();
    let mut intents: std::collections::BTreeMap<u32, (i64, u32)> = std::collections::BTreeMap::new();
    let post = strings.rodeo.get("POST");

    for &i in idx {
        let i = i as usize;
        let e = &ev[i];
        let fl = sh.uflags[i];
        let p = sh.path_of[i];
        *uas.entry(e.ua).or_default() += 1;
        *meth.entry(e.method).or_default() += 1;
        if e.host != strings.dash {
            *hosts.entry(e.host).or_default() += 1;
        }
        urls.insert(e.url);
        *minute.entry(e.ts.div_euclid(60)).or_default() += 1;
        if let Some(pt) = prev_ts {
            gaps.push(e.ts - pt);
        }
        prev_ts = Some(e.ts);
        let st = e.status;
        let class = if sh.soft[i] { 6 } else if (100..600).contains(&st) { (st / 100) as usize } else { 0 };
        info.status[class] += 1;
        if e.bytes > 0 {
            info.bytes += e.bytes;
        }
        let real2 = is2(e) && !sh.soft[i];
        if real2 && e.bytes > 0 {
            info.data_bytes += e.bytes;
            info.data_n += 1;
        }
        if st == 404 || st == 410 || sh.soft[i] {
            n404.insert(p);
        }
        let is_post = Some(e.method) == post;
        if is_post {
            post_paths.insert(p);
        }
        let hr = e.ts.div_euclid(3600);
        // one-minute bursts (events are in time order)
        let m = e.ts.div_euclid(60);
        if m != bmin {
            if bpaths.len() >= th.burst_paths && b4xx >= th.burst_4xx {
                bursts.push((bmin, bpaths.len(), b4xx));
            }
            bmin = m;
            bpaths.clear();
            b4xx = 0;
        }
        bpaths.insert(p);
        if (400..500).contains(&st) {
            b4xx += 1;
        }
        let pflags = sh.paths[p as usize].flags;
        if fl & F_SCRIPT != 0 && fl & F_CMSCORE == 0 {
            let name = sh.paths[p as usize].path.rsplit('/').next().unwrap_or("");
            if name.bytes().any(|b| b.is_ascii_digit()) && numscr.len() < 5000 {
                let rare = real2 && sh.script_ips.get(&p).map(|x| x.0 <= 2).unwrap_or(false);
                *numscr.entry(p).or_insert(false) |= rare;
            }
        }
        if pflags & F_STATIC == 0 {
            let failed = matches!(st, 400 | 401 | 403 | 405 | 415 | 422) || (500..600).contains(&st);
            if failed {
                lastfail.insert(p, (e.ts, e.url, e.method, st));
            } else if real2 {
                if let Some((ft, fu, fm, fs)) = lastfail.get(&p).copied() {
                    if e.ts - ft <= th.retry_secs && (fu != e.url || fm != e.method) && !only_cachebust(strings.get(fu), strings.get(e.url)) {
                        fixes.push((i as u32, p, fu, fs));
                    }
                    lastfail.remove(&p);
                }
            }
        } else if real2 {
            if sh.paths[p as usize].path.ends_with(".js") {
                if jsf.len() < 10_000 {
                    jsf.insert(p);
                }
            } else if !sh.paths[p as usize].path.ends_with(".map") {
                other_static += 1;
            }
        }
        if is_post && real2 && fl & F_SEND != 0 {
            let x = sendh.entry(hr).or_insert((0, e.ts, e.ts));
            x.0 += 1;
            x.2 = e.ts;
        }
        if matches!(st, 401 | 403 | 405 | 429) && !sh.soft[i] {
            let w = e.ts.div_euclid(300);
            if w != rwin {
                if rpaths.len() >= th.refused_paths {
                    refused.push((rwin, rpaths.len()));
                }
                rwin = w;
                rpaths.clear();
            }
            rpaths.insert(p);
        }
        {
            let x = msw.entry(p).or_insert((e.ts, Vec::new()));
            if e.ts - x.0 > 10 {
                *x = (e.ts, Vec::new());
            }
            if !x.1.contains(&e.method) {
                x.1.push(e.method);
                if x.1.len() >= th.method_sweep {
                    let m = msweeps.entry(p).or_insert((x.0, 0));
                    m.1 = m.1.max(x.1.len());
                }
            }
        }
        if e.xff != strings.dash && e.xff != e.ip {
            xff_n += 1;
            if xffs.len() < 10_000 {
                xffs.insert(e.xff);
            }
        }
        {
            let w = stage.entry(e.ts.div_euclid(600)).or_default();
            if st == 404 || st == 410 || st == 400 || sh.soft[i] {
                w.0 += 1;
            }
            if fl & F_LOGIN != 0 || st == 401 || st == 403 {
                w.2 += 1;
            }
        }
        if is_fail(e, fl) {
            info.fails += 1;
            *failh.entry(hr).or_default() += 1;
            if e.user != strings.dash {
                failuser.insert(e.user);
            }
        }
        let login_post = is_post && fl & F_LOGIN != 0;
        if login_post {
            *loginh.entry(hr).or_default() += 1;
        }
        if login_post || is_fail(e, fl) {
            logins.push(e.ts);
        }
        for (k, slot) in appmk.iter_mut().enumerate() {
            if fl >> (F_APPMK_SHIFT + k as u32) & 1 == 1 {
                if slot.0 == 0 {
                    slot.1 = e.ts;
                }
                slot.0 += 1;
                slot.2 = e.ts;
            }
        }
        let fam = sh.ua_fam.get(&(sym_idx(e.ua) as u32)).copied().unwrap_or(10);
        let um = uamin.entry(e.ts.div_euclid(60)).or_default();
        um.0 += 1;
        um.1 |= 1 << fam;
        if real2 {
            if fl & F_DOWNLOAD != 0 {
                downloads.insert(p);
            }
            if fl & F_API != 0 {
                api.insert(e.url);
            }
            if fl & F_GIT != 0 {
                git.insert(p);
            }
        }
        if is_post && fl & F_SIGNUP != 0 && (200..400).contains(&st) {
            if signups.0 == 0 {
                signups.1 = e.ts;
            }
            signups.0 += 1;
            signups.2 = e.ts;
        }
        if e.user != strings.dash && (200..400).contains(&st) {
            let a = acct.entry(e.user).or_insert((0, e.ts, e.ts));
            a.0 += 1;
            a.2 = e.ts;
        }
        // numeric IDs and page numbers
        if fl & F_DIGIT != 0 && (seq.len() < 200 || pages.len() < 100) {
            let dec = util::url_decode_full(strings.get(e.url)).to_ascii_lowercase();
            let (path, q) = dec.split_once('?').unwrap_or((dec.as_str(), ""));
            for kv in q.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    if v.is_empty() || v.len() > 12 || !v.bytes().all(|b| b.is_ascii_digit()) {
                        continue;
                    }
                    let num: u64 = v.parse().unwrap_or(0);
                    if PAGEKEYS.contains(&k) {
                        if real2 && (pages.len() < 100 || pages.contains_key(path)) {
                            let x = pages.entry(format!("{path}?{k}=")).or_insert((AHashSet::new(), e.ts, e.ts));
                            if x.0.len() < 5000 {
                                x.0.insert(num);
                            }
                            x.2 = e.ts;
                        }
                    } else if !SEQSKIP.contains(&k) {
                        let key = format!("{path}?{k}=");
                        if seq.len() < 200 || seq.contains_key(&key) {
                            let x = seq.entry(key).or_insert((AHashMap::new(), e.ts, e.ts));
                            if x.0.len() < 5000 || x.0.contains_key(&num) {
                                *x.0.entry(num).or_insert(false) |= real2;
                            }
                            x.2 = e.ts;
                        }
                    }
                }
            }
            // last numeric path segment
            let segs: Vec<&str> = path.split('/').collect();
            if let Some(pos) = segs.iter().rposition(|s| !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit())) {
                let tail: Vec<&str> = segs[pos + 1..].iter().copied().filter(|s| !s.bytes().any(|b| b.is_ascii_digit())).collect();
                if tail.len() == segs.len() - pos - 1 {
                    let key = format!("{}/{{n}}{}{}", segs[..pos].join("/"), if tail.is_empty() { "" } else { "/" }, tail.join("/"));
                    if seq.len() < 200 || seq.contains_key(&key) {
                        let num: u64 = segs[pos].parse().unwrap_or(0);
                        let x = seq.entry(key).or_insert((AHashMap::new(), e.ts, e.ts));
                        if x.0.len() < 5000 || x.0.contains_key(&num) {
                            *x.0.entry(num).or_insert(false) |= real2;
                        }
                        x.2 = e.ts;
                    }
                }
            }
        }
        // rule hits: attack, agent pattern
        let s0 = hits.off[i] as usize;
        let mut exploit_here = false;
        for (k, r) in hits.of(i).iter().enumerate() {
            let lv = sh.hit_lvl[s0 + k];
            let ru = &rules[*r as usize];
            if sh.attack_cat[*r as usize] && lv >= Level::Medium as u8 {
                attacked = true;
                if let Some(w) = stage.get_mut(&e.ts.div_euclid(600)) {
                    w.1 += 1;
                }
                if matches!(ru.category.as_str(), "exfil" | "collection" | "webshell") && real2 {
                    exfil_hit = true;
                }
            }
            if ru.category == "exploit" && lv >= Level::Low as u8 {
                exploit_here = true;
                agent_fam.insert(*r);
            }
            if sh.ai_ua[*r as usize] {
                let x = ai_ua_hit.get_or_insert((e.ua, e.ts, e.ts, 0));
                x.2 = e.ts;
                x.3 += 1;
            }
            if Some(*r) == sh.tool_ua {
                tool = true;
            }
            let sr = sh.secret_rule[*r as usize];
            if sr > 0 && secrets.len() < 1000 {
                let x = secrets.entry(e.url).or_insert((sr, false, e.ts));
                x.0 = x.0.max(sr);
                x.1 |= real2;
            }
            if sh.intent_rule[*r as usize] && intents.len() < 500 {
                for s in [strings.get(e.url), strings.get(e.ua), strings.get(e.user)] {
                    for n in intent_numbers(s) {
                        let x = intents.entry(n).or_insert((e.ts, 0));
                        x.1 += 1;
                    }
                }
            }
        }
        if exploit_here {
            agent_n += 1;
            agent_urls.insert(e.url);
            if let Some((pst, purl)) = lastp.get(&p) {
                if (*pst >= 400 && *pst <= 403 || *pst >= 500) && *purl != e.url {
                    agent_refine += 1;
                }
            }
            lastp.insert(p, (st, e.url));
        }
    }
    info.attacked = attacked;
    if bpaths.len() >= th.burst_paths && b4xx >= th.burst_4xx {
        bursts.push((bmin, bpaths.len(), b4xx));
    }
    drop(bpaths);
    if rpaths.len() >= th.refused_paths {
        refused.push((rwin, rpaths.len()));
    }
    drop(rpaths);
    drop(msw);
    let fams_all = uamin.values().fold(0u16, |a, x| a | x.1);
    let toolish = tool || fams_all & 0x3FC != 0; // aws .. ai, other-lib
    // SHELL-SERIES: group numbered scripts by folder and name with the digits taken out
    let mut series: AHashMap<u32, Level> = AHashMap::new();
    let mut series_txt: Vec<String> = Vec::new();
    {
        let mut tpl: AHashMap<String, Vec<(u32, bool)>> = AHashMap::new();
        for (p, rare) in &numscr {
            let path = &sh.paths[*p as usize].path;
            let mut t = String::with_capacity(path.len());
            let mut prev_digit = false;
            for ch in path.chars() {
                if ch.is_ascii_digit() {
                    if !prev_digit {
                        t.push('#');
                    }
                    prev_digit = true;
                } else {
                    t.push(ch);
                    prev_digit = false;
                }
            }
            tpl.entry(t).or_default().push((*p, *rare));
        }
        let mut keys: Vec<&String> = tpl.keys().collect();
        keys.sort();
        for k in keys {
            let v = &tpl[k];
            let ok = v.iter().filter(|x| x.1).count();
            if v.len() >= th.series_files && ok >= 2 {
                let lv = if attacked || v.iter().any(|x| post_paths.contains(&x.0)) { Level::High } else { Level::Medium };
                for (p, _) in v {
                    series.insert(*p, lv);
                }
                let mut names: Vec<&str> = v.iter().map(|x| sh.paths[x.0 as usize].path.rsplit('/').next().unwrap_or("")).collect();
                names.sort();
                names.truncate(6);
                series_txt.push(format!("{k}: {} files ({}{}), {ok} answered 2xx", v.len(), names.join(", "), if v.len() > 6 { ", ..." } else { "" }));
            }
        }
    }
    // ADAPTIVE-RETRY: level from the number of paths fixed
    let fixed_paths: AHashSet<u32> = fixes.iter().map(|x| x.1).collect();
    let sevretry = if fixed_paths.len() >= th.retry_paths {
        Some(if fixed_paths.len() >= 10 || toolish || attacked { Level::Medium } else { Level::Low })
    } else {
        None
    };
    let hot_min: AHashSet<i64> = bursts.iter().map(|x| x.0).collect();

    // levels of the per-request behaviours
    let d404 = n404.len();
    let sev404 = if d404 >= th.recon404_med { Some(Level::Medium) } else if d404 >= th.recon404_low { Some(Level::Low) } else { None };
    let maxfh = failh.values().copied().max().unwrap_or(0) as usize;
    let maxlh = loginh.values().copied().max().unwrap_or(0) as usize;
    let sevauth = if info.fails as usize >= th.authfail_total_high || maxfh >= th.authfail_hour_high {
        Some(Level::High)
    } else if maxfh >= th.authfail_hour_med || failuser.len() >= th.authfail_users_med || maxlh >= th.authfail_hour_med {
        Some(Level::Medium)
    } else {
        None
    };

    // second pass: per-request behaviours
    let mut extra: Vec<(u32, u32, u8)> = Vec::new();
    let mut notes: Vec<(u32, String)> = Vec::new();
    let mut fails_so_far = 0u32;
    let mut after_fail = 0;
    let mut only_scripts: AHashSet<u32> = AHashSet::new();
    let mut iis2bleed: Option<(Level, String, i64, i64, u64)> = None;
    for &i in idx {
        let iu = i as usize;
        let e = &ev[iu];
        let fl = sh.uflags[iu];
        let p = sh.path_of[iu];
        let real2 = is2(e) && !sh.soft[iu];
        let is_post = Some(e.method) == post;
        let mut add = |b: B, lv: Level| extra.push((i, ctx.b(b), lv as u8));
        if let Some(lv) = sev404 {
            if e.status == 404 || e.status == 410 || sh.soft[iu] {
                add(B::Recon404, lv);
            }
        }
        if let Some(lv) = sevauth {
            if is_fail(e, fl) || (is_post && fl & F_LOGIN != 0) {
                add(B::AuthFail, lv);
            }
        }
        // a failed attempt: a failed logon, or a logon form post answered with the form again
        let login_post = is_post && fl & F_LOGIN != 0;
        if is_fail(e, fl) || (login_post && matches!(e.status, 200 | 400 | 401 | 403 | 422 | 429)) {
            fails_so_far += 1;
        } else if fails_so_far >= 5 && after_fail < 3 && ((login_post && matches!(e.status, 301 | 302 | 303 | 307)) || (e.user != strings.dash && (200..400).contains(&e.status))) {
            add(B::LoginAfterFail, Level::High);
            notes.push((i, format!("after {fails_so_far} failed logons")));
            after_fail += 1;
        }
        let s0 = hits.off[iu] as usize;
        let hs = hits.of(iu);
        if hs.iter().any(|r| sh.is_sqli[*r as usize]) && e.tt_ms >= 0 {
            let d = delay_asked(&util::url_decode_full(ctx.strings.get(e.url)).to_ascii_lowercase());
            if d >= 2 && d <= 600 && e.tt_ms as i64 >= d * 1000 - 500 {
                add(B::SqliTime, Level::Critical);
                notes.push((i, format!("took {} ms, the payload asked for {d} s", e.tt_ms)));
            }
        }
        if real2 && fl & F_SCRIPT != 0 && fl & F_CMSCORE == 0 && attacked {
            if let Some((cnt, _)) = sh.script_ips.get(&p) {
                if *cnt == 1 {
                    let shell = hs.iter().enumerate().any(|(k, r)| rules[*r as usize].category == "webshell" && sh.hit_lvl[s0 + k] >= Level::High as u8);
                    let lv = if shell { Level::Critical } else if post_paths.contains(&p) { Level::High } else { Level::Low };
                    add(B::AttackerOnly, lv);
                    only_scripts.insert(p);
                }
            }
        }
        if real2 && e.bytes >= th.big_response {
            add(B::BigResponse, Level::Low);
        }
        if !hot_min.is_empty() && hot_min.contains(&e.ts.div_euclid(60)) {
            add(B::ScanBurst, Level::Medium);
        }
        if let Some(lv) = series.get(&p) {
            add(B::ShellSeries, *lv);
        }
        if real2 && e.bytes >= th.large_min && sh.paths[p as usize].flags & F_STATIC == 0 {
            if let Some(u) = sh.usual.get(&p) {
                if *u > 0 && e.bytes as f64 >= *u as f64 * th.large_factor {
                    add(B::LargeAnswer, if attacked { Level::High } else { Level::Medium });
                    notes.push((i, format!("{} where this path usually answers {}", util::human_bytes(e.bytes), util::human_bytes(*u))));
                }
            }
        }
    }

    if let Some(lv) = sevretry {
        for (i, _, fu, fs) in &fixes {
            extra.push((*i, ctx.b(B::AdaptiveRetry), lv as u8));
            let e = &ev[*i as usize];
            notes.push((*i, format!("{fs} then {} after changing {}", e.status, url_change(strings.get(*fu), strings.get(e.url), strings.get(e.method)))));
        }
    }

    // IIS2BLEED-SEQ: an 8.3 short-name request and a 206 answer close together
    {
        let mut sn: Vec<(u32, i64, bool)> = Vec::new();
        let mut pc: Vec<(u32, i64, bool)> = Vec::new();
        for &i in idx {
            let e = &ev[i as usize];
            let path = &sh.paths[sh.path_of[i as usize] as usize].path;
            if let Some(cfg) = short_name(path) {
                sn.push((i, e.ts, cfg));
            }
            if e.status == 206 {
                pc.push((i, e.ts, e.win32 == 998));
            }
        }
        if !sn.is_empty() && !pc.is_empty() {
            let mut used: AHashSet<u32> = AHashSet::new();
            let (mut crit, mut n, mut f, mut l) = (false, 0u64, i64::MAX, i64::MIN);
            for &(pi, pt, noacc) in &pc {
                let near: Vec<&(u32, i64, bool)> = sn.iter().filter(|(_, st, _)| pt - *st <= 300 && *st - pt <= 30).collect();
                if near.is_empty() {
                    continue;
                }
                let cfg = near.iter().any(|x| x.2);
                let lv = if noacc || cfg { Level::Critical } else { Level::High };
                crit |= lv == Level::Critical;
                n += 1;
                for &&(si, st, _) in &near {
                    if used.insert(si) {
                        extra.push((si, ctx.b(B::Iis2Bleed), lv as u8));
                        f = f.min(st);
                    }
                }
                extra.push((pi, ctx.b(B::Iis2Bleed), lv as u8));
                notes.push((pi, format!("206{} after {} from this IP", if noacc { " with Win32 998" } else { "" }, util::plural(near.len(), "short-name request"))));
                f = f.min(pt);
                l = l.max(pt);
            }
            if n > 0 {
                iis2bleed = Some((if crit { Level::Critical } else { Level::High }, format!("{} 206 answers near {} 8.3 short-name requests", n, used.len()), f, l, n));
            }
        }
    }

    // rules per IP (detections and per-request behaviours)
    let mut agg: AHashMap<u32, RuleAgg> = AHashMap::new();
    {
        let mut ex_by: AHashMap<u32, Vec<(u32, u8)>> = AHashMap::new();
        for (i, r, l) in &extra {
            ex_by.entry(*i).or_default().push((*r, *l));
        }
        for &i in idx {
            let iu = i as usize;
            let e = &ev[iu];
            let s0 = hits.off[iu] as usize;
            let mut evmax = -1i8;
            let mut bump = |r: u32, l: u8| {
                let a = agg.entry(r).or_insert(RuleAgg { rule: r, hits: 0, max: -1, success: 0, first: e.ts, last: e.ts });
                a.hits += 1;
                a.max = a.max.max(l as i8);
                a.last = e.ts;
                if is2(e) && !sh.soft[iu] {
                    a.success += 1;
                }
                if l >= Level::Low as u8 {
                    info.cats |= sh.cat_bit[r as usize];
                }
                evmax = evmax.max(l as i8);
            };
            for (k, r) in hits.of(iu).iter().enumerate() {
                bump(*r, sh.hit_lvl[s0 + k]);
            }
            if let Some(v) = ex_by.get(&i) {
                for (r, l) in v {
                    bump(*r, *l);
                }
            }
            if evmax >= Level::Low as i8 {
                info.flagged += 1;
            }
        }
    }
    let _ = sh.ev_max;
    let mut rl: Vec<RuleAgg> = agg.into_values().collect();
    rl.sort_by(|a, b| b.max.cmp(&a.max).then(b.hits.cmp(&a.hits)).then(a.rule.cmp(&b.rule)));
    info.rules = rl;

    // findings about the IP as a whole
    let mut fnd: Vec<Finding> = Vec::new();
    let mut find = |b: B, lv: Level, detail: String, f: i64, l: i64, c: u64| {
        fnd.push(Finding { rule: ctx.b(b), level: lv, detail, first: f, last: l, count: c });
    };
    // keywords asked for on the command line
    if !ctx.kw_words.is_empty() {
        let mut words: Vec<u16> = Vec::new();
        let (mut c, mut f, mut l) = (0u64, i64::MAX, i64::MIN);
        for &i in idx {
            let k = ctx.kw[i as usize];
            if k != crate::hunt::NO_KW {
                extra.push((i, ctx.b(B::Keyword), ctx.kw_level as u8));
                notes.push((i, format!("keyword: {}", ctx.kw_words[k as usize])));
                words.push(k);
                c += 1;
                f = f.min(ev[i as usize].ts);
                l = l.max(ev[i as usize].ts);
            }
        }
        if c > 0 {
            words.sort_unstable();
            words.dedup();
            let w: Vec<&str> = words.iter().take(10).map(|k| ctx.kw_words[*k as usize].as_str()).collect();
            find(B::Keyword, ctx.kw_level, format!("{} with keyword{} {}", util::plural(c as usize, "request"), if w.len() == 1 { "" } else { "s" }, w.join(", ")), f, l, c);
        }
    }
    if let Some((m, c)) = minute.iter().max_by_key(|(m, c)| (**c, -**m)).map(|(m, c)| (*m, *c)) {
        info.peak = (m * 60, c);
        if c as usize >= th.rate_low {
            find(B::HighRate, if c as usize >= th.rate_med { Level::Medium } else { Level::Low }, format!("peak of {c} requests in one minute ({} UTC)", &util::fmt_ts(m * 60)[..16]), m * 60, m * 60 + 59, c as u64);
        }
    }
    if uas.len() >= th.ua_rotation {
        find(B::UaRotation, if attacked { Level::Medium } else { Level::Low }, format!("{} different user agents", uas.len()), info.first, info.last, info.n as u64);
    }
    let public = addr.map(|a| !crate::net::is_private(a)).unwrap_or(false);
    if public {
        let mut hot: Vec<(i64, u32, u16)> = uamin.iter().filter(|(_, (n, f))| *n >= 20 && f.count_ones() >= 3 && (f & !(1 | 1 << 10)).count_ones() >= 2).map(|(m, (n, f))| (*m, *n, *f)).collect();
        if !hot.is_empty() {
            hot.sort();
            let fams = hot.iter().fold(0u16, |a, x| a | x.2);
            let names: Vec<&str> = (0..11).filter(|b| fams >> b & 1 == 1).map(|b| UA_FAMILY_NAMES[b]).collect();
            let n: u32 = hot.iter().map(|x| x.1).sum();
            find(B::UaFamilies, Level::Medium, format!("{} with 3+ user agent families and 20+ requests ({})", util::plural(hot.len(), "minute"), names.join(", ")), hot[0].0 * 60, hot.last().unwrap().0 * 60 + 59, n as u64);
        }
    }
    {
        let mut g = gaps.clone();
        let med = if g.is_empty() { 0 } else { util::median(&mut g) };
        let ratio = if agent_n > 0 { agent_urls.len() as f64 / agent_n as f64 } else { 0.0 };
        if agent_n as usize >= th.agent_attacks && agent_fam.len() >= th.agent_families && ratio >= 0.8 && (1..=30).contains(&med) && agent_refine as usize >= th.agent_refine && !tool {
            let lv = if ai_ua_hit.is_some() || info.rules.iter().any(|r| rules[r.rule as usize].id == "PROMPT-INJECTION") { Level::High } else { Level::Medium };
            find(B::Agentic, lv, format!("{agent_n} attack requests using {} techniques, median {med} s apart, {agent_refine} payloads rewritten after an error answer, no known scanner", agent_fam.len()), info.first, info.last, agent_n as u64);
        }
    }
    if let Some((ua, f, l, c)) = ai_ua_hit {
        if attacked {
            find(B::AiAgentAttack, Level::High, format!("user agent {}", util::printable(strings.get(ua))), f, l, c as u64);
        }
    }
    {
        let mk: Vec<usize> = (0..7).filter(|k| appmk[*k].0 > 0).collect();
        let strong = mk.iter().any(|k| *k <= 2);
        if strong || mk.len() >= 2 {
            let lv = if strong { Level::High } else if mk.len() >= 3 { Level::Medium } else { Level::Low };
            let f = mk.iter().map(|k| appmk[*k].1).min().unwrap();
            let l = mk.iter().map(|k| appmk[*k].2).max().unwrap();
            let n: u32 = mk.iter().map(|k| appmk[*k].0).sum();
            find(B::AppRecon, lv, format!("markers: {}", mk.iter().map(|k| format!("{} x{}", APPMK_NAMES[*k], appmk[*k].0)).collect::<Vec<_>>().join(", ")), f, l, n as u64);
        }
    }
    if logins.len() >= 100 {
        let mut lg = logins.clone();
        lg.sort_unstable();
        let mut d: Vec<i64> = lg.windows(2).map(|w| w[1] - w[0]).collect();
        let med = util::median(&mut d);
        let span = lg.last().unwrap() - lg[0];
        if med <= 2 && span >= 300 {
            find(B::Spray, Level::Medium, format!("{} logon attempts over {} minutes, median {med} s apart", lg.len(), (span + 30) / 60), lg[0], *lg.last().unwrap(), lg.len() as u64);
        }
    }
    let searchbot = uas.keys().any(|u| {
        let u = strings.get(*u).to_ascii_lowercase();
        ["googlebot", "bingbot", "yandex", "baiduspider", "duckduckbot", "applebot", "slurp"].iter().any(|x| u.contains(x))
    });
    let mut seqv: Vec<(&String, &(AHashMap<u64, bool>, i64, i64))> = seq.iter().collect();
    seqv.sort_by(|a, b| b.1 .0.len().cmp(&a.1 .0.len()).then(a.0.cmp(b.0)));
    for (key, (v, f, l)) in seqv.into_iter().take(5) {
        if v.len() < th.seq_ids {
            continue;
        }
        let mut ids: Vec<u64> = v.keys().copied().collect();
        ids.sort_unstable();
        let near = ids.windows(2).filter(|w| w[1] - w[0] <= 2).count();
        if (near as f64) / ((ids.len() - 1) as f64) < 0.7 {
            continue;
        }
        let ok = v.values().filter(|x| **x).count();
        let mut lv = if ok >= 50 { Level::High } else if ok >= 10 { Level::Medium } else { Level::Low };
        if searchbot {
            lv = Level::Low;
        }
        find(B::SeqEnum, lv, format!("{key} {} IDs from {} to {}, {ok} answered 2xx", ids.len(), ids[0], ids.last().unwrap()), *f, *l, ids.len() as u64);
    }
    for (key, (v, f, l)) in &pages {
        if v.len() >= th.pages && !searchbot {
            find(B::Pagination, if attacked { Level::High } else { Level::Medium }, format!("{key} {} pages answered 2xx", v.len()), *f, *l, v.len() as u64);
        }
    }
    if info.data_bytes >= th.exfil_bytes {
        let lv = if attacked && exfil_hit { Level::High } else if attacked { Level::Medium } else { Level::Low };
        find(B::ExfilVolume, lv, format!("{} of successful answers in {}, catch-all pages left out", util::human_bytes(info.data_bytes), util::plural(info.data_n as usize, "answer")), info.first, info.last, info.data_n as u64);
    }
    if downloads.len() >= th.bulk_files {
        find(B::BulkDownload, if attacked { Level::High } else { Level::Medium }, format!("{} distinct files answered 2xx", downloads.len()), info.first, info.last, downloads.len() as u64);
    }
    if api.len() >= th.api_urls {
        find(B::ApiHarvest, if attacked { Level::High } else { Level::Medium }, format!("{} distinct API URLs answered 2xx", api.len()), info.first, info.last, api.len() as u64);
    }
    if !bursts.is_empty() {
        let (m, np, n4) = bursts.iter().max_by_key(|x| (x.1, x.2)).copied().unwrap();
        find(B::ScanBurst, Level::Medium, format!("{} with 100+ paths and 50+ 4xx answers; worst {} UTC: {np} paths, {n4} 4xx", util::plural(bursts.len(), "minute"), &util::fmt_ts(m * 60)[..16]), bursts[0].0 * 60, bursts.last().unwrap().0 * 60 + 59, bursts.len() as u64);
    }
    if !series.is_empty() {
        let lv = series.values().copied().max().unwrap();
        find(B::ShellSeries, lv, series_txt.join("; "), info.first, info.last, series.len() as u64);
    }
    if let Some(lv) = sevretry {
        let f = fixes.first().map(|x| ev[x.0 as usize].ts).unwrap_or(info.first);
        let l = fixes.last().map(|x| ev[x.0 as usize].ts).unwrap_or(info.last);
        let mut ex: Vec<String> = Vec::new();
        for (i, _, fu, fs) in fixes.iter().take(200) {
            let e = &ev[*i as usize];
            let c = url_change(strings.get(*fu), strings.get(e.url), strings.get(e.method));
            if ex.len() < 3 && !ex.contains(&c) {
                ex.push(c.clone());
            }
            let _ = fs;
        }
        find(B::AdaptiveRetry, lv, format!("{} paths answered 2xx within {} s of a failed request after a change ({})", fixed_paths.len(), th.retry_secs, ex.join("; ")), f, l, fixes.len() as u64);
    }
    {
        let mut w: Vec<(i64, (u32, u32, u32))> = stage.iter().filter(|(_, x)| x.0 as usize >= th.stage_misses && x.1 > 0 && x.2 > 0).map(|(k, v)| (*k, *v)).collect();
        if !w.is_empty() {
            w.sort();
            let (k, (a, b, c)) = w[0];
            find(B::MultiStage, Level::Medium, format!("{} with enumeration, attacks and logons; first at {} UTC: {a} misses, {b} attacks, {c} logon requests", util::plural(w.len(), "10-minute window"), &util::fmt_ts(k * 600)[..16]), w[0].0 * 600, w.last().unwrap().0 * 600 + 599, w.len() as u64);
        }
    }
    if jsf.len() >= th.js_files && (other_static as usize) * 5 < jsf.len() && !searchbot {
        let lv = if appmk[3].0 > 0 || toolish || attacked { Level::Medium } else { Level::Low };
        find(B::JsHarvest, lv, format!("{} distinct .js files answered 2xx, {other_static} images, style sheets or fonts{}", jsf.len(), if appmk[3].0 > 0 { format!(", {} source maps", appmk[3].0) } else { String::new() }), info.first, info.last, jsf.len() as u64);
    }
    if attacked || toolish {
        if let Some((_, (c, f, l))) = sendh.iter().max_by_key(|(h, x)| (x.0, -**h)) {
            if *c as usize >= th.mass_send {
                find(B::MassSend, if attacked { Level::High } else { Level::Medium }, format!("{c} successful POSTs to send/notify/mail URLs in one hour"), *f, *l, *c as u64);
            }
        }
    }
    if !refused.is_empty() {
        let (w, np) = refused.iter().max_by_key(|x| x.1).copied().unwrap();
        find(B::RefusedSweep, Level::Medium, format!("{} with 20+ refused paths; worst {} UTC: {np} distinct paths answered 401/403/405/429", util::plural(refused.len(), "5-minute window"), &util::fmt_ts(w * 300)[..16]), refused[0].0 * 300, refused.last().unwrap().0 * 300 + 299, refused.len() as u64);
    }
    if !msweeps.is_empty() {
        let lv = if toolish || attacked { Level::Medium } else { Level::Low };
        let mut v: Vec<(u32, i64, usize)> = msweeps.iter().map(|(p, (t, n))| (*p, *t, *n)).collect();
        v.sort_by_key(|x| x.1);
        let ex: Vec<String> = v.iter().take(3).map(|(p, _, n)| format!("{} ({n} methods)", util::printable(&sh.paths[*p as usize].path))).collect();
        find(B::MethodSweep, lv, format!("{}: {}", util::plural(v.len(), "path"), ex.join(", ")), v[0].1, v.last().unwrap().1 + 10, v.len() as u64);
    }
    if xffs.len() >= th.xff_values && uas.len() <= 3 && (xffs.len() as u32) * 2 >= xff_n {
        find(B::XffRotation, if attacked { Level::High } else { Level::Medium }, format!("{} different X-Forwarded-For values in {xff_n} requests, {}", xffs.len(), util::plural(uas.len(), "user agent")), info.first, info.last, xffs.len() as u64);
    }
    if secrets.len() >= th.secret_searches {
        let ok = secrets.values().any(|x| x.1);
        let strong = secrets.values().filter(|x| x.0 == 2).count();
        let f = secrets.values().map(|x| x.2).min().unwrap();
        let l = secrets.values().map(|x| x.2).max().unwrap();
        find(B::SecretHunt, if ok { Level::High } else { Level::Medium }, format!("{} different searches for secrets ({strong} for keys or tokens), {}", secrets.len(), if ok { "some answered 2xx" } else { "none answered 2xx" }), f, l, secrets.len() as u64);
    }
    if !intents.is_empty() {
        let ids: Vec<u32> = intents.keys().copied().collect();
        let f = intents.values().map(|x| x.0).min().unwrap();
        let l = intents.values().map(|x| x.0).max().unwrap();
        let shown: Vec<String> = ids.iter().take(12).map(|n| format!("i{n}")).collect();
        let span = if ids.len() > 1 { format!("; from i{} to i{} ({} numbers apart)", ids[0], ids.last().unwrap(), ids.last().unwrap() - ids[0]) } else { String::new() };
        find(B::IntentIds, Level::High, format!("{}: {}{}{}", util::plural(ids.len(), "Intent ID"), shown.join(", "), if ids.len() > 12 { ", ..." } else { "" }, span), f, l, intents.values().map(|x| x.1 as u64).sum());
        info.intents = ids;
    }
    if let Some((lv, d, f, l, c)) = iis2bleed.take() {
        find(B::Iis2Bleed, lv, d, f, l, c);
    }
    if git.len() >= 20 {
        find(B::GitDump, Level::High, format!("{} paths under /.git/ answered 2xx", git.len()), info.first, info.last, git.len() as u64);
    }
    // accounts: abused when the IP attacked, guessed passwords, or got in after failures
    if attacked || sevauth.is_some() || after_fail > 0 {
        let mut ac: Vec<_> = acct.iter().collect();
        ac.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| strings.get(*a.0).cmp(strings.get(*b.0))));
        for (u, (c, f, l)) in ac.into_iter().take(20) {
            find(B::AccountAbuse, Level::High, format!("account {}", util::printable(strings.get(*u))), *f, *l, *c as u64);
        }
        if signups.0 > 0 && attacked {
            find(B::Signup, Level::High, format!("{} successful registration form posts", signups.0), signups.1, signups.2, signups.0 as u64);
        }
    }

    info.findings = fnd;

    // tables
    let mut v: Vec<(Sym, u32)> = uas.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| strings.get(a.0).cmp(strings.get(b.0))));
    info.nua = v.len() as u32;
    info.top_ua = v.first().map(|x| x.0);
    v.truncate(50);
    info.uas = v;
    let mut m: Vec<(Sym, u32)> = meth.into_iter().collect();
    m.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| strings.get(a.0).cmp(strings.get(b.0))));
    info.methods = m;
    let mut h: Vec<(Sym, u32)> = hosts.into_iter().collect();
    h.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| strings.get(a.0).cmp(strings.get(b.0))));
    h.truncate(20);
    info.hosts = h;
    info.nurls = urls.len() as u32;
    let mut a: Vec<Sym> = acct.keys().copied().collect();
    a.sort_by_key(|s| strings.get(*s).to_string());
    info.accounts = a;
    let mut fu: Vec<Sym> = failuser.into_iter().filter(|u| !acct.contains_key(u)).collect();
    fu.sort_by_key(|s| strings.get(*s).to_string());
    info.failed_users = fu;
    let mut os: Vec<u32> = only_scripts.into_iter().collect();
    os.sort_unstable();
    info.only_scripts = os;
    (info, extra, notes)
}

fn weight(l: i8) -> f64 {
    match l {
        4 => 1000.0,
        3 => 100.0,
        2 => 10.0,
        1 => 1.0,
        _ => 0.0,
    }
}

impl Analysis {
    /// Adds the IOC finding of an IP.
    pub fn set_ioc(&mut self, ip: usize, m: IocMatch, ioc_text: String, beh_base: u32) {
        let b = match m.kind {
            "EXACT" => B::IocIp,
            "ASN" => B::IocAsn,
            _ => B::IocRange,
        };
        let x = &mut self.ips[ip];
        x.findings.retain(|f| f.rule < beh_base + B::IocIp as u32 || f.rule > beh_base + B::IocAsn as u32);
        x.findings.insert(0, Finding { rule: beh_base + b as u32, level: m.level, detail: ioc_text, first: x.first, last: x.last, count: x.n as u64 });
        x.ioc = Some(m);
    }

    /// The level and score of every IP, from its rules and findings.
    pub fn score_ips(&mut self, rules: &[Rule]) {
        self.ips.par_iter_mut().for_each(|x| {
            let mut lvl = -1i8;
            let mut score = 0.0;
            for r in &x.rules {
                lvl = lvl.max(r.max);
                let ru = &rules[r.rule as usize];
                let mut w = weight(r.max) * (1.0 + (r.hits as f64).ln_1p() / 4.0);
                if r.success > 0 && matches!(ru.category.as_str(), "exfil" | "collection" | "webshell") && r.max >= 2 {
                    w *= 2.0;
                }
                score += w;
            }
            for f in &x.findings {
                lvl = lvl.max(f.level as i8);
                score += weight(f.level as i8) * 1.5;
            }
            x.level = lvl;
            x.score = (score * 10.0).round() / 10.0;
        });
    }

    /// One label per request: the rule with the highest level, then priority, then phase.
    pub fn relabel(&mut self, ctx: &Ctx) {
        let rules = ctx.rules;
        let n = ctx.events.len();
        let (label, level): (Vec<u32>, Vec<i8>) = (0..n)
            .into_par_iter()
            .map(|i| {
                let mut best: Option<(u32, u8)> = None;
                for (r, l) in self.hits_of(ctx.hits, i) {
                    let better = match best {
                        None => true,
                        Some((br, bl)) => {
                            let (a, b) = (&rules[r as usize], &rules[br as usize]);
                            (l, a.priority, std::cmp::Reverse(category_rank(&a.category))) > (bl, b.priority, std::cmp::Reverse(category_rank(&b.category)))
                        }
                    };
                    if better {
                        best = Some((r, l));
                    }
                }
                best.map(|(r, l)| (r, l as i8)).unwrap_or((NONE, -1))
            })
            .unzip();
        self.label = label;
        self.level = level;
    }

    /// Clusters of related IPs (union-find): the same MEDIUM+ request, the same rare user agent,
    /// the same attacker-only script, or the same /24 when both are MEDIUM or more.
    pub fn cluster(&mut self, th: &Thresholds) -> usize {
        let n = self.ips.len();
        let mut parent: Vec<u32> = (0..n as u32).collect();
        fn find(p: &mut [u32], x: u32) -> u32 {
            let mut r = x;
            while p[r as usize] != r {
                r = p[r as usize];
            }
            let mut c = x;
            while p[c as usize] != r {
                let nx = p[c as usize];
                p[c as usize] = r;
                c = nx;
            }
            r
        }
        let unite = |p: &mut Vec<u32>, a: u32, b: u32| {
            let (ra, rb) = (find(p, a), find(p, b));
            if ra != rb {
                p[ra.max(rb) as usize] = ra.min(rb);
            }
        };
        let hot = |i: u32| self.ips[i as usize].level >= Level::Medium as i8;
        for list in self.flagged_url_ips.values() {
            let l: Vec<u32> = list.iter().copied().filter(|i| hot(*i)).collect();
            for w in l.windows(2) {
                unite(&mut parent, w[0], w[1]);
            }
        }
        for (ua, (cnt, list)) in &self.ua_ips {
            if (*cnt as usize) <= th.rare_ua_ips.min(12) && *cnt >= 2 && !self.ua_generic.contains(ua) {
                let l: Vec<u32> = list.iter().copied().filter(|i| hot(*i)).collect();
                for w in l.windows(2) {
                    unite(&mut parent, w[0], w[1]);
                }
            }
        }
        // the same planted script used from several IPs (webshell reached through rotating proxies)
        for (cnt, list) in self.script_ips.values() {
            if *cnt >= 2 && (*cnt as usize) <= th.rare_ua_ips.min(12) {
                let l: Vec<u32> = list.iter().copied().filter(|i| hot(*i)).collect();
                for w in l.windows(2) {
                    unite(&mut parent, w[0], w[1]);
                }
            }
        }
        // the same ARTEX Intent ID from several IPs: one installation behind rotating addresses
        let mut by_intent: AHashMap<u32, u32> = AHashMap::new();
        for (i, x) in self.ips.iter().enumerate() {
            if !hot(i as u32) {
                continue;
            }
            for n in x.intents.iter().filter(|n| **n >= 1000) {
                match by_intent.get(n) {
                    Some(o) => unite(&mut parent, *o, i as u32),
                    None => {
                        by_intent.insert(*n, i as u32);
                    }
                }
            }
        }
        let mut hood: AHashMap<u128, u32> = AHashMap::new();
        for (i, x) in self.ips.iter().enumerate() {
            if let (Some(a), true) = (x.addr, x.level >= Level::Medium as i8) {
                let h = crate::net::neighborhood(a).addr;
                match hood.get(&h) {
                    Some(o) => unite(&mut parent, *o, i as u32),
                    None => {
                        hood.insert(h, i as u32);
                    }
                }
            }
        }
        // number clusters with 2+ members by their best member
        let mut members: AHashMap<u32, Vec<u32>> = AHashMap::new();
        for i in 0..n as u32 {
            if hot(i) {
                let r = find(&mut parent, i);
                members.entry(r).or_default().push(i);
            }
        }
        let mut cl: Vec<Vec<u32>> = members.into_values().filter(|v| v.len() >= 2).collect();
        let key = |v: &Vec<u32>| v.iter().map(|i| (self.ips[*i as usize].level, (self.ips[*i as usize].score * 10.0) as i64)).max().unwrap();
        // equal clusters keep the order of their lowest address, not the hash map's (same on every run)
        let low = |v: &Vec<u32>| v.iter().map(|i| self.ips[*i as usize].addr).min().unwrap();
        cl.sort_by(|a, b| key(b).cmp(&key(a)).then(b.len().cmp(&a.len())).then(low(a).cmp(&low(b))));
        for x in self.ips.iter_mut() {
            x.cluster = 0;
        }
        for (k, v) in cl.iter().enumerate() {
            for i in v {
                self.ips[*i as usize].cluster = k as u32 + 1;
            }
        }
        cl.len()
    }

    /// IP indices, worst first.
    pub fn ranked(&self) -> Vec<usize> {
        let mut v: Vec<usize> = (0..self.ips.len()).collect();
        v.sort_by(|a, b| {
            let (x, y) = (&self.ips[*a], &self.ips[*b]);
            y.level.cmp(&x.level).then(y.score.partial_cmp(&x.score).unwrap_or(std::cmp::Ordering::Equal)).then(y.flagged.cmp(&x.flagged)).then(y.n.cmp(&x.n)).then(x.addr.cmp(&y.addr))
        });
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delay() {
        assert_eq!(delay_asked("1';waitfor delay '0:0:5'--"), 5);
        assert_eq!(delay_asked("1 and sleep(10)"), 10);
        assert_eq!(delay_asked("x"), 0);
        assert_eq!(uafam("python-requests/2.31"), 3);
        assert_eq!(uafam("Mozilla/5.0 (compatible; GPTBot/1.0)"), 8);
        assert_eq!(uafam("norma/0.4"), 8);
        assert_eq!(uafam("Mozilla/5.0 (spa-api-recon spider)"), 8);
    }
    #[test]
    fn retry_change() {
        assert_eq!(url_change("/a?api-version=2016-10-01", "/a?api-version=2023-07-01", "GET"), "api-version 2016-10-01 -> 2023-07-01");
        assert_eq!(url_change("/a?x=1", "/a?x=1&y=2", "GET"), "+y=2");
        assert_eq!(url_change("/a", "/a", "PUT"), "the method to PUT");
        assert!(only_cachebust("/a?id=4&_=1700", "/a?_=1800&id=4"));
        assert!(!only_cachebust("/a?id=4&_=1700", "/a?id=5&_=1800"));
        assert_eq!(intent_numbers("/zz-i13245-j-1?tok=I13245J1"), vec![13245]);
        assert_eq!(intent_numbers("pentest-probe-i5938/1.0"), vec![5938]);
        assert_eq!(intent_numbers("/i13129_users.jsonl"), vec![13129]);
        assert!(intent_numbers("/i18n/en.json").is_empty());
    }

    #[test]
    fn short_names() {
        assert_eq!(short_name("/WEB~1.CON"), Some(true));
        assert_eq!(short_name("/app/web~12.config"), None); // extension longer than 3
        assert_eq!(short_name("/app/WEB~2.CON/"), Some(true));
        assert_eq!(short_name("/ASPNET~1/"), Some(false));
        assert_eq!(short_name("/PROGRA~1"), Some(false));
        assert_eq!(short_name("/IMAGESX~1.JPG"), None); // 7 characters before ~ is not a short name
        assert_eq!(short_name("/img/a~b.png"), None);
        assert_eq!(short_name("/~user/index.html"), None);
        assert_eq!(short_name("/docs/a~1.txt"), Some(false));
    }
}
