//! Settings from the config folder: thresholds of the behaviour checks, scan profiles and rule
//! tuning (level changes, rules turned off, noisy rules). Every file is optional; defaults apply.

use crate::rules::{Level, Rule};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    /// soft 404: one 2xx answer size for this many different paths ...
    pub softpage_paths: usize,
    /// ... in this many different top folders
    pub softpage_dirs: usize,
    /// RECON-404: distinct not-found paths for LOW / MEDIUM
    pub recon404_low: usize,
    pub recon404_med: usize,
    /// AUTH-FAIL: failed logons in total / in one hour for HIGH, per hour for MEDIUM
    pub authfail_total_high: usize,
    pub authfail_hour_high: usize,
    pub authfail_hour_med: usize,
    pub authfail_users_med: usize,
    /// HIGH-RATE: requests in one minute for LOW / MEDIUM
    pub rate_low: usize,
    pub rate_med: usize,
    /// UA-ROTATION: distinct user agents
    pub ua_rotation: usize,
    /// EXFIL-VOLUME: bytes of real 2xx answers for LOW (MEDIUM when the IP also attacked)
    pub exfil_bytes: i64,
    /// BIG-RESPONSE: one answer of this many bytes
    pub big_response: i64,
    /// LARGE-ANSWER: this many times the usual size of the path, and at least this many bytes
    pub large_factor: f64,
    pub large_min: i64,
    /// BULK-DOWNLOAD: distinct files (non-page) answered 2xx
    pub bulk_files: usize,
    /// API-HARVEST: distinct API URLs answered 2xx
    pub api_urls: usize,
    /// SEQ-ENUM: distinct numeric IDs on one route
    pub seq_ids: usize,
    /// PAGINATION-SCRAPE: distinct pages of one list
    pub pages: usize,
    /// ATTACKER-ONLY: scripts used by this many other IPs are "common"
    pub common_ips: usize,
    /// AGENTIC-PATTERN
    pub agent_attacks: usize,
    pub agent_families: usize,
    pub agent_refine: usize,
    /// SCAN-BURST: in one minute, this many distinct paths and this many 4xx answers
    pub burst_paths: usize,
    pub burst_4xx: usize,
    /// SHELL-SERIES: scripts whose names differ only by a number
    pub series_files: usize,
    /// ADAPTIVE-RETRY: paths where a failed request was fixed, and the seconds allowed for the fix
    pub retry_paths: usize,
    pub retry_secs: i64,
    /// MULTI-STAGE: not-found answers needed in the 10-minute window
    pub stage_misses: usize,
    /// JS-HARVEST: distinct .js files answered 2xx
    pub js_files: usize,
    /// MASS-SEND: successful POSTs to send/notify/mail URLs in one hour
    pub mass_send: usize,
    /// REFUSED-SWEEP: distinct paths answered 401/403/405/429 in 5 minutes
    pub refused_paths: usize,
    /// METHOD-SWEEP: distinct HTTP methods on one path within 10 seconds
    pub method_sweep: usize,
    /// XFF-ROTATION: distinct X-Forwarded-For values from one address
    pub xff_values: usize,
    /// SECRET-HUNT: distinct secret or password searches
    pub secret_searches: usize,
    /// IOC with first/last seen dates: activity this many days outside them counts one level less
    pub ioc_window_days: i64,
    /// IOC seen for this many days or more: a long-running host (rather a regular scanner), one level less
    pub ioc_long_lived_days: i64,
    /// related IPs: a user agent used by at most this many IPs is "rare"
    pub rare_ua_ips: usize,
    /// IPs to give a full report and a timeline of their own
    pub top_ips: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            softpage_paths: 20,
            softpage_dirs: 5,
            recon404_low: 20,
            recon404_med: 100,
            authfail_total_high: 100,
            authfail_hour_high: 50,
            authfail_hour_med: 10,
            authfail_users_med: 5,
            rate_low: 60,
            rate_med: 300,
            ua_rotation: 10,
            exfil_bytes: 100_000_000,
            big_response: 10_000_000,
            large_factor: 20.0,
            large_min: 1_000_000,
            bulk_files: 200,
            api_urls: 500,
            seq_ids: 50,
            pages: 50,
            common_ips: 5,
            agent_attacks: 15,
            agent_families: 3,
            agent_refine: 5,
            burst_paths: 100,
            burst_4xx: 50,
            series_files: 3,
            retry_paths: 3,
            retry_secs: 120,
            stage_misses: 10,
            js_files: 30,
            mass_send: 20,
            refused_paths: 20,
            method_sweep: 5,
            xff_values: 20,
            secret_searches: 5,
            ioc_window_days: 30,
            ioc_long_lived_days: 30,
            rare_ua_ips: 10,
            top_ips: 25,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct Profile {
    pub description: String,
    /// rulesets to use (folder names under rules/); empty = all
    pub rulesets: Vec<String>,
    /// categories to use; empty = all
    pub categories: Vec<String>,
    /// rule statuses to use; empty = all except deprecated and unsupported
    pub statuses: Vec<String>,
    /// logsource categories (webserver, proxy); empty = webserver
    pub logsources: Vec<String>,
    /// rules below this level are left out
    pub min_rule_level: Option<String>,
    /// highest CRS paranoia level (0 = no CRS)
    pub crs_paranoia: Option<u8>,
    /// only rules with an OWASP Top 10 mapping / a CVE in the CISA KEV catalog
    pub owasp_only: bool,
    pub kev_only: bool,
    /// use rules listed in noisy_rules.txt too
    pub noisy: bool,
    /// write only the essential outputs (see --brief)
    pub brief: bool,
    /// the rules only, without the behaviour checks: a fast enrichment timeline that needs
    /// little memory (see --rules-only)
    pub rules_only: bool,
}

pub struct Config {
    pub thresholds: Thresholds,
    pub profiles: Vec<(String, Profile)>,
    pub level_tuning: HashMap<String, Level>,
    pub excluded: HashSet<String>,
    pub noisy: HashSet<String>,
    pub shared_asns: HashSet<u32>,
    pub formats: Vec<(String, FormatDef)>,
}

/// A custom delimited log format (config/formats.yaml or --format).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct FormatDef {
    /// column separator: "|", ";", ",", "\t" (tab) or any string
    pub separator: String,
    /// the column names, in order (time, ip, method, url, status, bytes, user_agent ...; any other
    /// name is skipped unless listed in `important`)
    pub fields: Vec<String>,
    /// columns to keep in the timeline's Extra column (and to search with --keyword)
    pub important: Vec<String>,
    /// quote character around fields, if any
    pub quote: Option<String>,
    /// strftime format of the time column (default: ISO 8601, Apache [dd/Mon/yyyy:HH:MM:SS +zone] or epoch)
    pub time_format: Option<String>,
    /// UTC offset of times without a zone, e.g. "+01:00"
    pub utc_offset: Option<String>,
    /// more columns than `fields` may follow
    pub flexible: bool,
    /// try this format on every file, without --format
    pub auto: bool,
}

impl FormatDef {
    /// "sep=|;fields=time,ip,method,url,status;important=waf_action;time_format=%d.%m.%Y %H:%M:%S;utc_offset=+01:00"
    pub fn from_inline(spec: &str) -> Result<FormatDef, String> {
        let mut f = FormatDef::default();
        for part in spec.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                if part.trim().is_empty() {
                    continue;
                }
                return Err(format!("expected key=value, got {part:?}"));
            };
            let list = |v: &str| v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>();
            match k.trim() {
                "sep" | "separator" => f.separator = v.to_string(),
                "fields" => f.fields = list(v),
                "important" | "keep" => f.important = list(v),
                "quote" => f.quote = Some(v.to_string()),
                "time_format" => f.time_format = Some(v.to_string()),
                "utc_offset" => f.utc_offset = Some(v.to_string()),
                "flexible" => f.flexible = matches!(v.trim(), "1" | "true" | "yes"),
                x => return Err(format!("unknown key {x:?} (sep, fields, important, quote, time_format, utc_offset, flexible)")),
            }
        }
        if f.separator.is_empty() || f.fields.len() < 3 {
            return Err("give at least sep=... and fields=a,b,c".into());
        }
        Ok(f)
    }

    pub fn to_delim(&self, name: &str) -> Result<crate::parse::Delim, String> {
        let sep = match self.separator.as_str() {
            "\\t" | "tab" | "TAB" => "\t".to_string(),
            "space" => " ".to_string(),
            x => x.to_string(),
        };
        if sep.is_empty() {
            return Err(format!("format {name}: no separator"));
        }
        let mut d = crate::parse::Delim::new(name, &sep, &self.fields, &self.important, false, crate::event::FMT_DELIM);
        d.quote = self.quote.as_ref().and_then(|q| q.chars().next());
        d.time_format = self.time_format.clone();
        d.flexible = self.flexible;
        if let Some(o) = &self.utc_offset {
            let o = o.trim();
            let (sign, rest) = if let Some(r) = o.strip_prefix('-') { (-1, r) } else { (1, o.trim_start_matches('+')) };
            let (h, m) = rest.split_once(':').unwrap_or((rest, "0"));
            let (Ok(h), Ok(m)) = (h.parse::<i64>(), m.parse::<i64>()) else { return Err(format!("format {name}: bad utc_offset {o:?}")) };
            d.utc_offset = sign * (h * 3600 + m * 60);
        }
        if !d.usable() {
            return Err(format!("format {name}: the fields need a client IP, a time (or date) and a URL or request line; known names: time, date, ip, method, url, query, request, status, bytes, cs_bytes, user_agent, referer, host, xff, user, time_taken, server_ip"));
        }
        Ok(d)
    }
}

fn list_file(p: &Path) -> HashSet<String> {
    crate::util::read_text(p)
        .unwrap_or_default()
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn builtin_profiles() -> Vec<(String, Profile)> {
    let p = |d: &str, rs: &[&str], cats: &[&str], crs: u8| Profile {
        description: d.into(),
        rulesets: rs.iter().map(|s| s.to_string()).collect(),
        categories: cats.iter().map(|s| s.to_string()).collect(),
        crs_paranoia: Some(crs),
        ..Default::default()
    };
    vec![
        ("essential".into(), Profile { description: "the most important only: core rules rated MEDIUM or more, short output (summary, HIGH+ timeline, MEDIUM+ IPs, 10 IP reports)".into(), min_rule_level: Some("medium".into()), crs_paranoia: Some(0), brief: true, ..Default::default() }),
        ("core".into(), p("IRTEX, ThreatDefence and SigmaHQ web rules (recommended)", &[], &[], 0)),
        ("coreplus".into(), p("core plus OWASP CRS paranoia level 1", &[], &[], 1)),
        ("all".into(), Profile { description: "every rule, CRS paranoia level 2, proxy rules and noisy rules".into(), logsources: vec!["webserver".into(), "proxy".into()], crs_paranoia: Some(2), noisy: true, ..Default::default() }),
        ("agentic".into(), p("AI agent frameworks and what they do: agentic, exfiltration, collection, webshells, credentials", &[], &["agentic", "exfil", "collection", "webshell", "creds", "c2", "ioc"], 0)),
        ("exfil".into(), p("data exfiltration and collection, webshells", &[], &["exfil", "collection", "webshell", "ioc"], 0)),
        ("owasp".into(), Profile { description: "rules mapped to the OWASP Top 10, with CRS paranoia level 1".into(), owasp_only: true, crs_paranoia: Some(1), ..Default::default() }),
        ("kev".into(), Profile { description: "exploits for CVEs in the CISA Known Exploited Vulnerabilities catalog".into(), kev_only: true, ..Default::default() }),
        ("quick".into(), Profile { description: "fast enrichment: the core rules on every request, no behaviour checks; timeline, rule table and summary (little memory, see --rules-only)".into(), crs_paranoia: Some(0), rules_only: true, ..Default::default() }),
    ]
}

impl Config {
    pub fn load(dir: &Path) -> Config {
        let thresholds = crate::util::read_text(&dir.join("irtex.yaml"))
            .ok()
            .and_then(|t| {
                #[derive(Deserialize, Default)]
                #[serde(default)]
                struct F {
                    thresholds: Option<Thresholds>,
                }
                yaml::<F>(&t).map_err(|e| eprintln!("config/irtex.yaml: {e}; using defaults")).ok()
            })
            .and_then(|f| f.thresholds)
            .unwrap_or_default();
        let mut profiles = builtin_profiles();
        if let Ok(t) = crate::util::read_text(&dir.join("profiles.yaml")) {
            match yaml::<serde_json::Map<String, serde_json::Value>>(&t) {
                Ok(m) => {
                    for (name, v) in m {
                        let name = name.as_str();
                        match serde_json::from_value::<Profile>(v) {
                            Ok(p) => {
                                profiles.retain(|(n, _)| n != name);
                                profiles.push((name.to_string(), p));
                            }
                            Err(e) => eprintln!("config/profiles.yaml: {name}: {e}"),
                        }
                    }
                }
                Err(e) => eprintln!("config/profiles.yaml: {e}"),
            }
        }
        let mut level_tuning = HashMap::new();
        for l in list_file(&dir.join("level_tuning.txt")) {
            let mut it = l.splitn(2, |c: char| c == ',' || c.is_whitespace());
            if let (Some(id), Some(lv)) = (it.next(), it.next()) {
                if let Some(lv) = Level::parse(lv.trim()) {
                    level_tuning.insert(id.trim().to_ascii_uppercase(), lv);
                }
            }
        }
        let shared_asns = list_file(&dir.join("shared_asns.txt"))
            .iter()
            .filter_map(|l| l.split(|c: char| c == ',' || c.is_whitespace()).next())
            .filter_map(|a| a.trim_start_matches("AS").trim_start_matches("as").parse().ok())
            .collect();
        Config {
            thresholds,
            profiles,
            level_tuning,
            excluded: list_file(&dir.join("exclude_rules.txt")).into_iter().map(|s| s.to_ascii_uppercase()).collect(),
            noisy: list_file(&dir.join("noisy_rules.txt")).into_iter().map(|s| s.to_ascii_uppercase()).collect(),
            shared_asns,
            formats: crate::util::read_text(&dir.join("formats.yaml"))
                .ok()
                .and_then(|t| {
                    #[derive(Deserialize, Default)]
                    #[serde(default)]
                    struct F {
                        formats: std::collections::BTreeMap<String, FormatDef>,
                    }
                    yaml::<F>(&t).map_err(|e| eprintln!("config/formats.yaml: {e}")).ok()
                })
                .map(|f| f.formats.into_iter().collect())
                .unwrap_or_default(),
        }
    }

    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, p)| p)
    }

    fn listed(set: &HashSet<String>, r: &Rule) -> bool {
        set.contains(&r.id.to_ascii_uppercase()) || (!r.uuid.is_empty() && set.contains(&r.uuid.to_ascii_uppercase()))
    }

    /// Applies level tuning, then keeps the rules the profile and the extra choices select.
    pub fn select(&self, rules: &mut Vec<Rule>, p: &Profile, extra: &Selection) {
        for r in rules.iter_mut() {
            if let Some(l) = self.level_tuning.get(&r.id.to_ascii_uppercase()).or_else(|| self.level_tuning.get(&r.uuid.to_ascii_uppercase())) {
                r.level = *l;
            }
        }
        let min = p.min_rule_level.as_deref().and_then(Level::parse).unwrap_or(Level::Info).max(extra.min_rule_level);
        let crs = extra.crs_paranoia.or(p.crs_paranoia).unwrap_or(2);
        let rulesets: Vec<String> = if extra.rulesets.is_empty() { p.rulesets.clone() } else { extra.rulesets.clone() };
        let logs: Vec<String> = if p.logsources.is_empty() { vec!["webserver".into()] } else { p.logsources.clone() };
        let noisy = p.noisy || extra.noisy;
        rules.retain(|r| {
            if Self::listed(&self.excluded, r) || (!noisy && Self::listed(&self.noisy, r)) {
                return false;
            }
            if !extra.only_ids.is_empty() {
                return extra.only_ids.iter().any(|i| i.eq_ignore_ascii_case(&r.id) || i.eq_ignore_ascii_case(&r.uuid));
            }
            if !rulesets.is_empty() && !rulesets.iter().any(|s| s.eq_ignore_ascii_case(&r.ruleset)) {
                return false;
            }
            if !p.categories.is_empty() && !p.categories.iter().any(|c| c == &r.category) {
                return false;
            }
            let st = r.status.to_ascii_lowercase();
            if p.statuses.is_empty() {
                if st == "deprecated" || st == "unsupported" {
                    return false;
                }
            } else if !p.statuses.iter().any(|s| s.eq_ignore_ascii_case(&st)) {
                return false;
            }
            if !logs.iter().any(|l| l.eq_ignore_ascii_case(&r.logsource)) {
                return false;
            }
            if r.level < min {
                return false;
            }
            if r.ruleset == "crs" {
                let pl = if r.path.contains("pl2") { 2 } else { 1 };
                if pl > crs {
                    return false;
                }
            }
            if p.owasp_only && r.owasp.is_empty() {
                return false;
            }
            if p.kev_only && r.kev.is_none() {
                return false;
            }
            true
        });
    }
}

/// Choices made on the command line or in the wizard, on top of a profile.
#[derive(Default, Clone)]
pub struct Selection {
    pub rulesets: Vec<String>,
    pub min_rule_level: Level,
    pub crs_paranoia: Option<u8>,
    pub noisy: bool,
    pub only_ids: Vec<String>,
}

impl Default for Level {
    fn default() -> Self {
        Level::Info
    }
}

/// One YAML document as `T`; a file with nothing but comments gives `T::default()`. The error is
/// its first line, with control characters escaped.
fn yaml<T: serde::de::DeserializeOwned + Default>(t: &str) -> Result<T, String> {
    if t.lines().all(|l| l.trim().is_empty() || l.trim_start().starts_with('#')) {
        return Ok(T::default());
    }
    serde_saphyr::from_str::<T>(t).map_err(|e| crate::util::printable(e.to_string().lines().next().unwrap_or_default()))
}
