//! IRTEX: incident response tool for web access logs, made for AI agent attacks (ARTEX and others).
//!
//!   1. read every log (any of the supported formats, compressed or not) in parallel
//!   2. run the rules (Sigma format: IRTEX, ThreatDefence, SigmaHQ, OWASP CRS, KEV) once per
//!      distinct value, then per request; severity follows how the server answered
//!   3. take out soft 404s, run behaviour checks per IP, match IOCs and ASNs, score and rank IPs
//!   4. write a timeline CSV, IP and rule tables, stacking lists, a summary and a report
//!      and timeline for each top IP

#![allow(dead_code)] // rule metadata (author, references, ...) is kept for listings and future outputs

mod analyze;
mod audit;
mod config;
mod engine;
mod hunt;
mod event;
mod input;
mod intel;
mod load;
mod matcher;
mod net;
mod parse;
mod report;
mod rules;
mod util;
mod validate;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Parser)]
#[command(name = "irtex", version = concat!(env!("CARGO_PKG_VERSION"), " (build ", env!("IRTEX_BUILD"), ")"), about = "IRTEX: incident response tool for web access logs (AI agent attacks, exfiltration, OWASP, KEV)", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Analyse log files or folders
    Scan(ScanArgs),
    /// List the rules a profile selects
    ListRules {
        #[arg(short, long, default_value = "core")]
        profile: String,
        #[arg(short, long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        /// also show the rules that failed to load and why
        #[arg(long)]
        warnings: bool,
    },
    /// Check the rules and log parsers: write a request that triggers every rule in five log
    /// formats plus samples of every supported format, read them back and report what works
    Validate {
        /// where to write the sample logs and validation.csv
        #[arg(short, long, default_value = "irtex_validation")]
        out: PathBuf,
        #[arg(short, long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        /// only rules whose ID contains this text
        #[arg(long)]
        rule: Option<String>,
    },
    /// List the scan profiles
    ListProfiles {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(clap::Args, Clone)]
struct ScanArgs {
    /// Log files or folders (searched recursively; .gz .bz2 .xz .zst .zip are read too)
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Output folder (default: irtex-YYYYMMDD-HHMMSS)
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Rules folder (default: rules/ next to the binary, then ./rules)
    #[arg(short, long)]
    rules: Option<PathBuf>,
    /// Config folder (default: config/ next to the rules folder)
    #[arg(long)]
    config: Option<PathBuf>,
    /// IOC folder (default: iocs/ next to the rules folder)
    #[arg(long)]
    iocs: Option<PathBuf>,
    /// Scan profile: essential, core, coreplus, all, agentic, exfil, owasp, kev, or one from config/profiles.yaml
    #[arg(short, long)]
    profile: Option<String>,
    /// Do not ask (no wizard); use the profile or `core`
    #[arg(short = 'w', long)]
    no_wizard: bool,
    /// Only these rulesets (folder names under rules/), comma separated
    #[arg(long, value_delimiter = ',')]
    rulesets: Vec<String>,
    /// Only these rule IDs, comma separated
    #[arg(long, value_delimiter = ',')]
    rule_ids: Vec<String>,
    /// Leave out rules below this level
    #[arg(long, default_value = "informational")]
    min_rule_level: String,
    /// Highest OWASP CRS paranoia level to use (0 = none)
    #[arg(long)]
    crs_paranoia: Option<u8>,
    /// Use the rules in config/noisy_rules.txt too
    #[arg(long)]
    noisy: bool,
    /// Lowest request level in timeline.csv [default: low; high with --brief]
    #[arg(short, long)]
    min_level: Option<String>,
    /// Only the essential outputs: summary, timeline (HIGH and above), IP table (MEDIUM and above),
    /// affected endpoints, activity, 10 IP reports, audit log. Also set by the `essential` profile
    #[arg(long)]
    brief: bool,
    /// Only requests at or after this time, UTC: 2026-12-01, "2026-12-01 10:00", 2026-12-01T10:00:00Z
    #[arg(long)]
    from: Option<String>,
    /// Only requests at or before this time, UTC (a bare date means the end of that day)
    #[arg(long)]
    to: Option<String>,
    /// Focus on these IPs or networks (comma separated, CIDR allowed): all their requests go to the
    /// timeline, each gets a report, and the tables list only them
    #[arg(long, value_delimiter = ',')]
    ip: Vec<String>,
    /// File with IPs or networks to focus on, one per line
    #[arg(long)]
    ip_file: Option<PathBuf>,
    /// Flag requests that contain these words (URL, user agent, referrer, user, host, extra fields;
    /// case-insensitive), comma separated
    #[arg(long, value_delimiter = ',')]
    keyword: Vec<String>,
    /// File with keywords, one per line
    #[arg(long)]
    keyword_file: Option<PathBuf>,
    /// Level of a keyword match
    #[arg(long, default_value = "high")]
    keyword_level: String,
    /// Custom log format: a name from config/formats.yaml, or inline
    /// "sep=|;fields=time,ip,method,url,status,bytes,user_agent;important=waf_action" (repeatable)
    #[arg(long)]
    format: Vec<String>,
    /// Do not compute the SHA-256 of the log files for the audit log (faster on very large cases)
    #[arg(long)]
    no_hash: bool,
    /// Also write the results as JSON (newline-delimited, Elastic Common Schema field names) in
    /// json/: events, IPs, rules, affected endpoints, activity, clusters, responses, scan metadata.
    /// For SIEM ingestion (Elastic, Splunk, OpenSearch), notebooks and custom interfaces
    #[arg(long)]
    json: bool,
    /// Every request in timeline.csv, not only flagged ones
    #[arg(long)]
    full_timeline: bool,
    /// Every IP in ip_summary.csv, not only flagged ones
    #[arg(long)]
    all_ips: bool,
    /// How many of the worst IPs get a report and a timeline of their own
    #[arg(short, long)]
    top: Option<usize>,
    /// Client IP: c-ip (the connecting address), xff-first or xff-last (X-Forwarded-For, behind a proxy)
    #[arg(long, default_value = "c-ip")]
    client: String,
    /// Extra file name patterns to read (e.g. '*.txt'), comma separated
    #[arg(long, value_delimiter = ',')]
    glob: Vec<String>,
    /// Extra IOC files (CSV, JSON, or one IP/network per line), e.g. a saved offensive.agency answer
    #[arg(long)]
    ioc_file: Vec<PathBuf>,
    /// Send the client IPs to offensive.agency (www.offensive.agency/api/v1/lookup) and use the
    /// answer as IOCs. This sends IPs from the logs to an outside service: off by default.
    #[arg(long)]
    lookup_offensive_agency: bool,
    /// Write the public client IPs (10,000 per file) for a lookup you run yourself, e.g.
    /// curl -s https://www.offensive.agency/api/v1/lookup --data-binary @ips.txt > answer.json
    /// then scan again with --ioc-file answer.json
    #[arg(long)]
    export_ips: Option<PathBuf>,
    /// Worker threads (default: all cores)
    #[arg(long)]
    threads: Option<usize>,
    /// Less output
    #[arg(short, long)]
    quiet: bool,
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

/// The IRTEX folder: the one holding rules/ (next to the binary, its parents, or the current folder).
fn home(rules: &Option<PathBuf>) -> PathBuf {
    if let Some(r) = rules {
        return r.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    }
    let mut c: Vec<PathBuf> = vec![];
    if let Some(d) = exe_dir() {
        c.push(d.clone());
        let mut p = d.as_path();
        for _ in 0..3 {
            if let Some(x) = p.parent() {
                c.push(x.to_path_buf());
                p = x;
            }
        }
    }
    c.push(PathBuf::from("."));
    c.into_iter().find(|d| d.join("rules").is_dir()).unwrap_or_else(|| PathBuf::from("."))
}

fn load_rule_set(rules_dir: &Path, home: &Path) -> (rules::RuleSet, std::collections::HashMap<String, rules::KevInfo>) {
    let kev = rules::load_kev(&home.join("kev").join("known_exploited_vulnerabilities.json"));
    let set = rules::load_rules(rules_dir, &kev);
    (set, kev)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Scan(a) => scan(a),
        Cmd::ListRules { profile, rules: rd, config: cd, warnings } => {
            let h = home(&rd);
            let rdir = rd.unwrap_or_else(|| h.join("rules"));
            let cfg = config::Config::load(&cd.unwrap_or_else(|| h.join("config")));
            let (mut set, _) = load_rule_set(&rdir, &h);
            let p = cfg.profile(&profile).cloned().with_context(|| format!("unknown profile {profile}"))?;
            cfg.select(&mut set.rules, &p, &config::Selection::default());
            println!("{:<8} {:<14} {:<11} {:<28} title", "level", "ruleset", "category", "id");
            for r in &set.rules {
                println!("{:<8} {:<14} {:<11} {:<28} {}", r.level.short(), r.ruleset, r.category, r.id, r.title);
            }
            println!("{} rules", set.rules.len());
            if warnings {
                for w in &set.warnings {
                    println!("skipped: {w}");
                }
            }
            Ok(())
        }
        Cmd::Validate { out, rules: rd, config: cd, rule } => validate_cmd(out, rd, cd, rule),
        Cmd::ListProfiles { config: cd } => {
            let h = home(&None);
            let cfg = config::Config::load(&cd.unwrap_or_else(|| h.join("config")));
            for (n, p) in &cfg.profiles {
                println!("{n:<10} {}", p.description);
            }
            Ok(())
        }
    }
}

struct Choice {
    profile: String,
    sel: config::Selection,
    min_level: Option<rules::Level>,
    top: Option<usize>,
    lookup: bool,
    full: bool,
    brief: Option<bool>,
    json: bool,
    from: Option<String>,
    to: Option<String>,
    ips: Vec<String>,
    keywords: Vec<String>,
}

fn wizard(cfg: &config::Config, set: &rules::RuleSet, a: &ScanArgs) -> Result<Choice> {
    use dialoguer::{theme::ColorfulTheme, Confirm, Input, MultiSelect, Select};
    let t = ColorfulTheme::default();
    eprintln!("IRTEX scan wizard (skip it with -w and pick a profile with -p)\n");
    let items: Vec<String> = cfg
        .profiles
        .iter()
        .map(|(n, p)| {
            let mut rs = set.rules.clone();
            cfg.select(&mut rs, p, &config::Selection::default());
            format!("{n:<10} {:>5} rules  {}", rs.len(), p.description)
        })
        .collect();
    let def = cfg.profiles.iter().position(|(n, _)| n == "core").unwrap_or(0);
    let pi = Select::with_theme(&t).with_prompt("Which rules?").items(&items).default(def).interact()?;
    let profile = cfg.profiles[pi].0.clone();
    let mut sel = config::Selection::default();
    let mut names: Vec<String> = set.rules.iter().map(|r| r.ruleset.clone()).collect();
    names.sort();
    names.dedup();
    if Confirm::with_theme(&t).with_prompt("Choose rulesets one by one?").default(false).interact()? {
        let counts: Vec<String> = names.iter().map(|n| format!("{n} ({} rules)", set.rules.iter().filter(|r| &r.ruleset == n).count())).collect();
        let picked = MultiSelect::with_theme(&t).with_prompt("Rulesets (space to toggle)").items(&counts).defaults(&vec![true; names.len()]).interact()?;
        sel.rulesets = picked.into_iter().map(|i| names[i].clone()).collect();
    }
    let pbrief = cfg.profile(&profile).map(|p| p.brief).unwrap_or(false);
    let brief = Confirm::with_theme(&t).with_prompt("Short output with only the essentials (summary, HIGH+ timeline, MEDIUM+ IPs)?").default(pbrief || a.brief).interact()?;
    let lv = ["informational", "low", "medium", "high", "critical"];
    let li = Select::with_theme(&t).with_prompt("Lowest level in timeline.csv").items(&lv).default(if brief { 3 } else { 1 }).interact()?;
    let top: usize = Input::with_theme(&t).with_prompt("Reports for how many of the worst IPs").default(a.top.unwrap_or(if brief { 10 } else { cfg.thresholds.top_ips })).interact_text()?;
    let full = !brief && Confirm::with_theme(&t).with_prompt("Every request in timeline.csv (not only flagged ones)?").default(false).interact()?;
    let ask = |q: &str, def: &str| -> Result<String> { Ok(Input::<String>::with_theme(&t).with_prompt(q).default(def.to_string()).allow_empty(true).show_default(!def.is_empty()).interact_text()?) };
    let from = ask("Only from (UTC, e.g. 2026-12-01 or \"2026-12-01 10:00\"; empty = from the start)", a.from.as_deref().unwrap_or(""))?;
    let to = ask("Only until (UTC; empty = to the end)", a.to.as_deref().unwrap_or(""))?;
    let ips = ask("Focus on IPs or networks (comma separated; empty = every IP)", &a.ip.join(","))?;
    let kws = ask("Keywords to flag (comma separated; empty = none)", &a.keyword.join(","))?;
    let json = Confirm::with_theme(&t).with_prompt("Also write JSON (json/*.ndjson) for a SIEM, Elastic or a notebook?").default(a.json).interact()?;
    let lookup = Confirm::with_theme(&t)
        .with_prompt("Check the client IPs against offensive.agency? (sends the IPs from these logs to www.offensive.agency)")
        .default(false)
        .interact()?;
    let some = |x: String| if x.trim().is_empty() { None } else { Some(x.trim().to_string()) };
    let list = |x: &str| x.split(',').map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect::<Vec<_>>();
    Ok(Choice { profile, sel, min_level: rules::Level::parse(lv[li]), top: Some(top), lookup, full, brief: Some(brief), json, from: some(from), to: some(to), ips: list(&ips), keywords: list(&kws) })
}

fn scan(a: ScanArgs) -> Result<()> {
    let t0 = Instant::now();
    let started = chrono::Utc::now().timestamp();
    let h = home(&a.rules);
    let rules_dir = a.rules.clone().unwrap_or_else(|| h.join("rules"));
    let cfg_dir = a.config.clone().unwrap_or_else(|| h.join("config"));
    let ioc_dir = a.iocs.clone().unwrap_or_else(|| h.join("iocs"));
    if !rules_dir.is_dir() {
        bail!("no rules folder at {} (use -r, or run tools/irtex_update.py)", rules_dir.display());
    }
    if let Some(n) = a.threads {
        rayon::ThreadPoolBuilder::new().num_threads(n).build_global().ok();
    }
    let threads = a.threads.unwrap_or_else(num_cpus::get).max(1);
    let say = |m: &str| {
        if !a.quiet {
            eprintln!("[{:>6.1}s] {m}", t0.elapsed().as_secs_f64());
        }
    };
    let cfg = config::Config::load(&cfg_dir);
    let (mut set, kev) = load_rule_set(&rules_dir, &h);
    let (kev_n, skipped_rules) = (kev.len(), set.skipped);
    let list_dir = |d: &Path, ext: &[&str]| -> Vec<PathBuf> {
        walkdir::WalkDir::new(d).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()).map(|e| e.path().to_path_buf()).filter(|p| ext.iter().any(|x| p.extension().map(|e| e.eq_ignore_ascii_case(x)).unwrap_or(false))).collect()
    };
    let rule_files = list_dir(&rules_dir, &["yml", "yaml"]);
    let cfg_files = list_dir(&cfg_dir, &["yml", "yaml", "txt"]);
    say(&format!("{} rules loaded from {} ({} skipped), KEV catalog {} CVEs", set.rules.len(), rules_dir.display(), set.skipped, kev.len()));

    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let choice = if !a.no_wizard && a.profile.is_none() && interactive {
        wizard(&cfg, &set, &a)?
    } else {
        Choice {
            profile: a.profile.clone().unwrap_or_else(|| "core".into()),
            sel: config::Selection::default(),
            min_level: match &a.min_level {
                Some(m) => Some(rules::Level::parse(m).context("bad --min-level")?),
                None => None,
            },
            top: a.top,
            lookup: a.lookup_offensive_agency,
            full: a.full_timeline,
            brief: if a.brief { Some(true) } else { None },
            json: a.json,
            from: a.from.clone(),
            to: a.to.clone(),
            ips: a.ip.clone(),
            keywords: a.keyword.clone(),
        }
    };
    let mut sel = choice.sel.clone();
    if !a.rulesets.is_empty() {
        sel.rulesets = a.rulesets.clone();
    }
    sel.only_ids = a.rule_ids.clone();
    sel.min_rule_level = rules::Level::parse(&a.min_rule_level).context("bad --min-rule-level")?;
    sel.crs_paranoia = a.crs_paranoia;
    sel.noisy = a.noisy;
    let prof = cfg.profile(&choice.profile).cloned().with_context(|| format!("unknown profile {} (see irtex list-profiles)", choice.profile))?;
    // what to keep and what to write
    let brief = choice.brief.unwrap_or(prof.brief);
    let min_level = choice.min_level.unwrap_or(if brief { rules::Level::High } else { rules::Level::Low });
    let ntop = choice.top.unwrap_or(if brief { 10 } else { cfg.thresholds.top_ips });
    let from = choice.from.as_deref().map(|t| hunt::parse_time(t, false)).transpose()?;
    let to = choice.to.as_deref().map(|t| hunt::parse_time(t, true)).transpose()?;
    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            bail!("--from is after --to");
        }
    }
    let focus_nets = hunt::parse_ips(&choice.ips, a.ip_file.as_deref())?;
    let kw_words = hunt::parse_keywords(&choice.keywords, a.keyword_file.as_deref())?;
    let kw_level = rules::Level::parse(&a.keyword_level).context("bad --keyword-level")?;
    let mut custom: Vec<parse::Delim> = Vec::new();
    for f in &a.format {
        let (name, def) = if f.contains('=') {
            ("inline".to_string(), config::FormatDef::from_inline(f).map_err(|e| anyhow::anyhow!("--format: {e}"))?)
        } else {
            let d = cfg.formats.iter().find(|(n, _)| n.eq_ignore_ascii_case(f)).map(|(_, d)| d.clone()).with_context(|| format!("unknown format {f} (config/formats.yaml has: {})", cfg.formats.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")))?;
            (f.clone(), d)
        };
        custom.push(def.to_delim(&name).map_err(|e| anyhow::anyhow!(e))?);
    }
    let autos: Vec<(String, config::FormatDef)> = cfg.formats.iter().filter(|(n, d)| d.auto && !custom.iter().any(|c| &c.name == n)).cloned().collect();
    for (n, d) in autos {
        custom.push(d.to_delim(&n).map_err(|e| anyhow::anyhow!(e))?);
    }
    cfg.select(&mut set.rules, &prof, &sel);
    // the atoms of rules that were left out stay in the table; they are simply never true
    let n_detect = set.rules.len();
    let mut by_rs: std::collections::BTreeMap<String, usize> = Default::default();
    for r in &set.rules {
        *by_rs.entry(r.ruleset.clone()).or_default() += 1;
    }
    say(&format!("profile {}: {} rules ({})", choice.profile, n_detect, by_rs.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ")));
    set.rules.extend(analyze::behavior_rules());
    let beh_base = n_detect as u32;
    let engine = engine::Engine::new(set);
    for b in engine.regex_bad.iter().take(5) {
        eprintln!("warning: {b}");
    }
    say(&format!("engine ready: {} atoms", engine.n_atoms()));

    // logs
    let (files, skipped_files) = input::find_files_all(&a.paths, &a.glob);
    if files.is_empty() {
        bail!("no log files found under {}", a.paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "));
    }
    let client = match a.client.to_ascii_lowercase().as_str() {
        "c-ip" | "cip" | "ip" => parse::ClientField::CIp,
        "xff-first" | "xff" => parse::ClientField::XffFirst,
        "xff-last" => parse::ClientField::XffLast,
        x => bail!("unknown --client {x}"),
    };
    let strings = event::Strings::new();
    say(&format!("reading {} files{}", files.len(), if custom.is_empty() { String::new() } else { format!(" (custom formats: {})", custom.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ")) }));
    let opts = load::Opts { client, from: from.unwrap_or(i64::MIN), to: to.unwrap_or(i64::MAX), custom: std::sync::Arc::new(custom.clone()) };
    let loaded = load::load(files.clone(), &strings, &opts, threads, !a.quiet);
    let events = loaded.events;
    let outside: u64 = loaded.files.iter().map(|f| f.outside).sum();
    if events.is_empty() {
        if outside > 0 {
            bail!("all {outside} requests are outside the time window --from/--to");
        }
        let errs: Vec<String> = loaded.files.iter().flat_map(|f| f.error.iter().chain(f.notes.iter()).map(move |e| format!("\n  {}: {e}", f.path.display()))).take(10).collect();
        bail!("no request could be read from these files (formats: {}){}", event::FORMAT_NAMES.join(", "), errs.concat());
    }
    if outside > 0 {
        say(&format!("{outside} requests outside the time window left out"));
    }
    let secs = t0.elapsed().as_secs_f64();
    say(&format!("{} requests from {} ({:.0} MB read)", events.len(), util::plural(loaded.files.len(), "file"), loaded.bytes_read as f64 / 1e6));

    let hits = engine.detect(&events, &strings);
    say(&format!("rules done: {} rule hits", hits.data.len()));

    let kw = hunt::keyword_marks(&events, &strings, &kw_words);
    if !kw_words.is_empty() {
        say(&format!("keywords: {} requests contain one of {}", kw.iter().filter(|k| **k != hunt::NO_KW).count(), util::plural(kw_words.len(), "keyword")));
    }
    let ctx = analyze::Ctx { events: &events, strings: &strings, rules: &engine.rules, hits: &hits, th: &cfg.thresholds, beh_base, kw: &kw, kw_words: &kw_words, kw_level };
    let mut an = analyze::analyze(&ctx);
    say(&format!("analysis done: {} IPs, {} soft 404 page sizes", an.ips.len(), an.softpages.len()));

    // threat intel
    let mut iocs = intel::IocDb::default();
    iocs.load_dir(&ioc_dir);
    for f in &a.ioc_file {
        let n = iocs.load_file(f, None);
        say(&format!("{n} IOCs from {}", f.display()));
    }
    let out = a.output.clone().unwrap_or_else(|| PathBuf::from(format!("irtex-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"))));
    std::fs::create_dir_all(&out).with_context(|| format!("create {}", out.display()))?;
    let public_ips: Vec<String> = {
        let mut v: Vec<(i8, String)> = an.ips.iter().filter(|x| x.addr.map(|ad| !net::is_private(ad)).unwrap_or(false)).map(|x| {
            // IPs are scored later (after the IOCs): rank by what they did so far
            let pre = x.rules.iter().map(|r| r.max).chain(x.findings.iter().map(|f| f.level as i8)).max().unwrap_or(-1);
            (pre, strings.get(x.ip.unwrap()).to_string())
        }).collect();
        v.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        v.into_iter().map(|x| x.1).collect()
    };
    if let Some(p) = &a.export_ips {
        let fs = intel::export_ips(&public_ips, p)?;
        eprintln!("{} public IPs written to {} (worst first). To check them yourself:", public_ips.len(), fs.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join(", "));
        for (k, f) in fs.iter().enumerate() {
            let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
            eprintln!("  {curl} -s https://www.offensive.agency/api/v1/lookup --data-binary \"@{}\" -o offensive_agency_{}.json", f.display(), k + 1);
        }
        eprintln!("then scan again with --ioc-file offensive_agency_1.json (one --ioc-file per answer)");
    }
    if choice.lookup {
        eprintln!("sending {} public client IPs to www.offensive.agency (opt-in lookup)", public_ips.len());
        match intel::offensive_agency_lookup(&public_ips, &out.join("intel"), &mut iocs) {
            Ok(n) => say(&format!("offensive.agency: {n} IPs/networks run an agent")),
            Err(e) => eprintln!("warning: offensive.agency lookup failed: {e}; continuing without it"),
        }
    }
    let asn = intel::AsnDb::load(&ioc_dir.join("asn"));
    let shared: ahash::AHashSet<u32> = cfg.shared_asns.iter().copied().collect();
    if !asn.is_empty() {
        for x in an.ips.iter_mut() {
            if let Some(ad) = x.addr {
                x.asn = asn.lookup(ad).map(|(n, o)| (n, o.to_string()));
            }
        }
    }
    iocs.index_asns(&asn, &shared);
    let mut matched = 0;
    for i in 0..an.ips.len() {
        let x = &an.ips[i];
        let Some(ad) = x.addr else { continue };
        let flagged = x.attacked || x.rules.iter().any(|r| r.max >= 2) || x.findings.iter().any(|f| f.level >= rules::Level::Medium);
        if let Some(m) = iocs.check(ad, x.asn.as_ref().map(|a| a.0), x.first, x.last, flagged, &shared, cfg.thresholds.ioc_window_days, cfg.thresholds.ioc_long_lived_days) {
            let d = iocs.detail(&m, 160);
            let txt = if d.is_empty() { m.short.clone() } else { format!("{}: {d}", m.short) };
            an.set_ioc(i, m, txt, beh_base);
            matched += 1;
        }
    }
    say(&format!("threat intel: {} IOCs, {} IPs matched{}", iocs.len(), matched, if asn.is_empty() { " (no ASN data: run tools/irtex_update.py asn)" } else { "" }));
    an.score_ips(&engine.rules);
    let nclusters = an.cluster(&cfg.thresholds);
    let ranked = an.ranked();

    // outputs
    // --ip: the IPs asked for, and those of them that are not in the logs at all
    let focus: Option<Vec<bool>> = if focus_nets.is_empty() { None } else { Some(an.ips.iter().map(|x| x.addr.map(|ad| focus_nets.iter().any(|n| n.contains(ad))).unwrap_or(false)).collect()) };
    let o = report::Out { events: &events, strings: &strings, rules: &engine.rules, hits: &hits, a: &an, iocs: &iocs, files: &loaded.files.iter().map(|f| f.path.clone()).collect::<Vec<_>>(), dir: out.clone(), beh_base, min_level, focus: focus.as_deref(), brief, json: choice.json };
    let nt = o.timeline(choice.full)?;
    let nip = o.ip_table(&ranked, a.all_ips)?;
    let st = o.rule_stats()?;
    let resp = o.response_stats()?;
    o.default_pages()?;
    if !brief {
        o.stacking()?;
    }
    let clusters = o.clusters()?;
    let affected = o.affected()?;
    let activity = o.activity()?;
    let facts = audit::facts(&files, a.no_hash);
    audit::write_files_csv(&out, &loaded.files, &facts)?;
    let window = match (from, to) {
        (None, None) => String::new(),
        (f, t) => format!("{} -> {} UTC", f.map(util::fmt_ts).unwrap_or_else(|| "start".into()), t.map(util::fmt_ts).unwrap_or_else(|| "end".into())),
    };
    let mut head = String::new();
    {
        use std::fmt::Write;
        let _ = writeln!(head, "Generated  {} UTC by IRTEX {}", chrono::Utc::now().format("%Y-%m-%d %H:%M:%S"), env!("CARGO_PKG_VERSION"));
        let _ = writeln!(head, "Logs       {}", a.paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "));
        let mut fm = [0u64; event::NFMT];
        let (mut lines, mut parsed) = (0u64, 0u64);
        for f in &loaded.files {
            for k in 0..event::NFMT {
                fm[k] += f.formats[k];
            }
            lines += f.lines;
            parsed += f.parsed;
        }
        let _ = writeln!(head, "Formats    {}", (0..event::NFMT).filter(|k| fm[*k] > 0).map(|k| format!("{} {}", event::FORMAT_NAMES[k], fm[k])).collect::<Vec<_>>().join("; "));
        let _ = writeln!(head, "Files      {} ({} lines, {} read as requests, {} not readable; audit.log and files.csv list them)", loaded.files.len(), lines, parsed, lines.saturating_sub(parsed));
        let joined: u64 = loaded.files.iter().map(|f| f.joined).sum();
        if joined > 0 {
            let _ = writeln!(head, "           {joined} requests spanned several log lines (line breaks in the URL) and were read whole");
        }
        for f in loaded.files.iter().filter(|f| f.error.is_some()).take(10) {
            let _ = writeln!(head, "           error: {}: {}", f.path.display(), f.error.as_deref().unwrap_or(""));
        }
        for (f, n) in loaded.files.iter().flat_map(|f| f.notes.iter().map(move |n| (f, n))).take(10) {
            let _ = writeln!(head, "           note: {}: {n}", f.path.display());
        }
        if !window.is_empty() {
            let _ = writeln!(head, "Window     {window}: {} requests kept, {} outside left out", events.len(), outside);
        }
        if !focus_nets.is_empty() {
            let _ = writeln!(head, "Focus      {} (only these IPs in the tables and timeline)", focus_nets.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", "));
        }
        if !kw_words.is_empty() {
            let _ = writeln!(head, "Keywords   {} ({}; rule KEYWORD)", kw_words.join(", "), kw_level.upper());
        }
        let _ = writeln!(head, "Client IP  {} (all times UTC)", a.client);
        let _ = writeln!(head, "Rules      profile {}: {} detection rules ({}) + {} behaviour checks{}", choice.profile, n_detect, by_rs.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", "), analyze::BEHAVIORS.len(), if brief { "; brief output" } else { "" });
        let _ = writeln!(head, "Intel      {} IOC entries ({}){}", iocs.len(), iocs.files.iter().map(|(p, n)| format!("{} {n}", p.file_name().unwrap_or_default().to_string_lossy())).collect::<Vec<_>>().join(", "), if choice.lookup { "; offensive.agency lookup on" } else { "" });
    }
    let top: Vec<usize> = match &focus {
        Some(f) => ranked.iter().copied().filter(|i| f[*i]).take(500).collect(),
        None => ranked.iter().copied().filter(|i| an.ips[*i].level >= rules::Level::Medium as i8 || an.ips[*i].ioc.as_ref().map(|m| m.level >= rules::Level::High).unwrap_or(false)).take(ntop).collect(),
    };
    let dirs: Vec<(usize, PathBuf)> = {
        use rayon::prelude::*;
        top.par_iter().enumerate().map(|(r, i)| o.ip_report(r, *i, &head).map(|d| (*i, d))).collect::<Result<Vec<_>>>()?
    };
    // summary sections: watched IPs, affected endpoints, activity, key events
    let mut sections: Vec<(String, String)> = Vec::new();
    {
        use std::fmt::Write;
        if let Some(f) = &focus {
            let mut t = String::new();
            for n in &focus_nets {
                let hits: Vec<usize> = ranked.iter().copied().filter(|i| f[*i] && an.ips[*i].addr.map(|ad| n.contains(ad)).unwrap_or(false)).collect();
                if hits.is_empty() {
                    let _ = writeln!(t, "  {:<22} not seen in these logs{}", n.to_string(), if window.is_empty() { "" } else { " (in this time window)" });
                }
                for i in hits.iter().take(50) {
                    let x = &an.ips[*i];
                    let _ = writeln!(t, "  {:<22} {:<8} {} requests, {} -> {}{}", strings.get(x.ip.unwrap()), rules::Level::from_u8(x.level.max(0) as u8).upper(), x.n, util::fmt_ts(x.first), util::fmt_ts(x.last), {
                        let mut ids: Vec<(i8, &str)> = x.findings.iter().map(|f| (f.level as i8, engine.rules[f.rule as usize].id.as_str())).collect();
                        ids.extend(x.rules.iter().filter(|r| r.max >= 2).map(|r| (r.max, engine.rules[r.rule as usize].id.as_str())));
                        ids.sort_by(|a, b| b.0.cmp(&a.0));
                        ids.dedup_by(|a, b| a.1 == b.1);
                        if ids.is_empty() { String::new() } else { format!("; {}", ids.iter().take(5).map(|x| x.1).collect::<Vec<_>>().join(", ")) }
                    });
                }
            }
            sections.push(("WATCHED IPS (--ip)".into(), t));
        }
        let mut t = String::new();
        let hosts: Vec<&report::Affected> = affected.iter().filter(|x| x.path.is_none()).collect();
        let eps: Vec<&report::Affected> = affected.iter().filter(|x| x.path.is_some()).collect();
        if affected.is_empty() {
            t += "  No request rated MEDIUM or more.\n";
        } else {
            let lv = |l: i8| rules::Level::from_u8(l.max(0) as u8).upper();
            let _ = writeln!(t, "  Domains ({}):", hosts.len());
            for x in hosts.iter().take(10) {
                let h = strings.get(x.host);
                let _ = writeln!(t, "    {:<40} {:<8} {} alerts, {} answered 2xx, {} IPs", if h == "-" { "(no host in the log)" } else { h }, lv(x.max), x.alerts, x.succeeded, x.ips.len());
            }
            let _ = writeln!(t, "  Endpoints ({}; worst first, full list in affected.csv):", eps.len());
            for x in eps.iter().take(15) {
                let p = an.paths[x.path.unwrap() as usize].path.as_str();
                let p = if p.chars().count() > 60 { format!("{}...", p.chars().take(57).collect::<String>()) } else { p.to_string() };
                let h = strings.get(x.host);
                let _ = writeln!(t, "    {:<62} {:<8} {} alerts, {} answered 2xx, {} IPs", if h == "-" { p } else { format!("{h}{p}") }, lv(x.max), x.alerts, x.succeeded, x.ips.len());
            }
        }
        sections.push(("AFFECTED DOMAINS AND ENDPOINTS (MEDIUM and above)".into(), t));
        let mut t = String::new();
        let hot: Vec<&report::Activity> = activity.iter().filter(|x| x.medium + x.high + x.critical > 0).collect();
        if hot.is_empty() {
            t += "  No hour with requests rated MEDIUM or more.\n";
        } else {
            let first = hot.first().unwrap().hour;
            let last = hot.last().unwrap().hour;
            let _ = writeln!(t, "  Attack activity from {} to {} UTC, {} of {} hours with MEDIUM+ requests (activity.csv per hour).", util::fmt_hour(first), util::fmt_hour(last), hot.len(), activity.len());
            // per hour when it fits on a page, per day otherwise
            let per_day = hot.len() > 48;
            let mut rows: Vec<(i64, u64, u64, u32)> = Vec::new(); // start, medium+, high+, IPs (max)
            for x in &hot {
                let k = if per_day { x.hour.div_euclid(86400) * 86400 } else { x.hour };
                match rows.last_mut() {
                    Some(r) if r.0 == k => {
                        r.1 += x.medium + x.high + x.critical;
                        r.2 += x.high + x.critical;
                        r.3 = r.3.max(x.ips);
                    }
                    _ => rows.push((k, x.medium + x.high + x.critical, x.high + x.critical, x.ips)),
                }
            }
            let max = rows.iter().map(|r| r.1).max().unwrap_or(1).max(1);
            for r in rows.iter().take(60) {
                let bar = "#".repeat(((r.1 as f64 / max as f64) * 40.0).ceil() as usize);
                let _ = writeln!(t, "    {}  {:<40} {:>6} MEDIUM+ ({} HIGH+), {} attacking IPs", if per_day { util::fmt_day(r.0) } else { util::fmt_hour(r.0) }, bar, r.1, r.2, r.3);
            }
        }
        sections.push(("ACTIVITY OVER TIME".into(), t));
        let worst: Vec<usize> = top.iter().copied().filter(|i| an.ips[*i].level >= rules::Level::High as i8 || focus.is_some()).take(10).collect();
        let ke = o.key_events(&worst, 60);
        let mut t = String::new();
        if ke.is_empty() {
            t += "  No IP rated HIGH or more.\n";
        }
        for (ts, l) in &ke {
            let _ = writeln!(t, "  {}  {}", util::fmt_ts(*ts), l);
        }
        sections.push(("KEY EVENTS (the worst IPs in time order: first request, first HIGH+, first success, findings, last request)".into(), t));
    }
    report::write_summary(&o, &out.join("summary.txt"), &head, &ranked, &dirs, &st, &resp, &clusters, &sections)?;
    // audit log last: it lists every output with its digest
    let mut settings: Vec<(String, String)> = vec![
        ("Profile".into(), format!("{} ({} detection rules, {} behaviour checks){}", choice.profile, n_detect, analyze::BEHAVIORS.len(), if brief { ", brief output" } else { "" })),
        ("Rules folder".into(), format!("{} ({} rule files, {} skipped, digest {})", rules_dir.display(), rule_files.len(), skipped_rules, audit::digest_dir(&rules_dir, &rule_files))),
        ("Config folder".into(), format!("{} (digest {})", cfg_dir.display(), audit::digest_dir(&cfg_dir, &cfg_files))),
        ("KEV catalog".into(), format!("{} CVEs", kev_n)),
        ("Client IP".into(), a.client.clone()),
        ("Timeline level".into(), format!("{}{}", min_level.upper(), if choice.full { " (every request)" } else { "" })),
        ("Time window".into(), if window.is_empty() { "none".into() } else { format!("{window} ({outside} requests outside)") }),
        ("Focus IPs".into(), if focus_nets.is_empty() { "none".into() } else { focus_nets.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ") }),
        ("Keywords".into(), if kw_words.is_empty() { "none".into() } else { format!("{} ({})", kw_words.join(", "), kw_level.upper()) }),
        ("Custom formats".into(), if custom.is_empty() { "none".into() } else { custom.iter().map(|c| format!("{} (sep {:?}, {} fields)", c.name, c.sep, c.roles.len())).collect::<Vec<_>>().join(", ") }),
        ("offensive.agency".into(), if choice.lookup { "live lookup ON (client IPs were sent)".into() } else { "no live lookup (nothing sent)".into() }),
        ("JSON output".into(), if choice.json { "json/*.ndjson and json/scan.json".into() } else { "off".into() }),
        ("File hashes".into(), if a.no_hash { "not computed (--no-hash)".into() } else { "SHA-256".into() }),
    ];
    for (p, n) in &iocs.files {
        settings.push(("IOC file".into(), format!("{} ({n} entries, sha256 {})", p.display(), audit::sha256_file(p).unwrap_or_default())));
    }
    if choice.json {
        let s = scan_json(&ScanMeta { started, profile: &choice.profile, brief, n_detect, by_rs: &by_rs, events: events.len(), outside, timeline_rows: nt, ip_rows: nip, ranked: &ranked, top: &dirs, clusters: nclusters }, &o, &settings, &loaded.files, &facts, &skipped_files, &a.paths);
        std::fs::create_dir_all(out.join("json"))?;
        std::fs::write(out.join("json").join("scan.json"), serde_json::to_vec_pretty(&s)?)?;
    }
    audit::write_audit_log(&out, started, &settings, &loaded.files, &facts, &skipped_files)?;
    let total = t0.elapsed().as_secs_f64();
    say(&format!("written to {}: timeline.csv ({nt} rows), ip_summary.csv ({nip} IPs), {} IP reports, {nclusters} clusters, audit.log", out.display(), dirs.len()));
    if !a.quiet {
        eprintln!("\nTop IPs:");
        for (k, i) in ranked.iter().filter(|i| focus.as_ref().map(|f| f[**i]).unwrap_or(true)).take(10).enumerate() {
            let x = &an.ips[*i];
            if x.level < 2 && focus.is_none() {
                break;
            }
            let mut ids: Vec<(i8, &str)> = x.findings.iter().map(|f| (f.level as i8, engine.rules[f.rule as usize].id.as_str())).collect();
            ids.extend(x.rules.iter().filter(|r| r.max >= 2).map(|r| (r.max, engine.rules[r.rule as usize].id.as_str())));
            ids.sort_by(|a, b| b.0.cmp(&a.0));
            ids.dedup_by(|a, b| a.1 == b.1);
            eprintln!("  {:>2}. {:<39} {:<8} {}", k + 1, strings.get(x.ip.unwrap()), rules::Level::from_u8(x.level.max(0) as u8).upper(), ids.iter().take(5).map(|x| x.1).collect::<Vec<_>>().join(", "));
        }
        eprintln!("\n{} requests in {:.1}s ({:.0} requests/s; reading {:.1}s). Start with {}", events.len(), total, events.len() as f64 / total, secs, out.join("summary.txt").display());
    }
    Ok(())
}

struct ScanMeta<'a> {
    started: i64,
    profile: &'a str,
    brief: bool,
    n_detect: usize,
    by_rs: &'a std::collections::BTreeMap<String, usize>,
    events: usize,
    outside: u64,
    timeline_rows: usize,
    ip_rows: usize,
    ranked: &'a [usize],
    top: &'a [(usize, PathBuf)],
    clusters: usize,
}

/// json/scan.json: what was scanned, how, and the headline results (one object, for an index
/// page of a custom interface or the first cell of a notebook).
#[allow(clippy::too_many_arguments)]
fn scan_json(m: &ScanMeta, o: &report::Out, settings: &[(String, String)], files: &[load::FileInfo], facts: &[audit::FileFacts], skipped: &[PathBuf], paths: &[PathBuf]) -> serde_json::Value {
    use serde_json::json;
    let an = o.a;
    let lv = |l: i8| if l < 0 { String::new() } else { rules::Level::from_u8(l as u8).name().to_string() };
    let mut by_level = [0u64; 5];
    for x in &an.ips {
        if x.level >= 0 {
            by_level[x.level as usize] += 1;
        }
    }
    let mut req_level = [0u64; 5];
    for l in &an.level {
        if *l >= 0 {
            req_level[*l as usize] += 1;
        }
    }
    let mut fm = [0u64; event::NFMT];
    for f in files {
        for k in 0..event::NFMT {
            fm[k] += f.formats[k];
        }
    }
    let top_dirs: std::collections::HashMap<usize, &PathBuf> = m.top.iter().map(|(i, d)| (*i, d)).collect();
    json!({
        "tool": "irtex",
        "version": env!("CARGO_PKG_VERSION"),
        "build": env!("IRTEX_BUILD"),
        "started": report::iso(m.started),
        "finished": report::iso(chrono::Utc::now().timestamp()),
        "logs": paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "profile": m.profile,
        "brief": m.brief,
        "rules": {"detection": m.n_detect, "behaviour": analyze::BEHAVIORS.len(), "by_ruleset": m.by_rs},
        "settings": settings.iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>(),
        "counts": {
            "files": files.len(),
            "lines": files.iter().map(|f| f.lines).sum::<u64>(),
            "requests": m.events,
            "outside_window": m.outside,
            "not_readable": files.iter().map(|f| f.lines.saturating_sub(f.parsed)).sum::<u64>(),
            "ips": an.ips.len(),
            "timeline_rows": m.timeline_rows,
            "ip_table_rows": m.ip_rows,
            "clusters": m.clusters,
            "ip_reports": m.top.len(),
        },
        "formats": (0..event::NFMT).filter(|k| fm[*k] > 0).map(|k| (event::FORMAT_NAMES[k].to_string(), json!(fm[k]))).collect::<serde_json::Map<_, _>>(),
        "ips_by_level": {"informational": by_level[0], "low": by_level[1], "medium": by_level[2], "high": by_level[3], "critical": by_level[4]},
        "requests_by_level": {"informational": req_level[0], "low": req_level[1], "medium": req_level[2], "high": req_level[3], "critical": req_level[4]},
        "top_ips": m.ranked.iter().filter(|i| an.ips[**i].level >= 2 || top_dirs.contains_key(*i)).take(50).enumerate().map(|(r, i)| {
            let x = &an.ips[*i];
            json!({
                "rank": r + 1,
                "source.ip": x.ip.map(|s| o.strings.get(s).to_string()),
                "level": lv(x.level),
                "score": (x.score * 100.0).round() / 100.0,
                "requests": x.n,
                "first": report::iso(x.first),
                "last": report::iso(x.last),
                "ioc": x.ioc.as_ref().map(|m| m.short.clone()),
                "report": top_dirs.get(i).map(|d| d.strip_prefix(&o.dir).unwrap_or(d).display().to_string()),
            })
        }).collect::<Vec<_>>(),
        "files": files.iter().zip(facts).map(|(f, x)| json!({
            "path": std::fs::canonicalize(&f.path).unwrap_or_else(|_| f.path.clone()).display().to_string(),
            "size": x.size,
            "sha256": x.sha256,
            "lines": f.lines,
            "requests": f.parsed - f.outside,
            "outside_window": f.outside,
            "not_readable": f.lines.saturating_sub(f.parsed),
            "first": if f.first == i64::MAX { None } else { Some(report::iso(f.first)) },
            "last": if f.last == i64::MIN { None } else { Some(report::iso(f.last)) },
            "formats": (0..event::NFMT).filter(|k| f.formats[*k] > 0).map(|k| (event::FORMAT_NAMES[k].to_string(), json!(f.formats[k]))).collect::<serde_json::Map<_, _>>(),
            "error": f.error,
        })).collect::<Vec<_>>(),
        "skipped_files": skipped.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
    })
}

fn validate_cmd(out: PathBuf, rd: Option<PathBuf>, cd: Option<PathBuf>, only: Option<String>) -> Result<()> {
    let h = home(&rd);
    let rdir = rd.unwrap_or_else(|| h.join("rules"));
    let cfg = config::Config::load(&cd.unwrap_or_else(|| h.join("config")));
    std::fs::create_dir_all(&out).with_context(|| format!("cannot create {}", out.display()))?;
    // formats.yaml formats are used as they would be with --format
    let custom: Vec<parse::Delim> = cfg.formats.iter().filter_map(|(n, d)| d.to_delim(n).ok()).collect();
    eprintln!("1. Log formats: samples of every format, read back and compared");
    let fr = validate::check_formats(&out.join("formats"), &custom)?;
    let mut fbad = 0;
    eprintln!("   {:<24} {:<24} {:>7} {:>6} {:>9}", "file", "read as", "written", "read", "fields ok");
    for x in &fr {
        let ok = x.read == x.written && x.right_format == x.written && x.fields_ok == x.written;
        if !ok {
            fbad += 1;
        }
        eprintln!("   {:<24} {:<24} {:>7} {:>6} {:>9}  {}", x.file, x.format, x.written, x.read, x.fields_ok, if ok { "OK" } else { "PROBLEM" });
        for p in x.problems.iter().take(5) {
            eprintln!("      {p}");
        }
    }
    let (mut set, _) = load_rule_set(&rdir, &h);
    if let Some(f) = &only {
        let f = f.to_ascii_lowercase();
        set.rules.retain(|r| r.id.to_ascii_lowercase().contains(&f));
    }
    let atoms = set.atoms.clone();
    let rules = set.rules.clone();
    eprintln!("\n2. Rules: a triggering request for each of {} rules, in {} formats", rules.len(), validate::RULE_FORMATS.len());
    let engine = engine::Engine::new(set);
    let rr = validate::check_rules(&out.join("rules"), &rules, &atoms, &engine, &custom)?;
    validate::write_csv(&out.join("validation.csv"), &rules, &rr)?;
    let mut by: std::collections::BTreeMap<&str, usize> = Default::default();
    for x in &rr {
        *by.entry(validate::verdict(x)).or_default() += 1;
    }
    let mut per = vec![(0usize, 0usize); validate::RULE_FORMATS.len()];
    for x in &rr {
        for (k, p) in x.per.iter().enumerate() {
            match p {
                Some(true) => per[k].0 += 1,
                Some(false) => per[k].1 += 1,
                None => {}
            }
        }
    }
    eprintln!("   {}", by.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", "));
    for (k, o) in validate::RULE_FORMATS.iter().enumerate() {
        eprintln!("   {:<10} fires {:>4}, missed {:>4}", o.name(), per[k].0, per[k].1);
    }
    let bad: Vec<&validate::RuleResult> = rr.iter().filter(|x| !matches!(validate::verdict(x), "OK")).collect();
    for x in bad.iter().take(40) {
        let r = &rules[x.rule];
        eprintln!("   {:<14} {:<34} {}", validate::verdict(x), r.id, if x.note.is_empty() { r.path.clone() } else { x.note.clone() });
    }
    if bad.len() > 40 {
        eprintln!("   ... {} more in validation.csv", bad.len() - 40);
    }
    eprintln!("\nWritten to {}: formats/ (one sample file per format), rules/ (the trigger of every rule in five formats), validation.csv", out.display());
    eprintln!("irtex scan {} shows every rule firing in a normal scan.", out.join("rules").display());
    let rbad = rr.iter().filter(|x| matches!(validate::verdict(x), "FAILED" | "PARTIAL")).count();
    if fbad > 0 || rbad > 0 {
        bail!("{fbad} format sample file(s) not read back exactly, {rbad} rule(s) that did not fire everywhere (validation.csv)");
    }
    eprintln!("All format samples read back exactly; every rule that can be triggered fired.");
    Ok(())
}
