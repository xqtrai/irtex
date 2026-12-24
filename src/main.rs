//! IRTEX: incident response tool for web access logs, made for AI agent attacks (ARTEX and others).
//!
//!   1. read every log (any of the supported formats, compressed or not) in parallel
//!   2. run the rules (Sigma format: IRTEX, ThreatDefence, SigmaHQ, OWASP CRS, KEV) once per
//!      distinct value, then per request; severity follows how the server answered
//!   3. take out soft 404s, run behaviour checks per IP, match IOCs and ASNs, score and rank IPs
//!   4. write a timeline CSV, IP and rule tables, stacking lists, a summary and a report
//!      and timeline for each top IP

#![allow(dead_code)] // rule metadata (author, references, ...) is kept for listings and future outputs

use irtex::{analyze, audit, config, engine, hunt, event, input, intel, load, net, parse, progress, report, res, rules, util, validate};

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
    /// The rules only, without the behaviour checks: each request is checked against the rules
    /// as it is read and only the matches are kept, so the memory needed stays low however big
    /// the logs are. Writes the timeline, the rule table and a short summary (no IP table, IP
    /// reports or stacking). With --full-timeline every request is kept. Also set by the
    /// `quick` profile
    #[arg(long)]
    rules_only: bool,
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
    /// How much of this machine the scan may use: min (one core, lowest CPU and disk priority, a
    /// quarter of the free RAM: for a busy server), standard (half the cores, below-normal
    /// priority, half the free RAM) or max (all cores, normal priority, 90% of the free RAM). The
    /// results are the same at every level; only the time differs
    #[arg(long, default_value = "standard")]
    resources: String,
    /// Memory limit instead of the level's share of the free RAM, e.g. 4G or 800M. IRTEX stops
    /// cleanly, with advice, when it reaches it
    #[arg(long)]
    max_memory: Option<String>,
    /// Worker threads (default: set by --resources)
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
    // never the current folder: a scan is often started from inside the evidence, and a rules/ or
    // config/ folder there must not decide what is detected; -r and -c name other folders
    let first = c.first().cloned().unwrap_or_else(|| PathBuf::from("."));
    c.into_iter().find(|d| d.join("rules").is_dir()).unwrap_or(first)
}

fn load_rule_set(rules_dir: &Path, home: &Path) -> (rules::RuleSet, std::collections::HashMap<String, rules::KevInfo>) {
    let kev = rules::load_kev(&home.join("kev").join("known_exploited_vulnerabilities.json"));
    let set = rules::load_rules(rules_dir, &kev);
    (set, kev)
}

fn main() {
    load::install_panic_hook();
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
    level: res::Level,
    rules_only: Option<bool>,
}

fn wizard(cfg: &config::Config, set: &rules::RuleSet, a: &ScanArgs, level: res::Level) -> Result<Choice> {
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
    let pro = cfg.profile(&profile).map(|p| p.rules_only).unwrap_or(false);
    let rules_only = Confirm::with_theme(&t).with_prompt("Rules only (a fast timeline of every rule match that needs little memory; no behaviour checks, IP reports or stacking)?").default(pro || a.rules_only).interact()?;
    let pbrief = cfg.profile(&profile).map(|p| p.brief).unwrap_or(false);
    let brief = !rules_only && Confirm::with_theme(&t).with_prompt("Short output with only the essentials (summary, HIGH+ timeline, MEDIUM+ IPs)?").default(pbrief || a.brief).interact()?;
    let lv = ["informational", "low", "medium", "high", "critical"];
    let li = Select::with_theme(&t).with_prompt("Lowest level in timeline.csv").items(&lv).default(if brief { 3 } else { 1 }).interact()?;
    let top: usize = if rules_only { 0 } else { Input::with_theme(&t).with_prompt("Reports for how many of the worst IPs").default(a.top.unwrap_or(if brief { 10 } else { cfg.thresholds.top_ips })).interact_text()? };
    let full = !brief && Confirm::with_theme(&t).with_prompt(if rules_only { "Every request in timeline.csv (not only flagged ones; rules only then keeps every request in memory)?" } else { "Every request in timeline.csv (not only flagged ones)?" }).default(false).interact()?;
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
    let levels = [
        (res::Level::Min, "min       one core, lowest priority, up to a quarter of the free RAM (a busy server)"),
        (res::Level::Standard, "standard  half the cores, below-normal priority, up to half of the free RAM"),
        (res::Level::Max, "max       all cores, normal priority, up to 90% of the free RAM (an analysis machine)"),
    ];
    let di = levels.iter().position(|(l, _)| *l == level).unwrap_or(1);
    let ri = Select::with_theme(&t).with_prompt("How much of this machine may the scan use?").items(&levels.iter().map(|x| x.1).collect::<Vec<_>>()).default(di).interact()?;
    let some = |x: String| if x.trim().is_empty() { None } else { Some(x.trim().to_string()) };
    let list = |x: &str| x.split(',').map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect::<Vec<_>>();
    Ok(Choice { profile, sel, min_level: rules::Level::parse(lv[li]), top: Some(top), lookup, full, brief: Some(brief), json, from: some(from), to: some(to), ips: list(&ips), keywords: list(&kws), level: levels[ri].0, rules_only: Some(rules_only) })
}

/// The folders, configuration and rules a scan starts from, and what the wizard or the command
/// line chose.
struct Setup {
    rules_dir: PathBuf,
    cfg_dir: PathBuf,
    ioc_dir: PathBuf,
    cfg: config::Config,
    set: rules::RuleSet,
    kev_n: usize,
    skipped_rules: usize,
    rule_files: Vec<PathBuf>,
    cfg_files: Vec<PathBuf>,
    choice: Choice,
}

fn worker_pool(threads: usize) -> Result<rayon::ThreadPool> {
    rayon::ThreadPoolBuilder::new().num_threads(threads).thread_name(|i| format!("irtex-worker-{i}")).build().context("start the worker threads")
}

fn scan(a: ScanArgs) -> Result<()> {
    let t0 = Instant::now();
    let started = util::now();
    let level = res::Level::parse(&a.resources).with_context(|| format!("unknown --resources {} (min, standard or max)", a.resources))?;
    let max_memory = a.max_memory.as_deref().map(res::parse_size).transpose()?;
    if a.threads == Some(0) {
        bail!("--threads must be 1 or more");
    }
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let ask = !a.no_wizard && a.profile.is_none() && interactive;
    // the priority is lowered before the work starts, as threads keep the priority they were
    // started with; after the wizard when there is one (a lowered priority cannot be raised again)
    let early = if ask { None } else { Some(res::plan(level, a.threads, max_memory)) };
    let early_pool = early.as_ref().map(|p| worker_pool(p.threads)).transpose()?;
    let setup = match &early_pool {
        Some(p) => p.install(|| prepare(&a, t0, ask, level))?,
        None => prepare(&a, t0, ask, level)?,
    };
    let plan = match early {
        Some(p) => p,
        None => res::plan(setup.choice.level, a.threads, max_memory),
    };
    let pool = match early_pool {
        Some(p) => p,
        None => worker_pool(plan.threads)?,
    };
    let out = a.output.clone().unwrap_or_else(|| PathBuf::from(format!("irtex-{}", util::fmt_time(started, "%Y%m%d-%H%M%S"))));
    let guard = res::start_guard(plan.limit, plan.floor);
    let r = pool.install(|| run_scan(&a, setup, &plan, t0, started, &out));
    let at = progress::fraction();
    progress::stop();
    drop(guard);
    match r {
        Err(e) if e.is::<res::OverLimit>() => Err(stopped(&a, &plan, started, &out, &e, at)),
        r => r,
    }
}

/// Loads the configuration and the rules, and asks the wizard's questions.
fn prepare(a: &ScanArgs, t0: Instant, ask: bool, level: res::Level) -> Result<Setup> {
    let h = home(&a.rules);
    let rules_dir = a.rules.clone().unwrap_or_else(|| h.join("rules"));
    let cfg_dir = a.config.clone().unwrap_or_else(|| h.join("config"));
    let ioc_dir = a.iocs.clone().unwrap_or_else(|| h.join("iocs"));
    if !rules_dir.is_dir() {
        bail!("no rules folder at {} (use -r, or run tools/irtex_update.py)", rules_dir.display());
    }
    let say = |m: &str| {
        if !a.quiet {
            progress::say(&format!("[{:>6.1}s] {m}", t0.elapsed().as_secs_f64()));
        }
    };
    let cfg = config::Config::load(&cfg_dir);
    let (set, kev) = load_rule_set(&rules_dir, &h);
    let list_dir = |d: &Path, ext: &[&str]| -> Vec<PathBuf> {
        walkdir::WalkDir::new(d).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()).map(|e| e.path().to_path_buf()).filter(|p| ext.iter().any(|x| p.extension().map(|e| e.eq_ignore_ascii_case(x)).unwrap_or(false))).collect()
    };
    let rule_files = list_dir(&rules_dir, &["yml", "yaml"]);
    let cfg_files = list_dir(&cfg_dir, &["yml", "yaml", "txt"]);
    say(&format!("{} rules loaded from {} ({} skipped), KEV catalog {} CVEs", set.rules.len(), rules_dir.display(), set.skipped, kev.len()));
    let choice = if ask {
        wizard(&cfg, &set, a, level)?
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
            level,
            rules_only: if a.rules_only { Some(true) } else { None },
        }
    };
    let (kev_n, skipped_rules) = (kev.len(), set.skipped);
    Ok(Setup { rules_dir, cfg_dir, ioc_dir, cfg, set, kev_n, skipped_rules, rule_files, cfg_files, choice })
}

/// The error a scan ends with when it reached its memory limit: what happened, and what to do.
/// The output folder gets an audit.log that says what was read before the stop.
fn stopped(a: &ScanArgs, plan: &res::Plan, started: i64, out: &Path, e: &anyhow::Error, at: (Option<progress::Stage>, f64)) -> anyhow::Error {
    let (files, _) = input::find_files_all(&a.paths, &a.glob);
    let bytes: u64 = files.iter().filter_map(|f| std::fs::metadata(f).ok()).map(|m| m.len()).sum();
    let mut log = String::new();
    {
        use std::fmt::Write;
        let _ = writeln!(log, "IRTEX AUDIT LOG: SCAN STOPPED\n=============================");
        let _ = writeln!(log, "Started      {} UTC", util::fmt_ts(started));
        let _ = writeln!(log, "Stopped      {} UTC ({} s)", util::fmt_ts(util::now()), util::now() - started);
        let _ = writeln!(log, "Version      IRTEX {} (build {})", env!("CARGO_PKG_VERSION"), env!("IRTEX_BUILD"));
        let _ = writeln!(log, "Command      {}", std::env::args().map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a }).collect::<Vec<_>>().join(" "));
        let _ = writeln!(log, "Resources    {}", plan.describe());
        let _ = writeln!(log, "Reason       {e}");
        let _ = writeln!(log, "\nNo results were written: the scan stopped before its reports. The logs were only read.");
        let _ = writeln!(log, "\nFILES FOUND ({}, {} bytes)\n-----------", files.len(), bytes);
        for f in &files {
            let _ = writeln!(log, "{}  size {}", std::fs::canonicalize(f).unwrap_or_else(|_| f.clone()).display(), std::fs::metadata(f).map(|m| m.len()).unwrap_or(0));
        }
    }
    let wrote = std::fs::create_dir_all(out).and_then(|_| std::fs::write(out.join("audit.log"), log)).is_ok();
    let need = match at {
        (Some(progress::Stage::Reading), f) => res::need_estimate(Some(f)),
        (Some(progress::Stage::Streaming), _) => None,
        _ => res::need_estimate(None),
    };
    let mut tips = vec!["  --rules-only          the rules without the behaviour checks: needs far less memory".to_string()];
    if plan.level != res::Level::Max && a.max_memory.is_none() {
        let room = plan.avail.map(|av| format!(" ({})", res::gib(av / 100 * 90))).unwrap_or_default();
        tips.push(format!("  --resources max       may use up to 90% of the RAM free at start{room}; close other programs first"));
    }
    tips.push("  --max-memory 12G      a limit of your own (the system may then run short of memory)".into());
    tips.push("  or scan fewer files at a time (one site or a few days per scan)".into());
    anyhow::anyhow!(
        "{e}, and stopped so that the other programs on this machine keep their memory.{} {}\nTo scan these logs:\n{}",
        need.map(|n| format!(" The whole scan would need about {}.", res::gib(n))).unwrap_or_default(),
        if wrote { format!("Only {} was written (what was found and how far the scan got).", out.join("audit.log").display()) } else { "Nothing was written.".to_string() },
        tips.join("\n")
    )
}

/// Everything after the setup: reading, rules, behaviour checks, threat intel and the reports.
fn run_scan(a: &ScanArgs, s: Setup, plan: &res::Plan, t0: Instant, started: i64, out: &Path) -> Result<()> {
    let Setup { rules_dir, cfg_dir, ioc_dir, cfg, mut set, kev_n, skipped_rules, rule_files, cfg_files, choice } = s;
    let threads = plan.threads;
    let say = |m: &str| {
        if !a.quiet {
            progress::say(&format!("[{:>6.1}s] {m}", t0.elapsed().as_secs_f64()));
        }
    };
    let mode = if a.quiet {
        progress::Mode::Off
    } else if std::io::stderr().is_terminal() {
        progress::Mode::Live
    } else {
        progress::Mode::Plain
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
    let rules_only = choice.rules_only.unwrap_or(prof.rules_only);
    progress::start(mode, rules_only, threads);
    say(&format!("resources {}", plan.describe()));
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
        progress::say(&format!("warning: {b}"));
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
    let sizes: Vec<u64> = files.iter().map(|f| std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)).collect();
    let in_bytes: u64 = sizes.iter().sum();
    let output = progress::Output { full: choice.full, brief, json: choice.json, hash: !a.no_hash, hash_bytes: progress::hash_bytes(&sizes, threads) };
    progress::output(output);
    // the IOCs before reading: a rules-only scan keeps every request of an IOC IP as it reads
    let mut iocs = intel::IocDb::default();
    iocs.load_dir(&ioc_dir);
    for f in &a.ioc_file {
        let n = iocs.load_file(f, None);
        say(&format!("{n} IOCs from {}", f.display()));
    }
    let (loaded, matched_while_reading, ro) = if rules_only {
        progress::stage(progress::Stage::Streaming, in_bytes);
        let keywords = hunt::Keywords::new(&kw_words);
        let keep_ip = |ip: &str| net::ip_u128(ip).map(|ad| focus_nets.iter().any(|n| n.contains(ad)) || iocs.is_exact(ad)).unwrap_or(false);
        let sc = load::StreamCfg { engine: &engine, keywords: keywords.as_ref(), keep_ip: &keep_ip, keep_all: choice.full, min_level, th: &cfg.thresholds };
        let load::Streamed { loaded, hits, kw, rawlen, soft, ips, requests, answers } = load::stream(files.clone(), &strings, &opts, threads, &sc);
        (loaded, Some((hits, kw)), Some(RulesOnly { soft, rawlen, totals: ips, requests, answers }))
    } else {
        progress::stage(progress::Stage::Reading, in_bytes);
        (load::load(files.clone(), &strings, &opts, threads, true), None, None)
    };
    res::check("reading the logs")?;
    if !rules_only {
        res::mark_read_end();
    }
    let events = loaded.events;
    // requests read: a rules-only scan keeps only some of them
    let n_read = ro.as_ref().map(|r| r.requests as usize).unwrap_or(events.len());
    let parser_errors = load::PARSER_ERRORS.load(std::sync::atomic::Ordering::Relaxed);
    if parser_errors > 0 {
        let first = load::FIRST_PARSER_ERROR.lock().ok().and_then(|f| f.clone()).unwrap_or_default();
        progress::say(&format!("warning: {} skipped after a parser error (listed in audit.log); this is an IRTEX bug, please report it: {first}", util::plural(parser_errors as usize, "line")));
    }
    let outside: u64 = loaded.files.iter().map(|f| f.outside).sum();
    if n_read == 0 {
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
    say(&format!("{} requests from {} ({:.0} MB read){}", n_read, util::plural(loaded.files.len(), "file"), loaded.bytes_read as f64 / 1e6, if rules_only { format!(", {} kept (a rule or keyword matched{})", events.len(), if choice.full { "; --full-timeline: all" } else { ", or an IOC or focus IP" }) } else { String::new() }));

    let (hits, kw) = match matched_while_reading {
        Some(x) => x,
        None => {
            progress::stage(progress::Stage::Rules, 0);
            let hits = engine.detect(&events, &strings);
            res::check("running the rules")?;
            progress::rows(hits.off.windows(2).filter(|w| w[1] > w[0]).count() as u64);
            let kw = hunt::keyword_marks(&events, &strings, &kw_words);
            (hits, kw)
        }
    };
    say(&format!("rules done: {} rule hits", hits.data.len()));
    let gave_up = engine.regex_gave_up();
    if gave_up > 0 {
        progress::say(&format!("warning: a lookaround regex gave up on {} (counted as matches; check those requests by hand)", util::plural(gave_up as usize, "value")));
    }

    if !kw_words.is_empty() {
        say(&format!("keywords: {} requests contain one of {}", kw.iter().filter(|k| **k != hunt::NO_KW).count(), util::plural(kw_words.len(), "keyword")));
    }
    let ctx = analyze::Ctx { events: &events, strings: &strings, rules: &engine.rules, hits: &hits, th: &cfg.thresholds, beh_base, kw: &kw, kw_words: &kw_words, kw_level };
    let mut an = match &ro {
        Some(r) => {
            // rules-only: the rest (labels, IOCs, outputs) in one stage
            progress::stage(progress::Stage::Finishing, 0);
            let an = analyze::rules_only(&ctx, &r.soft, &r.rawlen, &r.totals);
            say(&format!("matches from {} of {} IPs, {} catch-all page sizes", an.ips.len(), r.totals.len(), an.softpages.len()));
            an
        }
        None => {
            progress::stage(progress::Stage::Analysis, 0);
            let an = analyze::analyze(&ctx)?;
            res::check("running the behaviour checks")?;
            say(&format!("analysis done: {} IPs, {} soft 404 page sizes", an.ips.len(), an.softpages.len()));
            an
        }
    };

    // threat intel
    if !rules_only {
        // the status line counts each IP three times: ranking the public IPs, its ASN, its IOCs
        progress::stage(progress::Stage::Intel, 3 * an.ips.len() as u64);
    }
    std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    let out = out.to_path_buf();
    let public_ips: Vec<String> = {
        // IPs are scored later (after the IOCs): rank by what they did so far
        let pre: ahash::AHashMap<event::Sym, i8> = an.ips.iter().map(|x| (x.ip.unwrap(), x.rules.iter().map(|r| r.max).chain(x.findings.iter().map(|f| f.level as i8)).max().unwrap_or(-1))).collect();
        let all: Vec<event::Sym> = match &ro {
            Some(r) => r.totals.keys().copied().collect(),
            None => an.ips.iter().map(|x| x.ip.unwrap()).collect(),
        };
        let mut v: Vec<(i8, String)> = all.into_iter().filter_map(|s| {
            let t = strings.get(s);
            net::ip_u128(t).filter(|ad| !net::is_private(*ad)).map(|_| (pre.get(&s).copied().unwrap_or(-1), t.to_string()))
        }).collect();
        v.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        if !rules_only {
            progress::add(an.ips.len() as u64);
        }
        v.into_iter().map(|x| x.1).collect()
    };
    if let Some(p) = &a.export_ips {
        let fs = intel::export_ips(&public_ips, p)?;
        progress::say(&format!("{} public IPs written to {} (worst first). To check them yourself:", public_ips.len(), fs.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join(", ")));
        for (k, f) in fs.iter().enumerate() {
            let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
            progress::say(&format!("  {curl} -s https://www.offensive.agency/api/v1/lookup --data-binary \"@{}\" -o offensive_agency_{}.json", f.display(), k + 1));
        }
        progress::say("then scan again with --ioc-file offensive_agency_1.json (one --ioc-file per answer)");
    }
    if choice.lookup {
        progress::say(&format!("sending {} public client IPs to www.offensive.agency (opt-in lookup)", public_ips.len()));
        match intel::offensive_agency_lookup(&public_ips, &out.join("intel"), &mut iocs) {
            Ok(n) => say(&format!("offensive.agency: {n} IPs/networks run an agent")),
            Err(e) => progress::say(&format!("warning: offensive.agency lookup failed: {e}; continuing without it")),
        }
    }
    let asn = intel::AsnDb::load(&ioc_dir.join("asn"));
    let shared: ahash::AHashSet<u32> = cfg.shared_asns.iter().copied().collect();
    if !asn.is_empty() {
        let n = an.ips.len();
        for (i, x) in an.ips.iter_mut().enumerate() {
            if i % 4096 == 0 && !rules_only {
                progress::add(4096.min(n - i) as u64);
            }
            if let Some(ad) = x.addr {
                x.asn = asn.lookup(ad).map(|(n, o)| (n, o.to_string()));
            }
        }
    } else if !rules_only {
        progress::add(an.ips.len() as u64);
    }
    iocs.index_asns(&asn, &shared);
    let mut matched = 0;
    for i in 0..an.ips.len() {
        if i % 4096 == 0 {
            progress::add(4096.min(an.ips.len() - i) as u64);
        }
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
    if let Some(r) = &ro {
        // rules-only: every other IP read. A match is counted, and goes into the timeline as an
        // IP finding (as with a full scan) when it is at the timeline level
        let have: ahash::AHashSet<event::Sym> = an.ips.iter().filter_map(|x| x.ip).collect();
        let mut more: Vec<(u128, event::Sym, &load::IpTotal)> = r.totals.iter().filter(|(s, _)| !have.contains(*s)).filter_map(|(s, t)| net::ip_u128(strings.get(*s)).map(|ad| (ad, *s, t))).collect();
        more.sort_unstable_by_key(|x| x.0);
        for (ad, s, t) in more {
            let asn_of = if asn.is_empty() { None } else { asn.lookup(ad).map(|(n, o)| (n, o.to_string())) };
            let Some(m) = iocs.check(ad, asn_of.as_ref().map(|x| x.0), t.first, t.last, false, &shared, cfg.thresholds.ioc_window_days, cfg.thresholds.ioc_long_lived_days) else { continue };
            matched += 1;
            let shown = focus_nets.iter().any(|n| n.contains(ad)) || m.level as i8 >= min_level as i8;
            if shown {
                let mut x = analyze::ip_from_totals(s, ad, t);
                x.asn = asn_of;
                an.ips.push(x);
                let d = iocs.detail(&m, 160);
                let txt = if d.is_empty() { m.short.clone() } else { format!("{}: {d}", m.short) };
                an.set_ioc(an.ips.len() - 1, m, txt, beh_base);
            }
        }
    }
    say(&format!("threat intel: {} IOCs, {} IPs matched{}", iocs.len(), matched, if asn.is_empty() { " (no ASN data: run tools/irtex_update.py asn)" } else { "" }));
    an.score_ips(&engine.rules);
    // clusters need the behaviour checks' links between IPs
    let nclusters = if rules_only { 0 } else { an.cluster(&cfg.thresholds) };
    let ranked = an.ranked();
    res::check("checking threat intel")?;

    // outputs
    // --ip: the IPs asked for, and those of them that are not in the logs at all
    let focus: Option<Vec<bool>> = if focus_nets.is_empty() { None } else { Some(an.ips.iter().map(|x| x.addr.map(|ad| focus_nets.iter().any(|n| n.contains(ad))).unwrap_or(false)).collect()) };
    let o = report::Out { events: &events, strings: &strings, rules: &engine.rules, hits: &hits, a: &an, iocs: &iocs, files: &loaded.files.iter().map(|f| f.path.clone()).collect::<Vec<_>>(), dir: out.clone(), beh_base, min_level, focus: focus.as_deref(), brief, json: choice.json };
    let window = match (from, to) {
        (None, None) => String::new(),
        (f, t) => format!("{} -> {} UTC", f.map(util::fmt_ts).unwrap_or_else(|| "start".into()), t.map(util::fmt_ts).unwrap_or_else(|| "end".into())),
    };
    // the head of summary.txt (built when the summary is written: it shows the peak memory)
    let make_head = || -> String {
        let mut head = String::new();
        use std::fmt::Write;
        let _ = writeln!(head, "Generated  {} UTC by IRTEX {}", util::fmt_ts(util::now()), env!("CARGO_PKG_VERSION"));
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
            let _ = writeln!(head, "Window     {window}: {} requests kept, {} outside left out", n_read, outside);
        }
        if !focus_nets.is_empty() {
            let _ = writeln!(head, "Focus      {} (only these IPs in the tables and timeline)", focus_nets.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", "));
        }
        if !kw_words.is_empty() {
            let _ = writeln!(head, "Keywords   {} ({}; rule KEYWORD)", kw_words.join(", "), kw_level.upper());
        }
        let _ = writeln!(head, "Client IP  {} (all times UTC)", a.client);
        let _ = writeln!(head, "Resources  {}; peak memory {}", plan.describe(), res::peak_text());
        let checks = if rules_only { "; rules only, no behaviour checks".to_string() } else { format!(" + {} behaviour checks", analyze::BEHAVIORS.len()) };
        let _ = writeln!(head, "Rules      profile {}: {} detection rules ({}){checks}{}", choice.profile, n_detect, by_rs.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", "), if brief { "; brief output" } else { "" });
        let _ = writeln!(head, "Intel      {} IOC entries ({}){}", iocs.len(), iocs.files.iter().map(|(p, n)| format!("{} {n}", p.file_name().unwrap_or_default().to_string_lossy())).collect::<Vec<_>>().join(", "), if choice.lookup { "; offensive.agency lookup on" } else { "" });
        head
    };
    // the writing stage: each step adds its share of the stage's time (a rules-only scan stays in
    // its last stage)
    let ws = if rules_only { Vec::new() } else { progress::writing_shares(events.len(), nrows_estimate(&an, choice.full, min_level), nrows_estimate(&an, false, min_level), an.ips.len(), &output) };
    if !rules_only {
        progress::stage(progress::Stage::Writing, progress::SHARE_UNITS);
    }
    let t_w = std::time::Instant::now();
    let next = std::cell::Cell::new(0usize);
    let step = |name: &str| {
        let k = next.get();
        next.set(k + 1);
        progress::add_share(ws.get(k).copied().unwrap_or(0.0));
        if std::env::var_os("IRTEX_TIMES").is_some() {
            say(&format!("  writing {name}: {:.2}s", t_w.elapsed().as_secs_f64()));
        }
    };
    let (nt, nip, dirs, facts) = if let Some(r) = &ro {
        // rules-only: the timeline, the rule table, the input files and a short summary
        let nt = o.timeline(choice.full)?;
        let st = o.rule_stats()?;
        let facts = audit::facts(&files, a.no_hash);
        audit::write_files_csv(&out, &loaded.files, &facts)?;
        let first = r.totals.values().map(|t| t.first).min().unwrap_or(0);
        let last = r.totals.values().map(|t| t.last).max().unwrap_or(0);
        let counts = report::ReadCounts { requests: r.requests, kept: events.len(), ips: r.totals.len(), first, last, answers: &r.answers, timeline_rows: nt };
        report::write_rules_only_summary(&o, &out.join("summary.txt"), &make_head(), &ranked, &st, &counts)?;
        (nt, 0, Vec::new(), facts)
    } else {
        let nt = o.timeline(choice.full)?;
        step("timeline");
        let nip = o.ip_table(&ranked, a.all_ips)?;
        step("ip table");
        let st = o.rule_stats()?;
        let resp = o.response_stats()?;
        o.default_pages()?;
        step("rule and response tables");
        if !brief {
            o.stacking(&step)?;
        } else {
            for _ in 0..4 {
                step("stacking (brief: none)");
            }
        }
        let clusters = o.clusters()?;
        let affected = o.affected()?;
        let activity = o.activity()?;
        step("clusters, affected, activity");
        let facts = audit::facts(&files, a.no_hash);
        audit::write_files_csv(&out, &loaded.files, &facts)?;
        step("file hashes");
        let head = make_head();
        let top: Vec<usize> = match &focus {
            Some(f) => ranked.iter().copied().filter(|i| f[*i]).take(500).collect(),
            None => ranked.iter().copied().filter(|i| an.ips[*i].level >= rules::Level::Medium as i8 || an.ips[*i].ioc.as_ref().map(|m| m.level >= rules::Level::High).unwrap_or(false)).take(ntop).collect(),
        };
        let dirs: Vec<(usize, PathBuf)> = {
            use rayon::prelude::*;
            top.par_iter().enumerate().map(|(r, i)| o.ip_report(r, *i, &head).map(|d| (*i, d))).collect::<Result<Vec<_>>>()?
        };
        step("ip reports");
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
        step("summary");
        (nt, nip, dirs, facts)
    };
    // audit log last: it lists every output with its digest
    let mut settings: Vec<(String, String)> = vec![
        ("Profile".into(), if rules_only { format!("{} ({} detection rules; rules only, no behaviour checks)", choice.profile, n_detect) } else { format!("{} ({} detection rules, {} behaviour checks){}", choice.profile, n_detect, analyze::BEHAVIORS.len(), if brief { ", brief output" } else { "" }) }),
        ("Resources".into(), format!("{}; peak memory {}", plan.describe(), res::peak_text())),
        ("Rules folder".into(), format!("{} ({} rule files, {} skipped, digest {})", rules_dir.display(), rule_files.len(), skipped_rules, audit::digest_dir(&rules_dir, &rule_files))),
        ("Config folder".into(), format!("{} (digest {})", cfg_dir.display(), audit::digest_dir(&cfg_dir, &cfg_files))),
        ("KEV catalog".into(), format!("{} CVEs", kev_n)),
        ("Client IP".into(), a.client.clone()),
        ("Mode".into(), if rules_only { format!("rules only: {n_read} requests read, {} kept (rule or keyword matches, IOC and focus IPs{})", events.len(), if choice.full { "; --full-timeline: every request" } else { "" }) } else { "full scan (rules and behaviour checks)".into() }),
        ("Timeline level".into(), format!("{}{}", min_level.upper(), if choice.full { " (every request)" } else { "" })),
        ("Time window".into(), if window.is_empty() { "none".into() } else { format!("{window} ({outside} requests outside)") }),
        ("Focus IPs".into(), if focus_nets.is_empty() { "none".into() } else { focus_nets.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ") }),
        ("Keywords".into(), if kw_words.is_empty() { "none".into() } else { format!("{} ({})", kw_words.join(", "), kw_level.upper()) }),
        ("Custom formats".into(), if custom.is_empty() { "none".into() } else { custom.iter().map(|c| format!("{} (sep {:?}, {} fields)", c.name, c.sep, c.roles.len())).collect::<Vec<_>>().join(", ") }),
        ("offensive.agency".into(), if choice.lookup { "live lookup ON (client IPs were sent)".into() } else { "no live lookup (nothing sent)".into() }),
        ("JSON output".into(), if choice.json { "json/*.ndjson and json/scan.json".into() } else { "off".into() }),
        ("File hashes".into(), if a.no_hash { "not computed (--no-hash)".into() } else { "SHA-256".into() }),
        ("Parser errors".into(), if parser_errors == 0 { "none".into() } else { format!("{} skipped after a parser error (listed below as unreadable)", util::plural(parser_errors as usize, "line")) }),
        ("Regex limits".into(), if gave_up == 0 { "no regex gave up".into() } else { format!("a lookaround regex gave up on {} (counted as matches)", util::plural(gave_up as usize, "value")) }),
    ];
    for (p, n) in &iocs.files {
        settings.push(("IOC file".into(), format!("{} ({n} entries, sha256 {})", p.display(), audit::sha256_file(p).unwrap_or_default())));
    }
    if choice.json {
        let s = scan_json(&ScanMeta { started, profile: &choice.profile, brief, n_detect, by_rs: &by_rs, events: n_read, outside, timeline_rows: nt, ip_rows: nip, ranked: &ranked, top: &dirs, clusters: nclusters }, &o, &settings, &loaded.files, &facts, &skipped_files, &a.paths);
        std::fs::create_dir_all(out.join("json"))?;
        std::fs::write(out.join("json").join("scan.json"), serde_json::to_vec_pretty(&s)?)?;
    }
    audit::write_audit_log(&out, started, &settings, &loaded.files, &facts, &skipped_files)?;
    step("json and audit log");
    let total = t0.elapsed().as_secs_f64();
    if rules_only {
        say(&format!("written to {}: timeline.csv ({nt} rows), detections_by_rule.csv, summary.txt, audit.log", out.display()));
    } else {
        say(&format!("written to {}: timeline.csv ({nt} rows), ip_summary.csv ({nip} IPs), {} IP reports, {nclusters} clusters, audit.log", out.display(), dirs.len()));
    }
    progress::stop();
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
        eprintln!("\n{} requests in {:.1}s ({:.0} requests/s; reading {:.1}s). Start with {}", n_read, total, n_read as f64 / total, secs, out.join("summary.txt").display());
    }
    Ok(())
}

/// What a rules-only scan counted over every request it read, besides the requests it kept.
struct RulesOnly {
    soft: analyze::SoftSets,
    /// per kept request: the length of its URL's path as logged
    rawlen: Vec<u32>,
    totals: ahash::AHashMap<event::Sym, load::IpTotal>,
    requests: u64,
    answers: ahash::AHashMap<u16, u64>,
}

/// About how many timeline rows a scan writes: every request with --full-timeline, else the
/// requests at the timeline level.
fn nrows_estimate(an: &analyze::Analysis, full: bool, min_level: rules::Level) -> usize {
    if full {
        return an.level.len();
    }
    let lv = min_level as i8;
    an.level.iter().filter(|l| **l >= lv).count()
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
        "finished": report::iso(util::now()),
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
