//! A rules-only scan must find what a full scan finds: for every request the same detection
//! rules at the same levels, the same answer class (catch-all pages included) and the same
//! keyword matches; and the same rule table, apart from the behaviour checks it leaves out.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A log with a catch-all page whose size grows with the URL (and one of a fixed size), so the
/// streamed soft 404 test is compared with the full one on both kinds.
fn echo_log(dir: &Path) -> PathBuf {
    let mut s = String::new();
    let words = ["admin", "backup", "old", "wp", "api", "test", "dev", "cgi-bin", "include", "data"];
    for i in 0..60 {
        let path = format!("/{}/{}{}.php", words[i % words.len()], "x".repeat(i % 9 + 1), i);
        let url = format!("{path}?id=1%27%20or%201=1--");
        let bytes = 900 + path.len();
        s += &format!("203.0.113.{} - - [07/Dec/2026:01:{:02}:{:02} +0000] \"GET {url} HTTP/1.1\" 200 {bytes} \"-\" \"sqlmap/1.8\"\n", 10 + i % 5, i / 60, i % 60);
    }
    for i in 0..40 {
        let path = format!("/{}/page{}.html", words[(i * 3) % words.len()], i);
        s += &format!("198.51.100.{} - - [07/Dec/2026:02:{:02}:{:02} +0000] \"GET {path} HTTP/1.1\" 200 4321 \"-\" \"Mozilla/5.0\"\n", 20 + i % 3, i / 60, i % 60);
    }
    s += "198.51.100.99 - - [07/Dec/2026:03:00:00 +0000] \"GET /etc/passwd HTTP/1.1\" 404 120 \"-\" \"curl/8.0\"\n";
    let p = dir.join("echo_access.log");
    std::fs::write(&p, s).unwrap();
    p
}

fn scan(inputs: &[PathBuf], out: &Path, extra: &[&str]) {
    let r = root();
    let st = Command::new(env!("CARGO_BIN_EXE_irtex"))
        .arg("scan")
        .args(inputs)
        .args(["-w", "-q", "-p", "all", "--no-hash", "--threads", "2", "--keyword", "passwd,select"])
        .arg("-r")
        .arg(r.join("rules"))
        .arg("--config")
        .arg(r.join("config"))
        .arg("--iocs")
        .arg(r.join("iocs"))
        .arg("-o")
        .arg(out)
        .args(extra)
        .status()
        .expect("run irtex");
    assert!(st.success(), "irtex scan failed: {extra:?}");
}

/// A CSV file as rows of named columns (the byte order mark taken off the first name).
fn read_csv(p: &Path) -> Vec<BTreeMap<String, String>> {
    let mut rd = csv::ReaderBuilder::new().flexible(true).from_path(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let head: Vec<String> = rd.headers().unwrap().iter().map(|h| h.trim_start_matches('\u{feff}').to_string()).collect();
    rd.records().map(|r| head.iter().cloned().zip(r.unwrap().iter().map(|v| v.to_string())).collect()).collect()
}

fn behaviours() -> BTreeSet<String> {
    irtex::analyze::BEHAVIORS.iter().map(|b| b.id.to_string()).filter(|id| id != "KEYWORD").collect()
}

/// Per request (log file, line): its detection rules with their levels, its answer class, and
/// whether a keyword matched.
type Row = (BTreeSet<(String, String)>, String);

fn requests(timeline: &Path) -> BTreeMap<(String, String), Row> {
    let beh = behaviours();
    let short = |l: &str| match l {
        "CRITICAL" => "crit",
        "HIGH" => "high",
        "MEDIUM" => "med",
        "LOW" => "low",
        "INFO" => "info",
        _ => "",
    }
    .to_string();
    let mut m = BTreeMap::new();
    for r in read_csv(timeline) {
        if r["Kind"] != "request" {
            continue;
        }
        let mut hits = BTreeSet::new();
        if !r["RuleID"].is_empty() && !beh.contains(&r["RuleID"]) {
            hits.insert((r["RuleID"].clone(), short(&r["Level"])));
        }
        for x in r["MoreRules"].split(' ').filter(|x| !x.is_empty()) {
            let (id, lv) = x.trim_end_matches(')').split_once('(').unwrap_or((x, ""));
            if !beh.contains(id) {
                hits.insert((id.to_string(), lv.to_string()));
            }
        }
        m.insert((r["LogFile"].clone(), r["Line"].clone()), (hits, r["Response"].clone()));
    }
    m
}

#[test]
fn rules_only_finds_what_a_full_scan_finds() {
    let tmp = std::env::temp_dir().join(format!("irtex-test-rules-only-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let inputs = vec![root().join("tests/samples/rules"), root().join("tests/samples/formats"), echo_log(&tmp)];

    // every request in both timelines: each one compared
    scan(&inputs, &tmp.join("full"), &["--full-timeline"]);
    scan(&inputs, &tmp.join("quick"), &["--full-timeline", "--rules-only"]);
    let full = requests(&tmp.join("full/timeline.csv"));
    let quick = requests(&tmp.join("quick/timeline.csv"));
    assert!(full.len() > 3000, "too few requests read: {}", full.len());
    assert_eq!(full.len(), quick.len(), "not the same requests");
    let soft = full.values().filter(|r| r.1 == "SOFT-404").count();
    assert!(soft > 100, "the test logs should have catch-all answers, found {soft}");
    let kw = full.values().filter(|r| r.0.iter().any(|h| h.0 == "KEYWORD")).count();
    assert!(kw > 0, "the keywords should match some requests");
    let mut bad = Vec::new();
    for (k, f) in &full {
        let q = &quick[k];
        if f != q {
            bad.push(format!("{k:?}\n  full:       {f:?}\n  rules-only: {q:?}"));
        }
    }
    assert!(bad.is_empty(), "{} requests differ:\n{}", bad.len(), bad.iter().take(10).cloned().collect::<Vec<_>>().join("\n"));

    // without --full-timeline: the rules-only scan keeps every request a rule matched at LOW or
    // more, each with the same rules as the full scan
    scan(&inputs, &tmp.join("quick2"), &["--rules-only"]);
    let kept = requests(&tmp.join("quick2/timeline.csv"));
    let low = ["low", "med", "high", "crit"];
    for (k, f) in &full {
        if f.0.iter().any(|h| low.contains(&h.1.as_str())) {
            assert_eq!(kept.get(k), Some(f), "request {k:?} missing or different in the rules-only timeline");
        }
    }
    for k in kept.keys() {
        assert!(full.contains_key(k), "request {k:?} is only in the rules-only timeline");
    }

    // the rule table: the same detection rules with the same counts
    let beh = behaviours();
    let table = |p: &Path| -> BTreeMap<String, Vec<String>> {
        read_csv(p)
            .into_iter()
            .filter(|r| r["Ruleset"] != "behavior" && !beh.contains(&r["RuleID"]))
            .map(|r| {
                let cols = ["MaxLevel", "Requests", "IPs", "SUCCESS", "SOFT-404", "REDIRECT", "DENIED", "NOT-FOUND", "REJECTED", "SERVER-ERROR", "UNKNOWN", "First", "Last"];
                (r["RuleID"].clone(), cols.iter().map(|c| r[*c].clone()).collect())
            })
            .collect()
    };
    let tf = table(&tmp.join("full/detections_by_rule.csv"));
    let tq = table(&tmp.join("quick/detections_by_rule.csv"));
    assert!(tf.len() > 100, "too few rules matched: {}", tf.len());
    assert_eq!(tf, tq, "the rule tables differ");
    // also when the requests below the timeline level were kept without their texts
    let tq2 = table(&tmp.join("quick2/detections_by_rule.csv"));
    assert_eq!(tf, tq2, "the rule tables differ (rules-only without --full-timeline)");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The check the `rules_only` fuzz target makes, on the format samples and the trigger requests
/// of every rule, at every timeline level: the rules-only reading of a chunk keeps the same
/// requests, hits, keyword marks, texts and counts as the full scan.
#[test]
fn rules_only_reading_matches_the_full_scan_on_samples() {
    use irtex::rules::Level;
    let set = irtex::rules::load_rules(&root().join("rules"), &std::collections::HashMap::new());
    let engine = irtex::engine::Engine::new(set);
    let mut files: Vec<PathBuf> = ["formats", "rules"].iter().flat_map(|d| std::fs::read_dir(root().join("tests/samples").join(d)).unwrap().map(|e| e.unwrap().path())).collect();
    files.sort();
    assert!(files.len() >= 20, "samples not found");
    for f in &files {
        let data = std::fs::read(f).unwrap();
        for level in [Level::Info, Level::Low, Level::Medium, Level::High, Level::Critical] {
            irtex::load::rules_only_check_for_fuzz(&data, &engine, level);
        }
    }
}
