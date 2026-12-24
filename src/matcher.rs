//! Field matchers. Every atom on a string field is folded into one Aho-Corasick automaton (all
//! literal values of all rules) and one RegexSet per field and view, and run once per distinct
//! value. URLs are tested as logged and fully decoded.

use crate::net::{ip_u128, Net};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::RegexSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Src {
    Url,
    Ua,
    Ref,
    Host,
    User,
    Method,
    Status,
    Ip,
    Xff,
    Keyword, // url, user agent and referrer
    Bytes,
    CsBytes,
    TimeTaken,
    SubStatus,
    Win32,
}
pub const STRING_SRCS: [Src; 9] = [Src::Url, Src::Ua, Src::Ref, Src::Host, Src::User, Src::Method, Src::Status, Src::Ip, Src::Xff];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum View {
    Full,
    Path,
    Query,
    Ext,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Contains,
    StartsWith,
    EndsWith,
    Equals,
}

#[derive(Clone, Debug)]
pub enum Matcher {
    Lit { op: Op, values: Vec<String>, all: bool, cased: bool },
    Re { res: Vec<String>, all: bool },
    Cidr(Vec<Net>),
    Num(String, f64),
    Exists(bool),
    Null,
}

#[derive(Clone, Copy)]
struct Pat {
    atom: u32,
    vidx: u16,
    op: Op,
    view: View,
}

struct ReEntry {
    atom: u32,
    vidx: u16,
}

/// Everything that tests one field's value.
pub struct SrcEval {
    decode: bool,
    ac_ci: Option<AhoCorasick>,
    pats_ci: Vec<Vec<Pat>>,
    ac_cs: Option<AhoCorasick>,
    pats_cs: Vec<Vec<Pat>>,
    sets: Vec<(View, RegexSet, Vec<ReEntry>)>,
    fancy: Vec<(View, fancy_regex::Regex, ReEntry)>,
    need: Vec<(u32, u16)>, // atoms with |all: how many values must match
    ext: Vec<(u32, u16, Op, String, bool)>,
    nulls: Vec<(u32, bool)>, // (atom, true = is null / false = exists)
    exists_true: Vec<u32>,
    cidr: Vec<(u32, Vec<Net>)>,
    pub empty: bool,
    /// Values a lookaround regex gave up on (backtrack limit). Such a value counts as a match.
    pub gave_up: std::sync::atomic::AtomicU64,
}

pub struct CompileStats {
    pub regex_bad: Vec<String>,
}

fn view_text<'a>(t: &'a str, v: View) -> &'a str {
    match v {
        View::Full => t,
        View::Path => match t.find('?') {
            Some(i) => &t[..i],
            None => t,
        },
        View::Query => match t.find('?') {
            Some(i) => &t[i + 1..],
            None => "",
        },
        View::Ext => t,
    }
}

fn ext_of(t: &str) -> &str {
    let p = view_text(t, View::Path);
    let last = p.rsplit('/').next().unwrap_or("");
    match last.rfind('.') {
        Some(i) => &last[i + 1..],
        None => "",
    }
}

impl SrcEval {
    pub fn build(src: Src, atoms: &[(u32, View, &Matcher)], stats: &mut CompileStats) -> SrcEval {
        let mut lits_ci: Vec<String> = Vec::new();
        let mut pats_ci: Vec<Vec<Pat>> = Vec::new();
        let mut lits_cs: Vec<String> = Vec::new();
        let mut pats_cs: Vec<Vec<Pat>> = Vec::new();
        let mut idx_ci: std::collections::HashMap<String, usize> = Default::default();
        let mut idx_cs: std::collections::HashMap<String, usize> = Default::default();
        let mut res: Vec<(View, String, ReEntry)> = Vec::new();
        let mut need = Vec::new();
        let mut ext = Vec::new();
        let mut nulls = Vec::new();
        let mut cidr = Vec::new();
        for &(atom, view, m) in atoms {
            match m {
                Matcher::Lit { op, values, all, cased } => {
                    if *all && values.len() > 1 {
                        need.push((atom, values.len() as u16));
                    }
                    for (vi, v) in values.iter().enumerate() {
                        if view == View::Ext {
                            ext.push((atom, vi as u16, *op, v.trim_start_matches('.').to_string(), *cased));
                            continue;
                        }
                        if v.is_empty() {
                            // an empty value: equals "" is a missing value; contains "" is always true
                            match op {
                                Op::Equals => nulls.push((atom, true)),
                                _ => nulls.push((atom, false)),
                            }
                            continue;
                        }
                        let p = Pat { atom, vidx: vi as u16, op: *op, view };
                        if *cased {
                            let k = *idx_cs.entry(v.clone()).or_insert_with(|| {
                                lits_cs.push(v.clone());
                                pats_cs.push(Vec::new());
                                lits_cs.len() - 1
                            });
                            pats_cs[k].push(p);
                        } else {
                            let lk = v.to_ascii_lowercase();
                            let k = *idx_ci.entry(lk.clone()).or_insert_with(|| {
                                lits_ci.push(lk);
                                pats_ci.push(Vec::new());
                                lits_ci.len() - 1
                            });
                            pats_ci[k].push(p);
                        }
                    }
                }
                Matcher::Re { res: rs, all } => {
                    if *all && rs.len() > 1 {
                        need.push((atom, rs.len() as u16));
                    }
                    for (vi, r) in rs.iter().enumerate() {
                        let v = if view == View::Ext { View::Full } else { view };
                        res.push((v, r.clone(), ReEntry { atom, vidx: vi as u16 }));
                    }
                }
                Matcher::Cidr(n) => cidr.push((atom, n.clone())),
                Matcher::Null => nulls.push((atom, true)),
                Matcher::Exists(want) => nulls.push((atom, !*want)),
                Matcher::Num(..) => {}
            }
        }
        let mk = |l: &Vec<String>, ci: bool| -> Option<AhoCorasick> {
            if l.is_empty() {
                None
            } else {
                Some(AhoCorasickBuilder::new().ascii_case_insensitive(ci).match_kind(MatchKind::Standard).build(l).expect("aho-corasick"))
            }
        };
        let ac_ci = mk(&lits_ci, true);
        let ac_cs = mk(&lits_cs, false);
        // regexes: one RegexSet per view for those the regex crate takes, fancy-regex for the rest
        let mut sets = Vec::new();
        let mut fancy = Vec::new();
        for view in [View::Full, View::Path, View::Query] {
            let mut ok_pats = Vec::new();
            let mut ok_entries = Vec::new();
            for (v, r, e) in res.iter().filter(|x| x.0 == view) {
                let _ = v;
                match regex::Regex::new(r) {
                    Ok(_) => {
                        ok_pats.push(r.clone());
                        ok_entries.push(ReEntry { atom: e.atom, vidx: e.vidx });
                    }
                    Err(_) => match fancy_regex::Regex::new(r) {
                        Ok(f) => fancy.push((view, f, ReEntry { atom: e.atom, vidx: e.vidx })),
                        Err(err) => stats.regex_bad.push(format!("{:?} {}: {}", src, r, err)),
                    },
                }
            }
            if !ok_pats.is_empty() {
                match regex::RegexSetBuilder::new(&ok_pats).size_limit(1 << 30).dfa_size_limit(1 << 28).build() {
                    Ok(s) => sets.push((view, s, ok_entries)),
                    Err(e) => stats.regex_bad.push(format!("regex set {:?}: {}", src, e)),
                }
            }
        }
        let empty = ac_ci.is_none() && ac_cs.is_none() && sets.is_empty() && fancy.is_empty() && ext.is_empty() && nulls.is_empty() && cidr.is_empty();
        SrcEval {
            decode: matches!(src, Src::Url | Src::Ref),
            ac_ci,
            pats_ci,
            ac_cs,
            pats_cs,
            sets,
            fancy,
            need,
            ext,
            nulls,
            exists_true: Vec::new(),
            cidr,
            empty,
            gave_up: Default::default(),
        }
    }

    fn scan(&self, t: &str, hits: &mut Vec<(u32, u16)>) {
        let q = t.find('?');
        let (pend, qstart) = match q {
            Some(i) => (i, Some(i + 1)),
            None => (t.len(), None),
        };
        for (ac, pats) in [(&self.ac_ci, &self.pats_ci), (&self.ac_cs, &self.pats_cs)] {
            let Some(ac) = ac else { continue };
            for m in ac.find_overlapping_iter(t) {
                let (s, e) = (m.start(), m.end());
                for p in &pats[m.pattern().as_usize()] {
                    let (vs, ve) = match p.view {
                        View::Full | View::Ext => (0, t.len()),
                        View::Path => (0, pend),
                        View::Query => match qstart {
                            Some(qs) => (qs, t.len()),
                            None => continue,
                        },
                    };
                    if s < vs || e > ve {
                        continue;
                    }
                    let ok = match p.op {
                        Op::Contains => true,
                        Op::StartsWith => s == vs,
                        Op::EndsWith => e == ve,
                        Op::Equals => s == vs && e == ve,
                    };
                    if ok {
                        hits.push((p.atom, p.vidx));
                    }
                }
            }
        }
        for (view, set, entries) in &self.sets {
            let txt = view_text(t, *view);
            if *view == View::Query && q.is_none() {
                continue;
            }
            for i in set.matches(txt).iter() {
                hits.push((entries[i].atom, entries[i].vidx));
            }
        }
        for (view, re, e) in &self.fancy {
            if *view == View::Query && q.is_none() {
                continue;
            }
            // fail closed: a value the regex gives up on (it hit the backtrack limit) counts as a
            // match, and is counted so the run can say so
            let hit = re.is_match(view_text(t, *view)).unwrap_or_else(|_| {
                self.gave_up.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            });
            if hit {
                hits.push((e.atom, e.vidx));
            }
        }
        if !self.ext.is_empty() {
            let x = ext_of(t);
            for (atom, vi, op, v, cased) in &self.ext {
                let (a, b) = if *cased { (x.to_string(), v.clone()) } else { (x.to_ascii_lowercase(), v.to_ascii_lowercase()) };
                let ok = match op {
                    Op::Equals => a == b,
                    Op::Contains => a.contains(&b),
                    Op::StartsWith => a.starts_with(&b),
                    Op::EndsWith => a.ends_with(&b),
                };
                if ok {
                    hits.push((*atom, *vi));
                }
            }
        }
    }

    /// The atoms true for this value, sorted.
    pub fn eval(&self, value: &str) -> Vec<u32> {
        if self.empty {
            return Vec::new();
        }
        let missing = value.is_empty() || value == "-" || value == "(not logged)";
        let mut hits: Vec<(u32, u16)> = Vec::new();
        for (a, null) in &self.nulls {
            if *null == missing {
                hits.push((*a, 0));
            }
        }
        for a in &self.exists_true {
            hits.push((*a, 0));
        }
        if !missing {
            self.scan(value, &mut hits);
            if self.decode && value.contains(['%', '+']) {
                let d = crate::util::url_decode_full(value);
                if d != value {
                    self.scan(&d, &mut hits);
                }
            }
            if !self.cidr.is_empty() {
                if let Some(a) = value.split([',', ' ', '+']).find_map(ip_u128) {
                    for (atom, nets) in &self.cidr {
                        if nets.iter().any(|n| n.contains(a)) {
                            hits.push((*atom, 0));
                        }
                    }
                }
            }
        }
        if hits.is_empty() {
            return Vec::new();
        }
        hits.sort_unstable();
        hits.dedup();
        let mut out: Vec<u32> = Vec::with_capacity(hits.len());
        let mut i = 0;
        while i < hits.len() {
            let a = hits[i].0;
            let mut n = 0u16;
            while i < hits.len() && hits[i].0 == a {
                n += 1;
                i += 1;
            }
            let required = self.need.iter().find(|x| x.0 == a).map(|x| x.1).unwrap_or(1);
            if n >= required {
                out.push(a);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn views() {
        let m1 = Matcher::Lit { op: Op::Contains, values: vec!["union select".into()], all: false, cased: false };
        let m2 = Matcher::Lit { op: Op::EndsWith, values: vec![".php".into()], all: false, cased: false };
        let m3 = Matcher::Lit { op: Op::Contains, values: vec!["a=".into(), "b=".into()], all: true, cased: false };
        let m4 = Matcher::Re { res: vec![r"(?i)\.\./".into()], all: false };
        let m5 = Matcher::Lit { op: Op::Equals, values: vec!["php".into()], all: false, cased: false };
        let atoms = vec![(0, View::Query, &m1), (1, View::Path, &m2), (2, View::Query, &m3), (3, View::Full, &m4), (4, View::Ext, &m5)];
        let mut st = CompileStats { regex_bad: vec![] };
        let e = SrcEval::build(Src::Url, &atoms, &mut st);
        assert_eq!(e.eval("/x.PHP?id=1%20UNION%20SELECT"), vec![0, 1, 4]);
        assert_eq!(e.eval("/x?a=1&b=2"), vec![2]);
        assert_eq!(e.eval("/x?a=1"), Vec::<u32>::new());
        assert_eq!(e.eval("/%2e%2e/etc/passwd"), vec![3]);
    }
}
