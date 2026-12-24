//! Runs the rules over every request.
//!
//! 1. Every distinct value of every field (URL, user agent, referrer, host, ...) is tested once,
//!    in parallel, against all atoms of that field.
//! 2. For each request the true atoms are gathered from those results, and only the rules that
//!    can be true given them (an inverted index from atom to rule) have their condition evaluated.

use crate::event::*;
use crate::matcher::{CompileStats, Matcher, Src, SrcEval, View, STRING_SRCS};
use crate::rules::*;
use ahash::AHashMap;
use rayon::prelude::*;
use std::sync::atomic::{AtomicU16, Ordering};

pub struct Engine {
    pub rules: Vec<Rule>,
    evals: Vec<SrcEval>, // per STRING_SRCS
    num_atoms: Vec<(u32, Src, String, f64)>,
    index: Vec<Vec<u32>>,
    always: Vec<u32>,
    n_atoms: usize,
    pub regex_bad: Vec<String>,
    /// fields that have atoms (status aside), with their position in STRING_SRCS
    srcs_on: Vec<(usize, Src)>,
    /// the atoms a missing value ("-") makes true, per field (null and exists tests)
    dash: Vec<Vec<u32>>,
    /// the atoms each status code makes true (0 = not logged)
    status_tab: Vec<Vec<u32>>,
}

/// The string of field `s` of a request.
#[inline]
fn field_sym(e: &Event, s: Src) -> Option<Sym> {
    Some(match s {
        Src::Url => e.url,
        Src::Ua => e.ua,
        Src::Ref => e.referer,
        Src::Host => e.host,
        Src::User => e.user,
        Src::Method => e.method,
        Src::Ip => e.ip,
        Src::Xff => e.xff,
        _ => return None,
    })
}

/// Rule hits per request, compressed: hits of request i are data[off[i]..off[i+1]].
pub struct Hits {
    pub off: Vec<u32>,
    pub data: Vec<u32>,
}

impl Hits {
    #[inline]
    pub fn of(&self, i: usize) -> &[u32] {
        &self.data[self.off[i] as usize..self.off[i + 1] as usize]
    }
}

/// The hits of consecutive parts of the requests, as one list.
fn join_parts(parts: Vec<(Vec<u32>, Vec<u32>)>, n: usize) -> Hits {
    let mut off = Vec::with_capacity(n + 1);
    let total: usize = parts.iter().map(|p| p.1.len()).sum();
    let mut data = Vec::with_capacity(total);
    off.push(0u32);
    for (counts, d) in parts {
        let mut pos = 0usize;
        for k in counts {
            let k = k as usize;
            data.extend_from_slice(&d[pos..pos + k]);
            pos += k;
            off.push(data.len() as u32);
        }
    }
    Hits { off, data }
}

fn src_pos(s: Src) -> Option<usize> {
    STRING_SRCS.iter().position(|x| *x == s)
}

impl Engine {
    pub fn new(set: RuleSet) -> Engine {
        let RuleSet { rules, atoms, .. } = set;
        let n_atoms = atoms.len();
        let mut stats = CompileStats { regex_bad: vec![] };
        // atoms per field; keyword atoms go to url, user agent and referrer
        let mut per: Vec<Vec<(u32, View, &Matcher)>> = vec![Vec::new(); STRING_SRCS.len()];
        let mut num_atoms = Vec::new();
        for (i, a) in atoms.iter().enumerate() {
            let i = i as u32;
            match a.src {
                Src::Keyword => {
                    for s in [Src::Url, Src::Ua, Src::Ref] {
                        per[src_pos(s).unwrap()].push((i, View::Full, &a.matcher));
                    }
                }
                Src::Bytes | Src::CsBytes | Src::TimeTaken | Src::SubStatus | Src::Win32 => match &a.matcher {
                    Matcher::Num(c, v) => num_atoms.push((i, a.src, c.clone(), *v)),
                    Matcher::Lit { values, .. } => {
                        for v in values {
                            if let Ok(x) = v.parse::<f64>() {
                                num_atoms.push((i, a.src, "eq".into(), x));
                            }
                        }
                    }
                    _ => {}
                },
                s => {
                    if let (Src::Status, Matcher::Num(c, v)) = (s, &a.matcher) {
                        num_atoms.push((i, s, c.clone(), *v));
                    } else if let Some(p) = src_pos(s) {
                        per[p].push((i, a.view, &a.matcher));
                    }
                }
            }
        }
        let evals: Vec<SrcEval> = STRING_SRCS.iter().zip(per.iter()).map(|(s, a)| SrcEval::build(*s, a, &mut stats)).collect();

        // inverted index: a rule is a candidate when one of its "selective" atoms is true. Atoms on
        // the method or status alone are true for most requests, so they only index a rule that
        // can match without any other atom.
        let selective: Vec<bool> = atoms.iter().map(|a| !matches!(a.src, Src::Method | Src::Status | Src::Bytes | Src::CsBytes | Src::TimeTaken | Src::SubStatus | Src::Win32)).collect();
        let mut index: Vec<Vec<u32>> = vec![Vec::new(); n_atoms];
        let mut always = Vec::new();
        for (ri, r) in rules.iter().enumerate() {
            let mut at = Vec::new();
            r.cond.atoms(&mut at);
            at.sort_unstable();
            at.dedup();
            if r.cond.eval(&|_| false) {
                always.push(ri as u32);
                continue;
            }
            let (sel, non): (Vec<u32>, Vec<u32>) = at.iter().partition(|a| selective[**a as usize]);
            // can the rule be true with every selective atom false? Try every setting of the others.
            let needs_selective = !sel.is_empty() && non.len() <= 12 && {
                let n = non.len();
                (0u32..(1u32 << n)).all(|mask| {
                    let f = |a: u32| match non.iter().position(|x| *x == a) {
                        Some(p) => mask >> p & 1 == 1,
                        None => false,
                    };
                    !r.cond.eval(&f)
                })
            };
            let keys = if needs_selective { sel } else { at };
            for a in keys {
                index[a as usize].push(ri as u32);
            }
        }
        let srcs_on: Vec<(usize, Src)> = STRING_SRCS.iter().enumerate().filter(|(i, s)| !evals[*i].empty && **s != Src::Status).map(|(i, s)| (i, *s)).collect();
        let dash: Vec<Vec<u32>> = (0..STRING_SRCS.len()).map(|i| if srcs_on.iter().any(|x| x.0 == i) { evals[i].eval("-") } else { Vec::new() }).collect();
        let status_pos = src_pos(Src::Status).unwrap();
        let status_tab: Vec<Vec<u32>> = (0..1000).map(|s| if evals[status_pos].empty { Vec::new() } else { evals[status_pos].eval(&if s == 0 { "-".to_string() } else { s.to_string() }) }).collect();
        Engine { rules, evals, num_atoms, index, always, n_atoms, regex_bad: stats.regex_bad, srcs_on, dash, status_tab }
    }

    pub fn n_atoms(&self) -> usize {
        self.n_atoms
    }

    /// How many field values a lookaround regex gave up on; each was counted as a match.
    pub fn regex_gave_up(&self) -> u64 {
        self.evals.iter().map(|e| e.gave_up.load(std::sync::atomic::Ordering::Relaxed)).sum()
    }

    /// Tests every distinct value once and then every request. Returns the matching rules per request.
    pub fn detect(&self, events: &[Event], strings: &Strings) -> Hits {
        let nsym = strings.rodeo.len();
        // the status line: which fields each string is in, testing the distinct values, then each
        // request, in shares of the time
        let sh = crate::progress::shares(crate::progress::Stage::Rules);
        crate::progress::set_total(crate::progress::SHARE_UNITS);
        let per_used = sh[0] / events.len().max(1) as f64;
        let per_block = sh[1] * 4096.0 / nsym.max(1) as f64;
        let per_request = sh[2] / events.len().max(1) as f64;
        let t_det = std::time::Instant::now();
        // which fields each distinct string appears in
        let used: Vec<AtomicU16> = (0..nsym).map(|_| AtomicU16::new(0)).collect();
        events.par_chunks(1 << 15).for_each(|c| {
            for e in c {
                for &(i, s) in &self.srcs_on {
                    if let Some(sym) = field_sym(e, s) {
                        used[sym_idx(sym)].fetch_or(1 << i, Ordering::Relaxed);
                    }
                }
            }
            crate::progress::add_share(per_used * c.len() as f64);
        });
        // evaluate every (field, distinct value) once
        let results: Vec<(usize, usize, Vec<u32>)> = (0..nsym)
            .into_par_iter()
            .flat_map_iter(|k| {
                if k % 4096 == 0 {
                    crate::progress::add_share(per_block);
                }
                self.eval_value(k, used[k].load(Ordering::Relaxed), strings).into_iter()
            })
            .collect();
        drop(used);
        if std::env::var_os("IRTEX_TIMES").is_some() {
            crate::progress::say(&format!("  rules distinct values ({nsym}): {:.2}s", t_det.elapsed().as_secs_f64()));
        }
        let maps = self.value_maps(results, strings);

        // every request
        let parts: Vec<(Vec<u32>, Vec<u32>)> = events
            .par_chunks(1 << 14)
            .map(|c| {
                let r = self.combine(c, &maps);
                crate::progress::add_share(per_request * c.len() as f64);
                r
            })
            .collect();
        let hits = join_parts(parts, events.len());
        if std::env::var_os("IRTEX_TIMES").is_some() {
            crate::progress::say(&format!("  rules per request: {:.2}s", t_det.elapsed().as_secs_f64()));
        }
        hits
    }

    /// Like `detect`, for one chunk of requests with its own strings, on the calling thread (the
    /// rules-only scan runs the rules while it reads). Reports nothing to the status line.
    pub fn detect_chunk(&self, events: &[Event], strings: &Strings) -> Hits {
        let nsym = strings.rodeo.len();
        let mut used = vec![0u16; nsym];
        for e in events {
            for &(i, s) in &self.srcs_on {
                if let Some(sym) = field_sym(e, s) {
                    used[sym_idx(sym)] |= 1 << i;
                }
            }
        }
        let results: Vec<(usize, usize, Vec<u32>)> = used.iter().enumerate().flat_map(|(k, bits)| self.eval_value(k, *bits, strings)).collect();
        let maps = self.value_maps(results, strings);
        join_parts(vec![self.combine(events, &maps)], events.len())
    }

    /// The atoms that the distinct value `k` makes true in each field it appears in (`bits`).
    fn eval_value(&self, k: usize, bits: u16, strings: &Strings) -> Vec<(usize, usize, Vec<u32>)> {
        let mut out = Vec::new();
        if bits != 0 {
            let sym = lasso::Key::try_from_usize(k).unwrap();
            let val = strings.get(sym);
            for i in 0..STRING_SRCS.len() {
                if bits >> i & 1 == 1 {
                    let r = self.evals[i].eval(val);
                    if !r.is_empty() {
                        out.push((i, k, r));
                    }
                }
            }
        }
        out
    }

    /// Per field, from value to the atoms it makes true; a missing value ("-") included.
    fn value_maps(&self, results: Vec<(usize, usize, Vec<u32>)>, strings: &Strings) -> Vec<AHashMap<usize, Vec<u32>>> {
        let mut maps: Vec<AHashMap<usize, Vec<u32>>> = (0..STRING_SRCS.len()).map(|_| AHashMap::new()).collect();
        for (i, k, r) in results {
            maps[i].insert(k, r);
        }
        for (i, _) in &self.srcs_on {
            if !self.dash[*i].is_empty() {
                maps[*i].entry(sym_idx(strings.dash)).or_insert_with(|| self.dash[*i].clone());
            }
        }
        maps
    }

    /// The rules that match each request of `c`: per request the number of hits, and the hits.
    fn combine(&self, c: &[Event], maps: &[AHashMap<usize, Vec<u32>>]) -> (Vec<u32>, Vec<u32>) {
        let mut mark = vec![false; self.n_atoms];
        let mut stamp = vec![u32::MAX; self.rules.len()];
        let mut counts = Vec::with_capacity(c.len());
        let mut data = Vec::new();
        let mut atoms: Vec<u32> = Vec::with_capacity(32);
        let mut cand: Vec<u32> = Vec::with_capacity(32);
        for (j, e) in c.iter().enumerate() {
            atoms.clear();
            for &(i, s) in &self.srcs_on {
                if let Some(sym) = field_sym(e, s) {
                    if let Some(v) = maps[i].get(&sym_idx(sym)) {
                        atoms.extend_from_slice(v);
                    }
                }
            }
            atoms.extend_from_slice(&self.status_tab[(e.status as usize).min(999)]);
            for (a, s, cmp, v) in &self.num_atoms {
                let x = match s {
                    Src::Bytes => e.bytes as f64,
                    Src::CsBytes => e.cs_bytes as f64,
                    Src::TimeTaken => e.tt_ms as f64,
                    Src::Status => e.status as f64,
                    Src::SubStatus => e.substatus as f64,
                    Src::Win32 => e.win32 as f64,
                    _ => continue,
                };
                if x < 0.0 {
                    continue;
                }
                let ok = match cmp.as_str() {
                    "gt" => x > *v,
                    "gte" => x >= *v,
                    "lt" => x < *v,
                    "lte" => x <= *v,
                    _ => x == *v,
                };
                if ok {
                    atoms.push(*a);
                }
            }
            let start = data.len();
            if !atoms.is_empty() || !self.always.is_empty() {
                for a in &atoms {
                    mark[*a as usize] = true;
                }
                cand.clear();
                let tag = j as u32;
                for a in &atoms {
                    for r in &self.index[*a as usize] {
                        if stamp[*r as usize] != tag {
                            stamp[*r as usize] = tag;
                            cand.push(*r);
                        }
                    }
                }
                for r in &self.always {
                    if stamp[*r as usize] != tag {
                        stamp[*r as usize] = tag;
                        cand.push(*r);
                    }
                }
                for r in &cand {
                    let rule = &self.rules[*r as usize];
                    if rule.formats != 0 && rule.formats >> e.fmt & 1 == 0 {
                        continue;
                    }
                    if rule.cond.eval(&|a| mark[a as usize]) {
                        data.push(*r);
                    }
                }
                for a in &atoms {
                    mark[*a as usize] = false;
                }
                data[start..].sort_unstable();
            }
            counts.push((data.len() - start) as u32);
        }
        (counts, data)
    }
}

