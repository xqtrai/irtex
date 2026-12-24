#!/usr/bin/env python3
"""IRTEX rule and intelligence updater.

Pulls the third-party content IRTEX uses, converts it where needed and writes it next to the
IRTEX binary's rules/, iocs/ and kev/ folders. The engine never downloads anything during a scan;
this script is the only thing that goes online.

  python3 tools/irtex_update.py                 # everything
  python3 tools/irtex_update.py sigmahq crs     # some sources
  python3 tools/irtex_update.py --list

Sources
  irtex          IRTEX's own rules (rules/irtex/) and built-in IOCs, the newest from the public
                 repo github.com/xqtrai/irtex: new detections between releases. Each rule
                 is checked with the irtex binary next to rules/; one this version cannot load
                 keeps its installed copy. The previous files go to backup/.             Apache 2.0
  sigmahq        SigmaHQ web rules (rules/web, emerging threats, threat hunting)   DRL 1.1
  threatdefence  ThreatDefence agentic-attack-detections: Sigma web/proxy rules,
                 indicator rules (user agents, URL markers, domains), IP indicators MIT
  crs            OWASP Core Rule Set, converted to IRTEX rules (PL1 and PL2)       Apache 2.0
  crowdsec       CrowdSec hub appsec rules (virtual patches), converted to IRTEX
                 rules: only the conditions an access log shows                   MIT
  kev            CISA Known Exploited Vulnerabilities catalog (JSON)               CC0
  asn            DB-IP IP-to-ASN Lite (IPv4 and IPv6), for ASN enrichment          CC BY 4.0
  offensiveagency offensive.agency public lists of hosts running an attack agent:
                 api/ips.txt -> iocs/offensive_agency.csv (exact IP = CRITICAL),
                 api/domains.txt -> rules/offensiveagency/ (host in URL/referrer)  service terms

Needs Python 3.8+, PyYAML, and git (falls back to GitHub tarballs without git).
"""
import argparse, csv, datetime, gzip, io, ipaddress, json, os, re, shutil, subprocess, sys, tarfile, tempfile, urllib.request, uuid

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is needed: pip install pyyaml")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NS = uuid.UUID("6f1d3c52-9a4b-4f0e-8d7e-1a2b3c4d5e6f")
FROM_DIR = None  # --from-dir: folder with already downloaded copies (sigma/, coreruleset/, kev.json, ...)


def log(*a):
    print("[irtex-update]", *a, flush=True)


def fetch(url, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": "irtex-update/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def get_repo(owner, repo, branch, paths, work):
    """A shallow copy of some folders of a GitHub repository. git first, then a tarball."""
    if FROM_DIR:
        for name in (repo, {"ip-location-db": "ipdb"}.get(repo, repo)):
            d = os.path.join(FROM_DIR, name)
            if os.path.isdir(d):
                log("using local copy " + d)
                return d
    dest = os.path.join(work, repo)
    if shutil.which("git"):
        try:
            subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", "-b", branch,
                            "https://github.com/%s/%s.git" % (owner, repo), dest], check=True, timeout=900)
            if paths:
                subprocess.run(["git", "-C", dest, "sparse-checkout", "set", "--no-cone"] + paths, check=True, timeout=900)
            else:
                subprocess.run(["git", "-C", dest, "sparse-checkout", "disable"], check=True, timeout=900)
            return dest
        except Exception as e:
            log("git failed (%s), trying the tarball" % e)
            shutil.rmtree(dest, ignore_errors=True)
    data = fetch("https://codeload.github.com/%s/%s/tar.gz/refs/heads/%s" % (owner, repo, branch), timeout=900)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        top = t.getnames()[0].split("/")[0]
        members = [m for m in t.getmembers() if not paths or any(m.name.startswith(top + "/" + p.strip("/")) for p in paths)]
        for m in members:
            # only plain files and folders, never outside the work folder
            if not (m.isfile() or m.isdir()) or ".." in m.name or m.name.startswith(("/", "\\")) or ":" in m.name:
                continue
            if hasattr(tarfile, "data_filter"):
                t.extract(m, work, filter="data")
            else:
                t.extract(m, work)
    os.rename(os.path.join(work, top), dest)
    return dest


def web_rule_docs(path):
    try:
        docs = list(yaml.safe_load_all(open(path, encoding="utf-8")))
    except Exception:
        return []
    out = []
    for d in docs:
        if isinstance(d, dict) and "detection" in d:
            c = ((d.get("logsource") or {}).get("category") or "").lower()
            if c in ("webserver", "proxy"):
                out.append(d)
    return out


def replace_dir(d):
    if os.path.isdir(d):
        shutil.rmtree(d)
    os.makedirs(d, exist_ok=True)


# -------------------------------------------------------------- IRTEX rules ----
IRTEX_REPO = ("xqtrai", "irtex", "main")


def irtex_binary():
    for n in ("irtex.exe", "irtex") if os.name == "nt" else ("irtex", "irtex.exe"):
        p = os.path.join(ROOT, n)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def skipped_rules(binary, rules_root):
    """The rule files under rules_root/irtex that the binary cannot load: {relative path: why}."""
    r = subprocess.run([binary, "list-rules", "-p", "all", "--warnings", "-r", rules_root, "--config", os.path.join(ROOT, "config")],
                       capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise RuntimeError("irtex list-rules failed: " + (r.stderr or r.stdout).strip()[-300:])
    base = os.path.join(os.path.abspath(rules_root), "irtex") + os.sep
    out = {}
    for ln in (r.stdout + "\n" + r.stderr).splitlines():
        if not ln.startswith("skipped: "):
            continue
        path, _, why = ln[len("skipped: "):].partition(": ")
        path = os.path.abspath(path)
        if path.startswith(base):
            out[os.path.relpath(path, base).replace(os.sep, "/")] = why
    return out


def rule_files(d):
    out = set()
    for dp, _, fs in os.walk(d):
        for f in fs:
            if f.endswith((".yml", ".yaml")):
                out.add(os.path.relpath(os.path.join(dp, f), d).replace(os.sep, "/"))
    return out


def up_irtex(work):
    if os.path.isdir(os.path.join(ROOT, ".git")):
        log("irtex: skipped, %s is a git checkout of IRTEX (its rules are the source; use git pull)" % ROOT)
        return
    owner, repo, branch = IRTEX_REPO
    src = get_repo(owner, repo, branch, ["rules/irtex/", "/iocs/irtex_builtin.csv", "/Cargo.toml"], work)
    new_rules = os.path.join(src, "rules", "irtex")
    if not os.path.isdir(new_rules) or not rule_files(new_rules):
        raise RuntimeError("no rules/irtex in the download")
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', open(os.path.join(src, "Cargo.toml"), encoding="utf-8").read()) \
        if os.path.exists(os.path.join(src, "Cargo.toml")) else None
    upstream = m.group(1) if m else "?"
    cur = os.path.join(ROOT, "rules", "irtex")
    old_files, new_files = rule_files(cur) if os.path.isdir(cur) else set(), rule_files(new_rules)
    # check the new rules with this binary: a rule written for a newer IRTEX may need what this
    # version does not have, and then the installed copy stays
    keep, drop = {}, {}
    binary = irtex_binary()
    if binary:
        trial = os.path.join(work, "trial-rules")
        shutil.copytree(os.path.join(ROOT, "rules"), trial, ignore=shutil.ignore_patterns("irtex"))
        shutil.copytree(new_rules, os.path.join(trial, "irtex"))
        bad_new = skipped_rules(binary, trial)
        bad_old = skipped_rules(binary, os.path.join(ROOT, "rules")) if os.path.isdir(cur) else {}
        for rel, why in bad_new.items():
            if rel in old_files and rel not in bad_old:
                keep[rel] = why
            else:
                drop[rel] = why
    else:
        log("irtex: no irtex binary in %s, the new rules are not checked (run irtex validate after)" % ROOT)
    # the previous rules and IOCs go to backup/ (outside rules/, so a scan does not load them twice)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    bk = os.path.join(ROOT, "backup", "irtex-" + stamp)
    os.makedirs(bk, exist_ok=True)
    if os.path.isdir(cur):
        shutil.copytree(cur, os.path.join(bk, "rules-irtex"))
    ioc = os.path.join(ROOT, "iocs", "irtex_builtin.csv")
    if os.path.exists(ioc):
        shutil.copy(ioc, os.path.join(bk, "irtex_builtin.csv"))
    staged = os.path.join(work, "irtex-staged")
    shutil.copytree(new_rules, staged)
    for rel in keep:
        shutil.copy(os.path.join(cur, rel), os.path.join(staged, rel))
    for rel in drop:
        os.remove(os.path.join(staged, rel))
    if os.path.isdir(cur):
        shutil.rmtree(cur)
    shutil.copytree(staged, cur)
    new_ioc = os.path.join(src, "iocs", "irtex_builtin.csv")
    if os.path.exists(new_ioc):
        shutil.copy(new_ioc, ioc)
    with open(os.path.join(cur, "_SOURCE.txt"), "w") as f:
        f.write("IRTEX rules, https://github.com/%s/%s (%s, version %s), Apache 2.0. Updated %s with "
                "tools/irtex_update.py irtex; the previous rules are in backup/irtex-%s.\n" % (owner, repo, branch, upstream, stamp, stamp))
    added, removed = new_files - old_files, old_files - new_files
    changed = sum(1 for r in new_files & old_files if r not in keep
                  and open(os.path.join(new_rules, r), "rb").read() != open(os.path.join(bk, "rules-irtex", r), "rb").read())
    log("irtex: %d rules from %s/%s (version %s): %d new, %d changed, %d removed; previous copy in %s"
        % (len(new_files) - len(drop), owner, repo, upstream, len(added - set(drop)), changed, len(removed), bk))
    for rel, why in sorted(keep.items()):
        log("irtex: kept the installed %s, the new one needs a newer IRTEX: %s" % (rel, why))
    for rel, why in sorted(drop.items()):
        log("irtex: left out the new %s, this IRTEX cannot load it: %s" % (rel, why))


# ------------------------------------------------------------------ SigmaHQ ----
def up_sigmahq(work):
    src = get_repo("SigmaHQ", "sigma", "master", ["rules/web", "rules-emerging-threats", "rules-threat-hunting/web", "rules-placeholder"], work)
    out = os.path.join(ROOT, "rules", "sigmahq")
    replace_dir(out)
    n = 0
    for base, _, files in os.walk(src):
        for f in files:
            if not f.endswith(".yml"):
                continue
            p = os.path.join(base, f)
            if web_rule_docs(p):
                rel = os.path.relpath(p, src)
                os.makedirs(os.path.join(out, os.path.dirname(rel)), exist_ok=True)
                shutil.copy(p, os.path.join(out, rel))
                n += 1
    with open(os.path.join(out, "_SOURCE.txt"), "w") as f:
        f.write("SigmaHQ rules, https://github.com/SigmaHQ/sigma, Detection Rule License 1.1 (keep the author attribution).\n")
    log("sigmahq: %d web rules" % n)


# ------------------------------------------------------------ ThreatDefence ----
def up_threatdefence(work):
    src = get_repo("ThreatDefence", "agentic-attack-detections", "main", ["frameworks", "behaviors", "general", "iocs"], work)
    out = os.path.join(ROOT, "rules", "threatdefence")
    replace_dir(out)
    n = 0
    for top in ("frameworks", "behaviors", "general"):
        for base, _, files in os.walk(os.path.join(src, top)):
            if "/sigma" not in base.replace("\\", "/"):
                continue
            for f in files:
                if not f.endswith(".yml"):
                    continue
                p = os.path.join(base, f)
                if web_rule_docs(p):
                    rel = os.path.relpath(p, os.path.join(src, top))
                    group = rel.split(os.sep)[0] if top == "frameworks" else top
                    dst = os.path.join(out, group, f)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copy(p, dst)
                    n += 1
    # indicators: IPs for the IOC table, user agents / URL markers / domains as rules
    rows = list(csv.DictReader(open(os.path.join(src, "iocs", "indicators.csv"), encoding="utf-8")))
    iocdir = os.path.join(ROOT, "iocs")
    os.makedirs(iocdir, exist_ok=True)
    with open(os.path.join(iocdir, "threatdefence.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["indicator", "kind", "confidence", "source", "context", "valid_from", "valid_until", "framework"])
        k = 0
        for r in rows:
            if r["type"] in ("ipv4", "ipv6"):
                w.writerow([r["value"], "ip", r["confidence"], "ThreatDefence / " + r["source"], r["context"][:300], "", r.get("review_by", ""), r["framework"]])
                k += 1
    log("threatdefence: %d Sigma web/proxy rules, %d IP indicators" % (n, k))
    ind = os.path.join(out, "_indicators")
    os.makedirs(ind, exist_ok=True)
    groups = {}
    for r in rows:
        t = r["type"]
        if t not in ("user_agent", "uri_string", "domain", "url"):
            continue
        v = r["value"].strip()
        if len(v) < 5:
            continue
        groups.setdefault((t, r["confidence"]), set()).add(v)
    lv = {"high": "high", "medium": "medium", "low": "low"}
    for (t, conf), vals in sorted(groups.items()):
        vals = sorted(vals)
        rid = "TD-IND-%s-%s" % (t.upper().replace("_", ""), conf.upper())
        if t == "user_agent":
            det = {"selection": {"cs-user-agent|contains": vals}, "condition": "selection"}
            title = "Agentic attack framework user agent (ThreatDefence indicator, %s confidence)" % conf
            cat, fixed = "agentic", True
        elif t == "uri_string":
            det = {"selection": {"c-uri|contains": vals}, "condition": "selection"}
            title = "Agentic attack framework URL marker (ThreatDefence indicator, %s confidence)" % conf
            cat, fixed = "agentic", None
        else:
            hosts = sorted({re.sub(r"^\w+://", "", x).split("/")[0].split(":")[0] for x in vals})
            hosts = [h for h in hosts if "." in h and len(h) > 4]
            det = {"sel_url": {"c-uri|contains": hosts}, "sel_ref": {"cs-referer|contains": hosts}, "condition": "1 of sel_*"}
            title = "Agentic attack infrastructure domain in a request (ThreatDefence indicator, %s confidence)" % conf
            cat, fixed = "agentic", None
        ix = {"id": rid, "category": cat}
        if fixed:
            ix["fixed"] = True
        doc = {"title": title, "id": str(uuid.uuid5(NS, rid)), "status": "test",
               "description": "Generated by irtex_update.py from ThreatDefence iocs/indicators.csv (%s, %s confidence)." % (t, conf),
               "author": "ThreatDefence (indicators), converted by IRTEX", "tags": ["attack.reconnaissance"],
               "logsource": {"category": "webserver"}, "detection": det,
               "falsepositives": ["Indicator reuse by legitimate software; check the context in iocs/indicators.csv"],
               "level": lv.get(conf, "medium"), "irtex": ix}
        with open(os.path.join(ind, rid.lower() + ".yml"), "w", encoding="utf-8") as f:
            yaml.safe_dump(doc, f, sort_keys=False, allow_unicode=True, width=1000)
    with open(os.path.join(out, "_SOURCE.txt"), "w") as f:
        f.write("ThreatDefence agentic-attack-detections, https://github.com/ThreatDefence/agentic-attack-detections, MIT.\n")


# --------------------------------------------------------------------- CRS ----
CRS_FILES = ("913", "930", "931", "932", "933", "934", "941", "942", "943", "944")
VAR_MAP = {
    "ARGS": ["cs-uri-query"], "ARGS_GET": ["cs-uri-query"], "ARGS_NAMES": ["cs-uri-query"], "ARGS_GET_NAMES": ["cs-uri-query"],
    "QUERY_STRING": ["cs-uri-query"], "REQUEST_FILENAME": ["cs-uri-stem"], "REQUEST_BASENAME": ["cs-uri-stem"],
    "REQUEST_URI": ["c-uri"], "REQUEST_URI_RAW": ["c-uri"], "REQUEST_LINE": ["c-uri"],
    "REQUEST_HEADERS:User-Agent": ["cs-user-agent"], "REQUEST_HEADERS:Referer": ["cs-referer"],
    "REQUEST_HEADERS": ["cs-user-agent", "cs-referer"], "REQUEST_METHOD": ["cs-method"],
}
CRS_OWASP = {"attack-sqli": "A03 Injection", "attack-xss": "A03 Injection", "attack-rce": "A03 Injection", "attack-injection-php": "A03 Injection",
             "attack-injection-generic": "A03 Injection", "attack-lfi": "A01 Broken Access Control", "attack-rfi": "A03 Injection",
             "attack-fixation": "A07 Auth Failures", "attack-injection-java": "A08 Integrity Failures", "attack-reputation-scanner": "A05 Misconfiguration",
             "attack-ssrf": "A10 SSRF", "attack-generic": "A03 Injection"}


def crs_entries(text):
    text = re.sub(r"\\\r?\n\s*", " ", text)
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("SecRule "):
            continue
        m = re.match(r'SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"\s*(?:"((?:[^"\\]|\\.)*)")?', line)
        if m:
            yield m.group(1), m.group(2), m.group(3) or ""


def split_actions(a):
    out, cur, q = [], "", False
    for ch in a:
        if ch == "'":
            q = not q
        if ch == "," and not q:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def up_crs(work):
    src = get_repo("coreruleset", "coreruleset", "main", ["rules"], work)
    rd = os.path.join(src, "rules")
    out = os.path.join(ROOT, "rules", "crs")
    replace_dir(out)
    n = skipped = 0
    for fn in sorted(os.listdir(rd)):
        if not fn.startswith("REQUEST-") or fn[8:11] not in CRS_FILES or not fn.endswith(".conf"):
            continue
        prev_chain = False
        for vars_, op, acts in crs_entries(open(os.path.join(rd, fn), encoding="utf-8").read()):
            actions = split_actions(acts)
            chain = "chain" in actions
            if prev_chain:  # the second part of a chained rule
                prev_chain = chain
                continue
            prev_chain = chain
            kv = {}
            tags = []
            for a in actions:
                k, _, v = a.partition(":")
                v = v.strip("'")
                if k == "tag":
                    tags.append(v)
                else:
                    kv.setdefault(k, v)
            rid = kv.get("id", "")
            if chain or not rid or "msg" not in kv or vars_.startswith("TX:"):
                skipped += 1 if rid and "msg" in kv else 0
                continue
            pl = next((int(t.split("/")[1]) for t in tags if t.startswith("paranoia-level/")), 1)
            if pl > 2:
                continue
            op = op.replace('\\"', '"')
            neg = op.startswith("!")
            if neg:
                skipped += 1
                continue
            if op.startswith("@"):
                name, _, arg = op[1:].partition(" ")
            else:
                name, arg = "rx", op
            fields = []
            for v in vars_.split("|"):
                if v.startswith("!") or v.startswith("&"):
                    continue
                fields += VAR_MAP.get(v, [])
            fields = sorted(set(fields))
            if not fields:
                skipped += 1
                continue
            det = {}
            if name == "rx":
                rx = arg
                ci = "t:lowercase" in actions or "(?i)" in rx
                rx = rx.replace("(?i)", "")
                if rx.startswith("^") and any(f == "cs-uri-query" for f in fields):
                    rx = "(?:^|[=&])" + rx[1:]
                if rx.endswith("$") and not rx.endswith("\\$") and any(f == "cs-uri-query" for f in fields):
                    rx = rx[:-1] + "(?:$|&)"
                rx = ("(?i)" if ci else "") + rx
                for i, f in enumerate(fields):
                    det["sel_%d" % i] = {f + "|re": rx}
            elif name in ("pm", "pmf", "pmFromFile", "pmfromfile", "contains", "beginsWith", "endsWith", "streq"):
                if name.lower() in ("pmf", "pmfromfile"):
                    path = os.path.join(rd, arg.strip())
                    if not os.path.exists(path):
                        skipped += 1
                        continue
                    words = [l.strip() for l in open(path, encoding="utf-8") if l.strip() and not l.startswith("#")]
                elif name == "pm":
                    words = arg.split()
                else:
                    words = [arg]
                if not words or "%{" in arg:
                    skipped += 1
                    continue
                mod = {"beginsWith": "|startswith", "endsWith": "|endswith", "streq": ""}.get(name, "|contains")
                for i, f in enumerate(fields):
                    det["sel_%d" % i] = {f + mod: words}
            else:  # @detectSQLi, @detectXSS, @validate*, @within ... need more than a log line
                skipped += 1
                continue
            det["condition"] = "1 of sel_*"
            sev = kv.get("severity", "CRITICAL").upper()
            level = {"CRITICAL": "medium", "ERROR": "low", "WARNING": "low", "NOTICE": "informational"}.get(sev, "low")
            if pl == 2 and level == "medium":
                level = "low"
            attack_tag = next((t for t in tags if t.startswith("attack-")), "attack-generic")
            cat = "recon" if attack_tag in ("attack-reputation-scanner", "attack-protocol") else "exploit"
            msg = kv["msg"]
            doc = {"title": "CRS %s: %s" % (rid, msg), "id": str(uuid.uuid5(NS, "crs-" + rid)), "status": "test" if pl == 1 else "experimental",
                   "description": "Converted from OWASP Core Rule Set rule %s (%s, paranoia level %d). ModSecurity checks each argument after "
                                  "its transformations (%s); here the logged query string is checked as logged and URL-decoded, so treat it as a lead."
                                  % (rid, fn, pl, ", ".join(a[2:] for a in actions if a.startswith("t:") and a != "t:none") or "none"),
                   "author": "OWASP CRS project (converted by IRTEX)",
                   "references": ["https://github.com/coreruleset/coreruleset/blob/main/rules/" + fn],
                   "tags": ["attack.t1190", "attack.initial-access", "crs." + attack_tag, "crs.pl%d" % pl],
                   "logsource": {"category": "webserver"}, "detection": det,
                   "falsepositives": ["Applications that legitimately pass code, markup or SQL-like text in parameters"],
                   "level": level,
                   "irtex": {"id": "CRS-%s" % rid, "category": cat, "owasp": CRS_OWASP.get(attack_tag, "A03 Injection"), "priority": 10,
                             **({"fixed": True} if fields == ["cs-user-agent"] else {})}}
            d = os.path.join(out, "pl%d" % pl)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "crs-%s.yml" % rid), "w", encoding="utf-8") as f:
                yaml.safe_dump(doc, f, sort_keys=False, allow_unicode=True, width=100000)
            n += 1
    with open(os.path.join(out, "_SOURCE.txt"), "w") as f:
        f.write("OWASP Core Rule Set, https://github.com/coreruleset/coreruleset, Apache License 2.0. Converted rules; "
                "libinjection (@detectSQLi, @detectXSS), chained and header/body rules are left out.\n")
    log("crs: %d rules converted, %d left out (chained, libinjection, body or header only)" % (n, skipped))


# ---------------------------------------------------------------- CrowdSec ----
# CrowdSec appsec rules (virtual patches) check zones of a request. Only rules whose every
# condition can be read in an access log are converted: URI (path), URI_FULL (path and query),
# METHOD, ARGS and ARGS_NAMES (query string), and the User-Agent and Referer headers. An "or"
# branch that needs anything else (body, cookies, other headers, libinjection, length or count)
# is left out; a rule with no branch left is not converted. The converted rule fires on a subset
# of what the CrowdSec rule blocks, so it stays exact. Only the virtual patches for a CVE that
# IRTEX has no rule of its own for are converted.
CS_SKIP_PREFIX = ("crs", "base-config", "experimental", "appsec-generic-test")
CS_HEADERS = {"user-agent": "cs-user-agent", "referer": "cs-referer"}
CS_SIMPLE = {"URI": "cs-uri-stem", "URI_FULL": "c-uri", "METHOD": "cs-method"}
CS_TRANSFORMS = {"lowercase", "uppercase", "urldecode", "trim", "normalizepath"}
# The access-log part of these rules matches ordinary traffic (checked on the demo logs).
CS_NOISY = {
}


def cs_rx(r, ctx):
    """A Go (RE2) pattern for one query-string value or name, made to stay inside it: '.' and
    negated classes do not cross '&' (or '=' for a name); '$' ends at the next '&'.
    Returns (pattern, anchored_at_start)."""
    stop = "&" if ctx == "value" else "&="
    out, i, in_cls = [], 0, False
    anchored = r.startswith("^") or r.startswith("\\A")
    if anchored:
        r = r[1:] if r.startswith("^") else r[2:]
    while i < len(r):
        c = r[i]
        if c == "\\" and i + 1 < len(r):
            nxt = r[i + 1]
            if not in_cls and nxt == "z":
                out.append("(?:&|$)" if ctx == "value" else "")
            elif not in_cls and nxt == "A":
                pass
            else:
                out.append(c + nxt)
            i += 2
            continue
        if in_cls:
            if r.startswith("[:", i):  # a POSIX class such as [:alpha:]
                j = r.find(":]", i + 2)
                j = len(r) if j < 0 else j + 2
                out.append(r[i:j])
                i = j
                continue
            out.append(c)
            if c == "]":
                in_cls = False
            i += 1
            continue
        if c == "[":
            if r[i + 1:i + 2] == "^":
                out.append("[^" + stop)
                i += 2
            else:
                out.append("[")
                i += 1
            in_cls = True
            if r[i:i + 1] == "]":  # a ']' right after '[' or '[^' is a literal
                out.append("]")
                i += 1
            continue
        if c == ".":
            out.append("[^%s]" % stop)
        elif c == "^":
            pass  # a start anchor inside an alternative: looser, never stricter
        elif c == "$":
            out.append("(?:&|$)" if ctx == "value" else "")
        else:
            out.append(c)
        i += 1
    return "".join(out), anchored


def cs_query_rx(leaf, names_only):
    """A regex for cs-uri-query from an ARGS or ARGS_NAMES condition."""
    m = leaf["match"]
    t, v = m["type"], str(m.get("value", ""))
    if names_only:
        if t == "regex":
            p, anc = cs_rx(v, "name")
            return "(?:^|&)" + ("" if anc else "[^&=]*") + "(?:" + p + ")[^&=]*(?:=|&|$)"
        e = re.escape(v)
        return "(?:^|&)" + {"contains": "[^&=]*%s[^&=]*", "equals": "%s", "startsWith": "%s[^&=]*",
                            "endsWith": "[^&=]*%s"}[t] % e + "(?:=|&|$)"
    names = []
    for var in leaf.get("variables") or []:
        var = str(var)
        if len(var) > 2 and var.startswith("/") and var.endswith("/"):
            p, anc = cs_rx(var[1:-1], "name")
            names.append(("" if anc else "[^&=]*") + "(?:" + p + ")[^&=]*")
        else:
            names.append(re.escape(var))
    name = "[^&=]*" if not names else names[0] if len(names) == 1 else "(?:" + "|".join(names) + ")"
    if t == "regex":
        p, anc = cs_rx(v, "value")
        p = re.sub(r"(?<!\\)%(?=[0-9a-fA-F]{2})", "%25", p)
        val = ("" if anc else "[^&]*") + "(?:" + p + ")"
    else:
        # CrowdSec reads a query value decoded once: a '%' it looks for is '%25' in the raw log
        e = re.sub(r"%(?=[0-9a-fA-F]{2})", "%25", re.escape(v))
        val = {"contains": "[^&]*" + e, "equals": e + "(?:&|$)", "startsWith": e, "endsWith": "[^&]*" + e + "(?:&|$)"}[t]
    return "(?:^|&)" + name + "=" + val


def cs_leaf(leaf):
    """The Sigma selections (alternatives) for one CrowdSec condition, or None if a log cannot show it."""
    m = leaf.get("match") or {}
    t = m.get("type")
    tr = set(leaf.get("transform") or [])
    if t not in ("contains", "equals", "startsWith", "endsWith", "regex") or not tr <= CS_TRANSFORMS or "value" not in m:
        return None
    ci = bool(tr & {"lowercase", "uppercase"})
    v = str(m["value"])
    if t != "regex" and ("lowercase" in tr and v != v.lower() or "uppercase" in tr and v != v.upper()):
        return None  # compares a lowercased value with mixed-case text: never matches in CrowdSec
    if t == "regex":
        try:
            re.compile(v)
        except re.error:
            return None
    alts = []
    for z in leaf.get("zones") or []:
        fields = []
        if z in CS_SIMPLE:
            fields = [CS_SIMPLE[z]]
        elif z == "HEADERS":
            fields = [CS_HEADERS[h.lower()] for h in (leaf.get("variables") or []) if str(h).lower() in CS_HEADERS]
        elif z in ("ARGS", "ARGS_NAMES"):
            alts.append({"cs-uri-query|re": ("(?i)" if ci else "") + cs_query_rx(leaf, z == "ARGS_NAMES")})
            continue
        for f in fields:
            if t == "regex":
                alts.append({f + "|re": ("(?i)" if ci and not v.startswith("(?i)") else "") + v})
            else:
                mod = {"contains": "|contains", "equals": "", "startsWith": "|startswith", "endsWith": "|endswith"}[t]
                alts.append({f + mod: v})
    return alts or None


def cs_node(node, sels):
    """A condition string for a CrowdSec rule tree, adding selections to sels; None if a log cannot show it."""
    if "zones" in node:
        alts = cs_leaf(node)
        if not alts:
            return None
        names = []
        for a in alts:
            k = "s%d" % (len(sels) + 1)
            sels[k] = a
            names.append(k)
        return names[0] if len(names) == 1 else "(" + " or ".join(names) + ")"
    if "and" in node:
        parts = []
        for c in node["and"]:
            p = cs_node(c, sels)
            if p is None:
                return None
            parts.append(p)
        return parts[0] if len(parts) == 1 else "(" + " and ".join(parts) + ")"
    if "or" in node:
        parts = [p for p in (cs_node(c, sels) for c in node["or"]) if p is not None]
        if not parts:
            return None
        return parts[0] if len(parts) == 1 else "(" + " or ".join(parts) + ")"
    return None


def cs_convert(doc, fname, own_cves):
    """One CrowdSec appsec rule file -> (IRTEX rule doc or None, reason)."""
    name = str(doc.get("name", "")).split("/")[-1]
    if not doc.get("rules") or doc.get("seclang_rules") or doc.get("seclang_files_rules"):
        return None, "not a zone rule"
    if name in CS_NOISY:
        return None, "noisy: " + CS_NOISY[name]
    labels = doc.get("labels") or {}
    cls = [str(c) for c in labels.get("classification") or []]
    cves = sorted({c.split(".", 1)[1].upper() for c in cls if c.lower().startswith("cve.")})
    if not cves:
        return None, "no CVE"  # the generic rules (.env, .git, uploads) repeat IRTEX's own rules
    if all(c in own_cves for c in cves):
        return None, "IRTEX has its own rule"
    sels, parts, dropped = {}, [], 0
    for top in doc["rules"]:
        before = dict(sels)
        p = cs_node(top, sels)
        if p is None:
            sels.clear(); sels.update(before)
            dropped += 1
        else:
            parts.append(p)
    if not parts:
        return None, "not in access logs"
    cond = " or ".join(parts)
    if cond.startswith("(") and len(parts) == 1 and cond.count("(") == 1:
        cond = cond[1:-1]
    det = dict(sels)
    det["condition"] = cond
    rid = "CS-" + name.upper().replace("VPATCH-", "")
    attack = sorted({"attack." + c.split(".", 1)[1].lower() for c in cls if c.lower().startswith("attack.t")})
    refs = ["https://github.com/crowdsecurity/hub/blob/master/appsec-rules/crowdsecurity/" + fname]
    refs += [str(r) for r in labels.get("references") or [] if str(r).startswith("http")]
    desc = str(doc.get("description") or labels.get("label") or name).strip()
    note = (" Converted from the CrowdSec appsec rule %s: the conditions an access log shows, "
            "checked on the logged URL as logged and URL-decoded." % name)
    if dropped:
        note += " %d branch(es) that need the body or other headers are left out." % dropped
    ix = {"id": rid, "category": "exploit", "owasp": "A06 Vulnerable Components", "cve": cves,
          "priority": 42, "response": {"success": "high", "error": "high", "other": "low"}}
    out = {"title": "CrowdSec %s" % (labels.get("label") or desc),
           "id": str(uuid.uuid5(NS, rid)), "status": "test",
           "description": desc + note, "author": "CrowdSec (converted by IRTEX)", "references": refs,
           "tags": attack or ["attack.t1190"], "logsource": {"category": "webserver"}, "detection": det,
           "falsepositives": ["A scanner that tries the request gets 404 answers: check the status and what the client did next"],
           "level": "high", "irtex": ix}
    return out, "converted"


def up_crowdsec(work):
    src = get_repo("crowdsecurity", "hub", "master", ["appsec-rules"], work)
    rd = os.path.join(src, "appsec-rules", "crowdsecurity")
    out = os.path.join(ROOT, "rules", "crowdsec")
    own = set()
    # only IRTEX's own rules count: a CVE that already has one is not imported twice
    rx = re.compile(r"(?i)cve[-_.](\d{4})[-_.](\d{4,7})")
    for dp, _, fs in os.walk(os.path.join(ROOT, "rules", "irtex")):
        for f in fs:
            if f.endswith((".yml", ".yaml")):
                try:
                    d = yaml.safe_load(open(os.path.join(dp, f), encoding="utf-8")) or {}
                except Exception:
                    continue
                for c in (d.get("irtex") or {}).get("cve") or []:
                    own.add(str(c).upper())
                for a, b in rx.findall(str(d.get("title", "")) + " " + " ".join(map(str, d.get("tags") or []))):
                    own.add("CVE-%s-%s" % (a, b))
    replace_dir(out)
    stats = {}
    for fn in sorted(os.listdir(rd)):
        if not fn.endswith((".yaml", ".yml")) or fn.startswith(CS_SKIP_PREFIX):
            continue
        try:
            doc = yaml.safe_load(open(os.path.join(rd, fn), encoding="utf-8"))
        except Exception:
            stats["unreadable"] = stats.get("unreadable", 0) + 1
            continue
        if not isinstance(doc, dict):
            continue
        rule, why = cs_convert(doc, fn, own)
        key = why.split(":")[0]
        stats[key] = stats.get(key, 0) + 1
        if rule:
            with open(os.path.join(out, rule["irtex"]["id"].lower() + ".yml"), "w", encoding="utf-8") as f:
                yaml.safe_dump(rule, f, sort_keys=False, allow_unicode=True, width=100000)
    with open(os.path.join(out, "_SOURCE.txt"), "w") as f:
        f.write("CrowdSec hub appsec rules, https://github.com/crowdsecurity/hub (appsec-rules/crowdsecurity), MIT. "
                "Converted rules: only the conditions an access log shows; rules that need the body, cookies, other "
                "headers or libinjection are left out, and so are CVEs that IRTEX has its own rule for.\n")
    log("crowdsec: " + ", ".join("%s %d" % (k, v) for k, v in sorted(stats.items())))


# --------------------------------------------------------------------- KEV ----
def up_kev(work):
    d = os.path.join(ROOT, "kev")
    os.makedirs(d, exist_ok=True)
    data = None
    if FROM_DIR and os.path.exists(os.path.join(FROM_DIR, "kev.json")):
        data = open(os.path.join(FROM_DIR, "kev.json"), "rb").read()
    for u in ([] if data else ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
              "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")):
        try:
            data = fetch(u)
            json.loads(data)
            break
        except Exception as e:
            log("kev: %s failed: %s" % (u, e))
    if not data:
        raise RuntimeError("no KEV source reachable")
    open(os.path.join(d, "known_exploited_vulnerabilities.json"), "wb").write(data)
    j = json.loads(data)
    log("kev: catalog %s, %d CVEs" % (j.get("catalogVersion"), j.get("count")))
    kev_coverage()


# The KEV catalog adds no detection by itself: a scan uses it to rate the rules that name a KEV
# CVE (title, tags, irtex.cve) and to raise a KEV exploit used by ransomware that got a 2xx. New
# KEV entries need new rules; kev/coverage.csv lists which web-facing entries have none yet.
WEB_CWES = {"CWE-22", "CWE-23", "CWE-24", "CWE-35", "CWE-36", "CWE-73", "CWE-74", "CWE-77", "CWE-78", "CWE-79", "CWE-88",
            "CWE-89", "CWE-91", "CWE-93", "CWE-94", "CWE-95", "CWE-96", "CWE-98", "CWE-113", "CWE-116", "CWE-200", "CWE-284",
            "CWE-285", "CWE-287", "CWE-288", "CWE-289", "CWE-290", "CWE-294", "CWE-306", "CWE-345", "CWE-352", "CWE-425",
            "CWE-434", "CWE-444", "CWE-470", "CWE-502", "CWE-552", "CWE-601", "CWE-611", "CWE-639", "CWE-640", "CWE-668",
            "CWE-697", "CWE-706", "CWE-798", "CWE-822", "CWE-829", "CWE-862", "CWE-863", "CWE-912", "CWE-913", "CWE-915",
            "CWE-917", "CWE-918", "CWE-1188", "CWE-1236", "CWE-1321", "CWE-1336"}
WEB_WORDS = re.compile(r"(?i)\b(web|http|https|url|uri|api|request|endpoint|servlet|portal|gateway|vpn|php|asp|jsp|java|cgi|"
                       r"rest|soap|graphql|login|authentication bypass|path traversal|directory traversal|sql injection|"
                       r"command injection|code injection|file upload|deserialization|server-side|ssrf|xxe|template|wordpress|"
                       r"plugin|exchange|sharepoint|confluence|jira|citrix|netscaler|fortios|fortigate|ivanti|f5|big-ip|"
                       r"vcenter|moveit|goanywhere|jenkins|gitlab|struts|spring|weblogic|tomcat|apache|nginx|iis|drupal|joomla|"
                       r"magento|laravel|coldfusion|zimbra|owa|outlook web|panorama|globalprotect|pan-os|sonicwall|"
                       r"management interface|web interface|admin interface|console)\b")
NOT_WEB = re.compile(r"(?i)\b(kernel|win32k|local privilege|privilege escalation vulnerability in windows|use-after-free in "
                     r"(chrome|chromium|webkit|firefox)|memory corruption in (chrome|webkit)|android|ios |macos|office|word|"
                     r"powerpoint|smbv|bluetooth|driver|firmware|baseband)\b")


def rule_cves(root):
    """CVE -> rule IDs, read from the rule files the way IRTEX does (irtex.cve, title, tags, path)."""
    out = {}
    rx = re.compile(r"(?i)cve[-_.](\d{4})[-_.](\d{4,7})")
    for dp, _, fs in os.walk(os.path.join(root, "rules")):
        for f in fs:
            if not f.endswith((".yml", ".yaml")):
                continue
            p = os.path.join(dp, f)
            try:
                doc = yaml.safe_load(open(p, encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(doc, dict):
                continue
            ix = doc.get("irtex") or {}
            rid = str(ix.get("id") or doc.get("id") or f)
            text = " ".join([str(doc.get("title", "")), " ".join(map(str, doc.get("tags") or [])), os.path.relpath(p, root)])
            cv = ix.get("cve") or []
            if isinstance(cv, str):
                cv = [cv]
            text += " " + " ".join(map(str, cv))
            for y, n in rx.findall(text):
                out.setdefault("CVE-%s-%s" % (y, n), set()).add(rid)
    return out


def kev_coverage(root=None, recent_days=180):
    root = root or ROOT
    p = os.path.join(root, "kev", "known_exploited_vulnerabilities.json")
    if not os.path.exists(p):
        log("kev coverage: no catalog at %s (run: irtex_update.py kev)" % p)
        return
    j = json.load(open(p, encoding="utf-8"))
    rules = rule_cves(root)
    since = (datetime.date.today() - datetime.timedelta(days=recent_days)).isoformat()
    rows = []
    for v in j.get("vulnerabilities", []):
        cve = v.get("cveID", "")
        text = " ".join(str(v.get(k, "")) for k in ("vendorProject", "product", "vulnerabilityName", "shortDescription"))
        cwes = set(v.get("cwes") or [])
        web = bool(cwes & WEB_CWES or WEB_WORDS.search(text)) and not NOT_WEB.search(text)
        ids = sorted(rules.get(cve, []))
        rows.append([cve, v.get("vendorProject", ""), v.get("product", ""), v.get("vulnerabilityName", ""), v.get("dateAdded", ""),
                     v.get("knownRansomwareCampaignUse", ""), "yes" if web else "no", "yes" if ids else "no", " ".join(ids)])
    rows.sort(key=lambda r: r[4], reverse=True)
    out = os.path.join(root, "kev", "coverage.csv")
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["CVE", "Vendor", "Product", "Name", "DateAdded", "Ransomware", "WebFacing", "HasRule", "Rules"])
        w.writerows(rows)
    web = [r for r in rows if r[6] == "yes"]
    cov = [r for r in web if r[7] == "yes"]
    gaps = [r for r in web if r[7] == "no" and r[4] >= since]
    with open(os.path.join(root, "kev", "coverage_gaps.txt"), "w", encoding="utf-8") as f:
        f.write("Web-facing KEV entries added since %s with no IRTEX rule yet (newest first).\n"
                "Write a rule for those your sites run (see README, Rules), then run irtex validate.\n\n" % since)
        for r in gaps:
            f.write("%s  %-11s %s %s: %s%s\n" % (r[4], r[0], r[1], r[2], r[3], "  [ransomware]" if r[5] == "Known" else ""))
    log("kev coverage: %d CVEs, %d look web-facing, %d of those have a rule (%d%%); %d added in the last %d days have none "
        "(kev/coverage.csv, kev/coverage_gaps.txt)" % (len(rows), len(web), len(cov), 100 * len(cov) // max(1, len(web)), len(gaps), recent_days))


def up_kevcoverage(work):
    kev_coverage()


# --------------------------------------------------------------------- ASN ----
def up_asn(work):
    src = get_repo("sapics", "ip-location-db", "main", ["dbip-asn"], work)
    d = os.path.join(ROOT, "iocs", "asn")
    os.makedirs(d, exist_ok=True)
    for v in ("ipv4", "ipv6"):
        s = os.path.join(src, "dbip-asn", "dbip-asn-%s.csv" % v)
        with open(s, "rb") as fi, gzip.open(os.path.join(d, "dbip-asn-%s.csv.gz" % v), "wb") as fo:
            shutil.copyfileobj(fi, fo)
    shutil.copy(os.path.join(src, "dbip-asn", "DBIP-LICENSE"), os.path.join(d, "DBIP-LICENSE"))
    log("asn: DB-IP ASN Lite written (IP to ASN data by DB-IP.com, CC BY 4.0)")


# ---------------------------------------------------------- offensive.agency ----
OA_URL = "https://www.offensive.agency/api/%s.txt"
# never turn a bare shared suffix into an indicator, whatever a future list holds
OA_TOO_WIDE = {"sslip.io", "nip.io", "xip.io", "my.id", "web.id", "eu.org", "com.br", "com.cn", "co.uk", "github.io",
               "vercel.app", "netlify.app", "herokuapp.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com",
               "workers.dev", "pages.dev", "trycloudflare.com", "ngrok.io", "ngrok-free.app", "duckdns.org"}


def oa_list(name):
    """One offensive.agency list (ips or domains): from --from-dir (never online then), else downloaded."""
    if FROM_DIR:
        for cand in (os.path.join(FROM_DIR, "offensive-agency", name + ".txt"), os.path.join(FROM_DIR, "offensive_agency_%s.txt" % name)):
            if os.path.exists(cand):
                log("using local copy " + cand)
                return open(cand, encoding="utf-8", errors="replace").read()
        raise RuntimeError("--from-dir has no offensive-agency/%s.txt" % name)
    data = fetch(OA_URL % name).decode("utf-8", errors="replace")
    if "<html" in data[:2000].lower():
        raise RuntimeError("%s.txt: got a web page, not a list" % name)
    return data


OA_HOSTS = "https://www.offensive.agency/api/v1/hosts?scope=all&limit=10000&fields=ip,first_seen,last_seen,agents,network,clusters,active"


def oa_hosts():
    """Every host offensive.agency has seen (whole history), with first/last seen days, agents,
    detection level and network type. From --from-dir (offensive-agency/hosts.json: a list of host
    records, or saved /api/v1/hosts pages) or downloaded page by page. None when unavailable."""
    if FROM_DIR:
        # hosts.json, or one file per saved page: hosts1.json, hosts2.json, ...
        d0 = os.path.join(FROM_DIR, "offensive-agency")
        cands = sorted(os.path.join(d0, f) for f in (os.listdir(d0) if os.path.isdir(d0) else []) if re.fullmatch(r"hosts\d*\.json", f))
        if not cands:
            return None
        out = []
        for cand in cands:
            log("using local copy " + cand)
            d = json.load(open(cand, encoding="utf-8-sig"))
            pages = d if isinstance(d, list) and d and isinstance(d[0], dict) and "data" in d[0] else [d]
            for p in pages:
                out.extend(p["data"] if isinstance(p, dict) and "data" in p else p)
        return out
    out, url, total = [], OA_HOSTS, None
    for _ in range(50):
        d = json.loads(fetch(url, timeout=300).decode("utf-8"))
        meta, data = d.get("meta", {}), d.get("data")
        if not isinstance(data, list):
            raise RuntimeError("hosts: unexpected answer")
        out.extend(data)
        total = meta.get("total", total)
        nxt = meta.get("next")
        if not nxt or not data:
            break
        url = "https://www.offensive.agency" + nxt if nxt.startswith("/") else nxt
    if total is not None and len(out) < total:
        raise RuntimeError("hosts: got %d of %d records" % (len(out), total))
    return out


def oa_host_row(h, today):
    """One IOC CSV row from a host record."""
    agents = h.get("agents") or [{"name": k, "slug": k, "level": v} for k, v in (h.get("tools") or {}).items()]
    net = h.get("network") or {"kind": h.get("kind", ""), "asn": h.get("asn", ""), "country": h.get("country", "")}
    names = ", ".join("%s %s" % (a.get("name") or a.get("slug", "?"), a.get("level", "")) for a in agents).strip()
    where = " ".join(x for x in (net.get("kind", ""), net.get("asn", ""), net.get("country", "")) if x)
    ctx = "; ".join(x for x in (names, where, ("cluster " + ",".join(h["clusters"][:2])) if h.get("clusters") else "",
                                 "no longer active" if h.get("active") is False else "") if x)
    level = "confirmed" if any(a.get("level") == "confirmed" for a in agents) else ("probable" if agents else "")
    fw = (agents[0].get("slug") or agents[0].get("name", "")).lower() if agents else ""
    return [h["ip"], "ip", "high" if level != "probable" else "medium", "offensive.agency", ctx, "", "",
            fw, h.get("first_seen", ""), h.get("last_seen", ""), net.get("kind", ""), level]


def up_offensiveagency(work):
    """Downloads the public lists of hosts that run an attack agent. Nothing about your logs is sent:
    a scan matches them locally. (The per-case lookup that sends IPs stays opt-in in the scanner.)"""
    today = datetime.date.today().isoformat()
    rows, ips, bad = [], [], 0
    try:
        hosts = oa_hosts()
    except Exception as e:
        log("offensiveagency: host records unavailable (%s), using the plain IP list (no dates)" % e)
        hosts = None
    for h in hosts or []:
        try:
            n = ipaddress.ip_address(h.get("ip", ""))
        except ValueError:
            bad += 1
            continue
        if n.is_private or n.is_loopback or n.is_reserved or n.is_unspecified or n.is_multicast:
            bad += 1
            continue
        rows.append(oa_host_row(h, today))
    for line in ([] if rows else oa_list("ips").splitlines()):
        v = line.split("#")[0].strip().split(",")[0].strip()
        if not v:
            continue
        try:
            n = ipaddress.ip_network(v, strict=False)
        except ValueError:
            bad += 1
            continue
        if n.is_private or n.is_loopback or n.is_reserved or n.is_unspecified or n.is_multicast or n.prefixlen < (16 if n.version == 4 else 32):
            bad += 1
            continue
        ips.append(str(n.network_address) if n.num_addresses == 1 else str(n))
    doms = []
    for line in oa_list("domains").splitlines():
        v = line.split("#")[0].strip().lower().rstrip(".")
        v = re.sub(r"^\w+://", "", v).split("/")[0].lstrip("*.")
        if not v:
            continue
        if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", v) or v in OA_TOO_WIDE or len(v) < 5:
            bad += 1
            continue
        doms.append(v)
    ips, doms = sorted(set(ips)), sorted(set(doms))
    ctx = "offensive.agency: runs an attack agent (list downloaded %s)" % today
    if not rows:
        rows = [[v, "network" if "/" in v else "ip", "high", "offensive.agency", ctx, "", "", "", "", "", "", ""] for v in ips]
    rows.sort(key=lambda r: r[0])
    if len(rows) < 100 or len(doms) < 10:
        raise RuntimeError("lists look truncated (%d IPs, %d domains): the old copy is kept" % (len(rows), len(doms)))
    iocdir = os.path.join(ROOT, "iocs")
    os.makedirs(iocdir, exist_ok=True)
    tmp = os.path.join(iocdir, ".offensive_agency.csv.tmp")
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["indicator", "kind", "confidence", "source", "context", "valid_from", "valid_until", "framework",
                    "first_seen", "last_seen", "network", "level"])
        w.writerows(rows)
    os.replace(tmp, os.path.join(iocdir, "offensive_agency.csv"))
    # domains: callbacks, SSRF targets and payload hosts show up in URLs and referrers
    out = os.path.join(ROOT, "rules", "offensiveagency")
    os.makedirs(out, exist_ok=True)
    alt = "|".join(re.escape(d) for d in sorted(doms, key=len, reverse=True))
    rx = r"(?i)(?:^|[^a-z0-9-])(?:%s)(?:$|[^a-z0-9.-]|\.(?:$|[^a-z0-9-]))" % alt
    rid = "OA-DOMAIN"
    doc = {"title": "Host of an attack agent (offensive.agency list) in a request", "id": str(uuid.uuid5(NS, rid)), "status": "test",
           "description": "A host from the offensive.agency domain list (%d hosts, downloaded %s) in the URL or the referrer: "
                          "a callback, SSRF target, payload host or agent console. Generated by irtex_update.py." % (len(doms), today),
           "references": ["https://www.offensive.agency/api/domains.txt"],
           "author": "offensive.agency (list), converted by IRTEX", "tags": ["attack.command-and-control", "attack.t1071.001"],
           "logsource": {"category": "webserver"},
           "detection": {"sel_url": {"c-uri|re": rx}, "sel_ref": {"cs-referer|re": rx}, "condition": "1 of sel_*"},
           "falsepositives": ["A listed host reused by something legitimate; check the host and the answer"],
           "level": "high", "irtex": {"id": rid, "category": "ioc", "fixed": True, "priority": 80}}
    with open(os.path.join(out, "oa-domain.yml"), "w", encoding="utf-8") as f:
        yaml.safe_dump(doc, f, sort_keys=False, allow_unicode=True, width=100000)
    with open(os.path.join(out, "_SOURCE.txt"), "w") as f:
        f.write("offensive.agency public data (%s, %s), downloaded %s. Data by ONYPHE, published by offensive.agency;\n"
                "free to use, please credit both. Subject to offensive.agency's terms.\n" % (OA_HOSTS.split("?")[0], OA_URL % "domains", today))
    dated = sum(1 for r in rows if r[8])
    log("offensiveagency: %d IPs (%d with first/last seen days, whole history) in iocs/offensive_agency.csv, %d domains (rules/offensiveagency/oa-domain.yml)%s"
        % (len(rows), dated, len(doms), ", %d skipped" % bad if bad else ""))


SOURCES = {"irtex": up_irtex, "sigmahq": up_sigmahq, "threatdefence": up_threatdefence, "crs": up_crs, "crowdsec": up_crowdsec, "kev": up_kev, "kevcoverage": up_kevcoverage, "asn": up_asn,
           "offensiveagency": up_offensiveagency}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sources", nargs="*", help="which sources (default: all)")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--root", help="IRTEX folder (default: the one this script is in)")
    ap.add_argument("--from-dir", help="use already downloaded sources from this folder (offline update)")
    a = ap.parse_args()
    global ROOT, FROM_DIR
    FROM_DIR = a.from_dir and os.path.abspath(a.from_dir)
    if a.root:
        ROOT = os.path.abspath(a.root)
    if a.list:
        for k in SOURCES:
            print(k)
        return
    todo = a.sources or list(SOURCES)
    bad = [s for s in todo if s not in SOURCES]
    if bad:
        sys.exit("unknown source: %s (try --list)" % ", ".join(bad))
    failed = []
    with tempfile.TemporaryDirectory(prefix="irtex-update-") as work:
        for s in todo:
            try:
                SOURCES[s](work)
            except Exception as e:
                log("%s FAILED: %s" % (s, e))
                failed.append(s)
    if failed:
        log("done with errors in: " + ", ".join(failed))
        sys.exit(1)
    log("done")


if __name__ == "__main__":
    main()
