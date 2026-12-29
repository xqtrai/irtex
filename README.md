# IRTEX

**Incident response triage for web access logs, built for AI agent attacks such as ARTEX.**

![version](https://img.shields.io/badge/version-0.3.0--alpha-orange)
![license](https://img.shields.io/badge/license-MIT-blue)
![platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)
![language](https://img.shields.io/badge/built%20with-Rust-b7410e)

**[Documentation](https://xqtrai.github.io/irtex/docs/)** · [Releases](https://github.com/xqtrai/irtex/releases) · [Blog](https://xqtrai.github.io/irtex/)

IRTEX reads web server and proxy access logs and points you to the requests and IPs worth your
time: what was tried, whether it worked, and what data left. You get a summary, a timeline, a report
for each of the worst IPs, CSV tables and JSON.

![IRTEX scans a folder of demo logs, ranks the worst IPs, and shows why one of them is critical and which webshells it used](docs/img/demo.gif)

**Try it** on synthetic logs with planted attacks. Unpack a
[release](https://github.com/xqtrai/irtex/releases), then in its folder:

```
python3 tests/gen_logs.py demo/logs
./irtex scan demo/logs -w -o demo/out        # Windows: .\irtex.exe
```

- **Rated by the answer.** One clear label per request, based on what was asked and on how the server
  answered.
- **Behaviour per IP.** 38 checks for data theft, enumeration, password spraying, webshells and AI
  agent patterns.
- **Open rules.** Sigma format, from IRTEX, ThreatDefence, CrowdSec, SigmaHQ and OWASP CRS, with CISA
  KEV flags and offensive.agency's list of hosts that run attack agents.
- **Fast and light.** Millions of requests in seconds, within a memory limit, so it can run next to
  other work.
- **Safe for evidence.** Read-only on logs, offline by default, and an audit log with SHA-256 of every
  file read and written.

> **This is an alpha release (0.3.0).** Option names and output columns can still change before 1.0.
> Confirm findings on the affected hosts.

**Used IRTEX on a case?** [Tell me what worked and what didn't](https://github.com/xqtrai/irtex/issues),
without case details. If it helped you, a star helps others find it.

## Quick start

```
irtex scan /cases/web01/logs                       # wizard: pick rules, levels, top IPs, intel
irtex scan /cases/web01/logs -w -p core            # no questions
irtex scan /cases/web01/logs -w -p essential       # only the most important outputs
irtex scan /cases/web01/logs -w --json             # also JSON for a SIEM or a notebook
irtex scan logs -w --ip 203.0.113.7,198.51.100.0/24 --from 2026-12-01 --to "2026-12-03 12:00"
irtex scan D:\inetpub\logs -w --resources min      # on a busy server: one core, lowest priority
irtex scan /cases/archive.zip -w -p quick           # rules only: a fast timeline of every match
irtex validate                                     # prove every rule and log format works
```

Start with `summary.txt`, then open `timeline.csv` in a timeline viewer or a spreadsheet.

**Install.** Download the bundle for your system from the releases page and extract it. The
binary sits next to its `rules/`, `config/`, `iocs/` and `kev/` folders. Nothing else is needed to
scan. The updater (`tools/irtex_update.py`) needs Python 3.8+ and PyYAML.

## Documentation

| Document | What |
|---|---|
| [Documentation page](https://xqtrai.github.io/irtex/docs/) | How to use IRTEX: installation, every option, every output, working through a case |
| This README | Features, outputs, rules, intelligence, options |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, pipeline, detection engine, rating, diagrams |
| [docs/SOURCES.md](docs/SOURCES.md) | Rule and intelligence sources, and the reporting behind the detections |
| [docs/TESTING.md](docs/TESTING.md) | Synthetic test logs: generate, scan, validate |
| [docs/SCENARIOS.md](docs/SCENARIOS.md) | The attacks planted in the test logs and the expected results |
| [CHANGELOG.md](CHANGELOG.md) | What each release changed |
| [NOTICE.md](NOTICE.md) | Third-party content and licences |

## What it does

1. **Reads every log.** It finds log files under the folders you give, reads `.gz .bz2 .xz .zst .zip`
   by their magic bytes (zips from Windows Explorer and 7-Zip, compressed logs inside a zip, zips
   inside a zip), and detects the format per line. Supported formats:
   - IIS W3C, IIS HTTPERR
   - Apache/Nginx common, combined and vhost_combined (also with a syslog prefix, XFF and request time)
   - Apache custom ISO-time format
   - JSON (nginx, caddy, traefik, Cloudflare, GCP, Azure, ECS field names)
   - AWS ALB, Classic ELB, CloudFront
   - HAProxy
   - Zeek http.log (TSV with its `#fields` header, or JSON)
   - delimited files (`|`, tab, `;`, `,`) whose first line names the columns, and any other
     delimited layout you describe (see [Custom log formats](#custom-log-formats))
2. **Runs the rules.** Each distinct URL, user agent, referrer and so on is tested once, against all
   rules at the same time. URLs are tested both as logged and fully
   URL-decoded, so double encoding is caught.
3. **Rates by the server's answer.** The answer to each request is classed as SUCCESS, SOFT-404,
   REDIRECT, DENIED, NOT-FOUND, REJECTED, SERVER-ERROR or UNKNOWN.
   - A probe answered 404/403, or with the site's catch-all page, drops to LOW.
   - The same request answered 2xx keeps its level.
   - A KEV exploit known from ransomware that got a real answer goes one level up.
   - Rules that test only the client (user agent, IP) or the status code keep their level.
4. **Finds default pages (soft 404s).** A 2xx answer of exactly the same size for 20+ different
   paths in 5+ top folders, on the same host, is the catch-all page: SPA fallback, CMS "not found"
   page, login page. The same applies to pages whose size grows with the URL they echo back. These
   answers are marked SOFT-404, are not counted as success, and are left out of data volumes
   (`default_pages.csv`).
5. **Checks behaviour per IP.** Each IP gets the checks below (38 in all, with KEYWORD for `--keyword`;
   thresholds in `config/irtex.yaml`):

   | Group | Checks |
   |---|---|
   | Exfiltration | EXFIL-VOLUME, LARGE-ANSWER (20x the path's usual size), BIG-RESPONSE, BULK-DOWNLOAD, API-HARVEST, GIT-DUMP |
   | Collection | SEQ-ENUM (IDOR walking), PAGINATION-SCRAPE, SECRET-HUNT (5+ searches for passwords or keys through the app's own search) |
   | Agents | AGENTIC-PATTERN, UA-FAMILIES, AI-AGENT-ATTACK, APP-RECON, ADAPTIVE-RETRY (a 4xx fixed into a 2xx by changing a parameter, such as `api-version`), MULTI-STAGE (enumeration, attack and logon in one 10-minute window), JS-HARVEST (every JS chunk pulled to extract API routes), MASS-SEND (a notification or mail function driven in bulk), INTENT-IDS (ARTEX/Cairn task numbers i<N> in URLs, user agents or user names; shared IDs link rotating IPs into one cluster), REFUSED-SWEEP (20+ URLs refused 401/403/405/429 in 5 minutes), METHOD-SWEEP (5+ HTTP methods on one URL in 10 seconds), XFF-ROTATION (forged X-Forwarded-For on almost every request, with `--client c-ip`) |
   | Accounts | ATTACKER-SIGNUP, ACCOUNT-ABUSE, LOGIN-AFTER-FAIL, AUTH-FAIL, SPRAY-RHYTHM |
   | Exploitation and webshells | SQLI-TIME (the answer took as long as the payload asked), ATTACKER-ONLY (a script answered 2xx to no other IP), SHELL-SERIES (new scripts whose names differ only by a number: one short-lived shell per command), IIS2BLEED-SEQ (an 8.3 short-name request, then a 206 answer to the same IP: CVE-2026-145705) |
   | Scanning | RECON-404, HIGH-RATE, UA-ROTATION, SCAN-BURST (100+ paths and 50+ 4xx in one minute, Microsoft's ARTEX threshold) |
6. **Matches threat intelligence.** IPs are checked against IOC lists (`iocs/`, `--ioc-file`)
   and an ASN database. Only an exact IP match can be HIGH or CRITICAL; a network, a neighbour or
   an ASN is context and never raises an IP above MEDIUM:

   | Match | Level |
   |---|---|
   | Exact IOC IP | CRITICAL, one level less for each of the reasons below, never below LOW |
   | Inside an IOC network (RANGE) | MEDIUM if the IP attacked by itself, else LOW |
   | Same /24 as an IOC IP (NEIGHBOR) | LOW if the IP attacked by itself, else INFO |
   | Same ASN as an IOC IP | LOW if the IP attacked by itself and the ASN is not a big cloud or hoster (`config/shared_asns.txt`), else INFO |

   An exact match loses one level for each of these:
   - the source rated the indicator medium or low (a Tor exit, a "probable" agent detection);
   - the host was listed for `ioc_long_lived_days` (30) or more between its first and last
     sighting: a long-running host is more often a regular scanner than a one-off attack box;
   - the activity in the logs ended more than `ioc_window_days` (30) before the indicator's first
     sighting, or began more than 30 days after its last one;
   - the activity falls outside the indicator's `valid_from` / `valid_until`.

   A shared CDN address is capped at LOW. The thresholds are in `config/irtex.yaml`. The `IOC`
   column holds a short text (`EXACT offensive.agency`, `RANGE 203.0.113.0/24`); the details,
   including first and last seen, are in the IP finding and in `ip_summary.csv` (`IOCDetail`).
7. **Aggregates per IP and ranks.** Each IP gets a level, a score, and a cluster of related IPs. IPs
   are linked by the same specific attack request, a rare user agent that is not a tool's default,
   the same rarely used script answered 2xx (a webshell reached again from a new address), or the
   same /24.
8. **Writes the outputs** (below), including a report and a timeline for each of the top IPs.

## Architecture

```mermaid
flowchart LR
    LOGS["Web access logs"] --> RD["Reader and parsers<br/>15 layouts + custom"]
    RD --> EV[("Events")]
    RULES["rules/ + kev/"] --> DE["Detection engine"]
    EV --> DE --> AN["Analysis<br/>answer class, soft 404,<br/>behaviour checks"]
    IOCS["iocs/"] --> TI["Threat intel"] --> AG
    AN --> AG["IP aggregation<br/>level, score, clusters"]
    AG --> OUT["summary, timeline, IP reports<br/>CSV tables, JSON, audit log"]
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains every component, with diagrams of the scan
pipeline, the detection engine, how a request gets its level, IP aggregation, updates and the
JSON consumers.

## Output

| File | What |
|---|---|
| `summary.txt` | Overview, top IPs, watched IPs (`--ip`), affected domains and endpoints, activity over time (hour or day bars), key events of the worst IPs, data exfiltration, AI agent activity, rules across IPs, webshells, clusters, default pages, stacking highlights |
| `timeline.csv` | Flagged requests (level ≥ `--min-level`), every request of IOC-matched IPs, and IP findings (`Kind` = `ip-finding`), in time order. UTF-8 with BOM, so timeline viewers and spreadsheets read it right. `--full-timeline` writes every request. |
| `ip_summary.csv` | One row per flagged IP: level, score, cluster, IOC, ASN, findings, top rules, answers by class, real data bytes, URLs, user agents, accounts |
| `detections_by_rule.csv` | Each rule with requests per answer class (did it work?), IPs, KEV, OWASP, ATT&CK, author |
| `response_stats.csv` | Answers by status code, soft 404s apart |
| `default_pages.csv` | Catch-all page sizes per host |
| `clusters.csv` | Groups of related IPs |
| `stacking/` | Long tails and top talkers: `user_agents`, `methods`, `hosts`, `referers`, `paths_2xx`, `extensions_2xx`, `errors_5xx_paths`, `rare_scripts_2xx`, `hours`, `top_talkers` |
| `ips/NNN_<ip>/` | `report.txt` and `timeline.csv` for each top IP |
| `affected.csv` | Every host and endpoint that got MEDIUM+ requests: worst level, alerts, how many were answered 2xx, IPs, top IPs and rules, first and last time |
| `activity.csv` | One row per hour: requests, flagged requests by level, attacking IPs, top IPs and rules |
| `audit.log` | What was checked and how: IRTEX version and build, command, settings, rule and config digests, IOC files, every log file read (size, time, SHA-256, lines, formats; for a zip, every member with its size and SHA-256 as unzipping writes it), the first lines that could not be read, files found but not read, and every output with its SHA-256 |
| `files.csv` | The log files read, one row each, for a spreadsheet |

With `--json` IRTEX also writes `json/` (see [JSON output](#json-output)).

With `-p essential` or `--brief` IRTEX writes only `summary.txt`, `timeline.csv` (HIGH and above),
`ip_summary.csv` (MEDIUM and above), `affected.csv`, `activity.csv`, 10 IP reports, `audit.log` and
`files.csv`.

The per-IP report has these sections:

- assessment
- key findings
- attack phases
- activity by hour
- accounts
- data sent (folders, files and single answers of 1 MB or more, with catch-all pages separated)
- user agents
- scripts it ran and who else did
- indicators
- related IPs
- all findings by rule
- next steps

The timeline columns are, most important first:
`Timestamp, Level, ClientIP, Method, Host, URL, Status, Response, Bytes, RuleTitle, RuleID,
UserAgent, IPLevel, IOC, Category, User, Referer, MoreRules, Note, Extra, IPFindings, ASN,
TimeTaken, XFF, CVE, OWASP, Ruleset, Kind, LogFile, Line`. `Extra` holds the important fields of
custom formats and Zeek (`name=value; ...`).

The label is the matching rule with the highest level, then priority (IRTEX > ThreatDefence > CrowdSec >
SigmaHQ > CRS; rules with a CVE first), then phase (ioc, webshell, exfil, collection, exploit, creds,
agentic, c2, recon). Every other match is in `MoreRules` as `ID(level)`.

In the timeline, group by `ClientIP` or `RuleTitle`, filter `Level` and `Response`, and use
`IPLevel` / `IPFindings` to see the IP's overall picture on every row.

## JSON output

`--json` (or "yes" to the wizard question) writes the results as JSON as well, for a SIEM
(Elastic, OpenSearch, Splunk), a notebook or a custom interface. The files are newline-delimited
JSON (one object per line). Field names follow the Elastic Common Schema where one exists
(`@timestamp`, `source.ip`, `url.original`, `http.response.status_code`, `user_agent.original`,
`rule.id` ...). The rest are under `irtex.*`. Keys are flat dotted names, empty values are left
out, numbers are numbers, and times are ISO 8601 UTC.

| File | One object per | Matches |
|---|---|---|
| `json/events.ndjson` | flagged request (`event.kind: request`) or IP finding (`event.kind: finding`), in time order | `timeline.csv` |
| `json/ips.ndjson` | IP: level, score, IOC, ASN, findings with details, rules with hits, answers, data bytes, user agents, methods, hosts, accounts | `ip_summary.csv` |
| `json/rules.ndjson` | rule that fired: requests per answer class, IPs, KEV, OWASP, ATT&CK, author, references | `detections_by_rule.csv` |
| `json/affected.ndjson` | host or endpoint hit at MEDIUM or above | `affected.csv` |
| `json/activity.ndjson` | hour: requests, flagged by level, attacking IPs, top rules | `activity.csv` |
| `json/clusters.ndjson` | cluster of related IPs | `clusters.csv` |
| `json/responses.ndjson` | status code and answer class | `response_stats.csv` |
| `json/default_pages.ndjson` | catch-all page size per host | `default_pages.csv` |
| `json/scan.json` | the run: version, settings, counts, formats, levels, top IPs, files with SHA-256 | `audit.log` |

JSON is written in full also with `--brief`. A request in `events.ndjson` looks like this
(shortened):

```json
{"@timestamp":"2026-12-02T02:00:00Z","event.kind":"request","irtex.level":"high","event.severity":3,
 "source.ip":"203.0.113.50","source.as.number":64500,"irtex.ip_level":"critical",
 "irtex.ioc":"EXACT offensive.agency","irtex.ip_findings":["IOC-IP","AGENTIC-PATTERN","SEQ-ENUM","EXFIL-VOLUME"],
 "http.request.method":"GET","url.domain":"shop.example.com","url.original":"/zzz-nonexistent-7731",
 "http.response.status_code":200,"irtex.response":"SOFT-404","http.response.bytes":5123,
 "user_agent.original":"python-requests/2.32.3","rule.id":"ARTEX-INTENT","rule.category":"agentic",
 "irtex.more_rules":[{"id":"ARTEX-PROBE","level":"high"},{"id":"RECON-404","level":"medium"}],
 "log.file.path":"/cases/web01/shop_access.json.log","irtex.log_line":21750,"irtex.log_format":"JSON access log"}
```

`event.severity` is 0 (informational) to 4 (critical). `irtex.response` is the answer class
(SUCCESS, SOFT-404, REDIRECT, DENIED, NOT-FOUND, REJECTED, SERVER-ERROR, UNKNOWN).

**In a notebook:**

```python
import pandas as pd
ev  = pd.read_json("irtex-out/json/events.ndjson", lines=True)
ips = pd.read_json("irtex-out/json/ips.ndjson", lines=True)
ev[ev["irtex.level"].isin(["high", "critical"])].groupby(["source.ip", "rule.id"]).size()
ips[["source.ip", "irtex.level", "irtex.score", "irtex.data_bytes", "irtex.ioc"]].head(20)
```

**Into Elasticsearch or OpenSearch** (one index per file; the bulk API needs an action line per
document):

```
jq -c '{"index":{}}, .' irtex-out/json/events.ndjson > bulk.ndjson
curl -s -H 'Content-Type: application/x-ndjson' -XPOST 'https://elastic.example:9200/irtex-events/_bulk' --data-binary @bulk.ndjson
```

Any log shipper or SIEM input that reads newline-delimited JSON can take the files as they are.

## Rules

```
rules/
  irtex/          irtex rules: attacks and CVEs, exfiltration and collection,
                  OWASP gaps, AI agent patterns (Gambit, ThreatDefence hunts), CISA KEV web CVEs,
                  campaigns/ (operations that reuse one payload across many exploits: TDGate)
  threatdefence/  github.com/ThreatDefence/agentic-attack-detections (Sigma web/proxy rules, plus
                  rules generated from its indicators)
  crowdsec/       CrowdSec appsec virtual patches for CVEs, converted: only rules whose
                  conditions an access log shows (URL, query, method, user agent, referrer)
  sigmahq/        SigmaHQ web rules (web, emerging threats, threat hunting)
  crs/pl1, pl2    OWASP Core Rule Set, converted to Sigma (rules that fit a log line)
  local/          yours (any folder name works; it becomes the ruleset name)
kev/              CISA KEV catalog (adds KEV and ransomware flags to rules with a CVE)
iocs/             IOC lists (*.csv, *.json, *.txt) and asn/ (DB-IP ASN Lite)
config/           irtex.yaml, profiles.yaml, level_tuning.txt, exclude_rules.txt,
                  noisy_rules.txt, shared_asns.txt
```

Rules are Sigma YAML (`logsource: category: webserver` or `proxy`). The supported modifiers are
`contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `cased`, `exists`, `gt/gte/lt/lte`,
`base64`, `base64offset` and `windash`. Conditions support `and`, `or`, `not`, parentheses, and
`1 of`, `all of`, `N of`, `them` and wildcards. Fields: the URL (`c-uri`, `cs-uri-stem`,
`cs-uri-query`), user agent, referrer, host, method, status, `sc-substatus`, `sc-win32-status`,
user, client IP, X-Forwarded-For, bytes and time taken (Sigma, ECS and common log names are
accepted for each).

An optional `irtex:` block adds what Sigma lacks:

```yaml
irtex:
  id: SQLI-TIME-HEAVY        # short ID shown in the timeline (default: the file name)
  category: exploit          # ioc webshell exfil collection exploit creds agentic c2 recon info
  owasp: A03 Injection
  cve: [CVE-2024-4577]
  priority: 60               # label tie-break
  fixed: true                # level does not depend on the answer
  formats: [iis]             # only for these log formats
  response:                  # level per answer class (success, softpage, redirect, denied,
    success: critical        # notfound, rejected, error, unknown, other)
    error: high
    other: low
```

List the rules a profile selects with `irtex list-rules -p core`. List the profiles with
`irtex list-profiles`:

| Profile | Rules |
|---|---|
| `essential` | MEDIUM and above from IRTEX + ThreatDefence + CrowdSec + SigmaHQ, brief output (the most important outputs only) |
| `core` | IRTEX + ThreatDefence + CrowdSec + SigmaHQ (recommended) |
| `quick` | the core rules only, without the behaviour checks: timeline, rule table and summary, little memory (see [Big cases and live servers](#big-cases-and-live-servers)) |
| `coreplus` | core + CRS paranoia level 1 |
| `all` | everything: CRS paranoia level 2, proxy rules, noisy rules |
| `agentic` | agentic, exfil, collection, webshell, creds, c2, ioc categories |
| `exfil` | exfil, collection, webshell, ioc categories |
| `owasp` | rules mapped to the OWASP Top 10 |
| `kev` | rules whose CVE is in the CISA KEV catalog |

Add your own profiles in `config/profiles.yaml`. You can change rule levels
(`level_tuning.txt`), turn rules off (`exclude_rules.txt`) or mark them noisy
(`noisy_rules.txt`) without editing the rules.

### Reporting behind the agent detections

| Source | What IRTEX took from it |
|---|---|
| Google GTIG / Mandiant, "ARTEX and friends" (2026-11) | SHELL-SERIES (5-digit run numbers in dropped files), SQL-IN-PARAM and DB-FILE-WRITE (SQL through an app API, MySQL log written to a .jsp), KUDU-SCM, MASS-SEND, burst timing |
| Microsoft, agentic AI and exposed secrets (2026-11-05) | ADAPTIVE-RETRY (400 then 200 after changing `api-version`), UA-SHELL-CMD, APPSVC-TOKEN, IOC IPs 199.19.77.84/.18, 65.87.223.26, 157.22.126.128 |
| Microsoft, ARTEX for defenders (2026-11-25) | SCAN-BURST threshold, `artex-enrich/` and `norma/` user agents, tool defaults, incrementing webshells, webhook.site delivery |
| ARTEX source and defence guide (jiwoochris/artex-global) | MULTI-STAGE (guide 4.2), JS-HARVEST (api-recon skill), `spa-api-recon` user agents |
| ThreatDefence agentic-attack-detections | rules and indicators, refreshed with `tools/irtex_update.py threatdefence` |
| DIVD-2026-00014 forensics report (Merlon) | ARTEX-INTENT-FILE (loot written to the web root and downloaded: i13129_users.jsonl, i93_<hex>.out), SECRET-SEARCH / PASSWORD-SEARCH / SECRET-HUNT (ticket search for id_rsa, secret_key_base...), PLUGIN-UPLOAD (Zammad package, Atlassian plugin), zz markers and fake accounts in ARTEX-INTENT, IOC 98.98.124.175 |
| Wiz, Intent IDs (2026-12) and Agentic attacks in the wild | ARTEX-INTENT and INTENT-IDS (i<N> with an anchor word; linking rotating IPs), 74 IOC IPs with their role and dates |
| thelocalh0st, Manifold, Gabriel Abdelgawad, ThreatDefence article | TESTER-UA (authorized-pentest/..., ArtExVerify/1.0), REFUSED-SWEEP, METHOD-SWEEP, XFF-ROTATION (Eye Security case), rate-limit hopping |
| VulnCheck, Hunting for ARTEX (2026-12) | `artx` markers in ARTEX-PROBE, ARTEX-INTENT and ARTEX-UA (echo markers, result files, Ray job names, user agents), the `ai-mass-rce` user agent |
| Unit 42, CERT Polska, FBI FLASH 261113, Okta, InfraWatch, Aikido, Andrew Baker | IOC IPs (Unit 42), user agents already covered (Mozilla/5.0 (ARTEX), CyberStrikeAI-WebShell), context for levels |
| Raven-Gt ai-agent-attack-signatures (MIT part), Cyfar | AI-PENTEST-SIGNATURE (RedAmon, Zen-AI-Pentest user agents, Cybermes not-found canary), RECON-WORD-UA |
| Bitdefender, Microsoft, Elastic Security Labs, responder.training (NemesIIS, 2026-12) | NemesIIS rules above; ARTEX and other agentic frameworks drove part of the wave (Bitdefender: about one in seven victims, the first ARTEX-style deployment 4 h 25 min after the first exploit) |

### New vulnerabilities

| Vulnerability | Rules | What they look for |
|---|---|---|
| NemesIIS, CVE-2026-142748: pre-auth RCE in ASP.NET on .NET Framework (IIS), disclosed 2026-12-08, in CISA KEV | NEMESIIS-BREAKOUT, NEMESIIS-VB-CODE, NEMESIIS-PATH, NEMESIIS-CARRIER, NEMESIIS-MARKER, NEMESIIS-STAGER, NEMESIIS-READBACK | The `#ExternalSource` breakout in the URL (the logic of Microsoft's Azure WAF rule v4.0: ASCII, typographic and full-width quotes, Unicode white space, ` _` line continuation, `&H` line numbers, a `'` or `REM` comment before the line break), a typographic quote with a later U+2028 (VulnCheck), VB.NET code in the URL, the path tricks (padded `/..%20/` or `/.../` paths, a cookieless segment ending in `/..` before the query), the WinSxS `aspnet_webadmin` carrier page, scanner markers and the GuardRepair block, stager hosts and payloads reported by Bitdefender, Elastic and Velociraptor, and the read-back of `o_xxxxxx.txt` command output. A 500 or 200 answer is CRITICAL (the request reached the compiler); a 404, 403 or an HTTP.sys 400 is MEDIUM. Read both the W3C logs and `C:\Windows\System32\LogFiles\HTTPERR`: HTTP.sys refuses most attempts before IIS logs them. |
| CVE-2026-105519: IIS access-restriction bypass, out-of-band update 2026-12-10, exploited, in CISA KEV | IIS-COOKIELESS-BYPASS | A cookieless `/(X(A))/` token with a `..` segment that ends where the query starts (`/..?\..\`), as in Microsoft's interim Azure WAF rule and Sentinel hunt. A 200 answer is CRITICAL: the protected page answered. The exploit leaves nothing on disk. |
| IIS2Bleed, CVE-2026-145705: HTTP.sys over-read on multi-range requests (HTTP/2, HTTP/3) that leaks web.config and its machine key | IIS2BLEED-SHORTNAME, IIS2BLEED-NOACCESS, behaviour IIS2BLEED-SEQ | A request for the 8.3 short name of a config file (`WEB~1.CON`), a 206 answer with Win32 status 998, and the same IP getting a 206 within 5 minutes of a short-name request. Needs `sc-win32-status` for the 998 check (logged by default). |
| Machine-key theft after any of the above | MACHINEKEY-ACCESS | Code in the URL that reads `machineKey`, `validationKey`, `AutoGenKeys` or web.config through `GetSection`, `WebConfigurationManager`, `ReadAllText` or reflection (Elastic's access-log hunt). A stolen key keeps working after the patch: rotate it. |
| TDGate (one operator, many exploits: cPanel, NetScaler, Ivanti Sentry, Docker APIs, NemesIIS and more) | TDGATE-DELIVERY, TDGATE-BEACON (proxy logs, profile `all`) | The delivery command whatever the exploit: the `/Q1fc8a9OCb7AsC6f/dl/<uuid>` path token piped into a shell, `TD_PROJ=... sh`, the operator server's loader URLs, the token in a Base64 blob, the runner's `echo TD...$((a+b))` proof, and the C2 hosts; in proxy logs, the agent's gate, stage and hit beacons (Cyfar). |

### Updating rules and intelligence

```
python3 tools/irtex_update.py                  # irtex sigmahq threatdefence crs crowdsec kev asn offensiveagency
python3 tools/irtex_update.py irtex            # only IRTEX's own newest rules
python3 tools/irtex_update.py crs kev          # some of them
python3 tools/irtex_update.py kevcoverage      # only the KEV coverage report, no download
python3 tools/irtex_update.py --from-dir DIR   # offline, from copies you downloaded
```

The update script needs Python 3.8+, PyYAML and git (it falls back to GitHub tarballs). It is the
only part that goes online. A scan never does, unless you ask for the offensive.agency lookup.
Run `irtex validate` after an update: it shows at once if a new rule cannot fire.

**IRTEX's own rules between releases.** New detections, such as rules for a vulnerability exploited
this week, are published in this repository before the next release. `irtex_update.py irtex`
replaces `rules/irtex/` and `iocs/irtex_builtin.csv` with the newest versions. It checks each rule
with the `irtex` binary next to `rules/`: a rule written for a newer IRTEX that this version cannot
load keeps its installed copy (or is left out if it is new), and the script says which. The
previous files are kept in `backup/irtex-<date>/`; copy them back to undo the update. Keep rules of
your own in `rules/local/`, never in `rules/irtex/`, which the update replaces. In a git clone of
this repository the `irtex` source does nothing: use `git pull`.

### What the CISA KEV catalog does

The KEV catalog is **not a detection source by itself**. It lists CVEs that are exploited in the
wild, but not what an exploit looks like in a log, so syncing it adds no rule. A scan uses it to:

- mark the rules that name a KEV CVE (title, tags or `irtex.cve`) with KEV and ransomware flags, in
  the timeline (`CVE`), `detections_by_rule.csv` and the reports;
- raise a ransomware-linked KEV exploit that was answered 2xx by one level;
- select the `kev` profile (rules whose CVE is in the catalog).

New detections come from rules. Most arrive with the rule sources: SigmaHQ's emerging-threats
rules, ThreatDefence, CrowdSec and CRS. For the rest, the updater writes a coverage report after every KEV
sync:

- `kev/coverage.csv`: every KEV CVE, whether it looks web-facing (by its CWE and description),
  and the IRTEX rules that cover it;
- `kev/coverage_gaps.txt`: web-facing KEV entries of the last 180 days with no rule yet, newest
  first.

A good routine: update before each case (`irtex_update.py`), read `coverage_gaps.txt` for products
your sites run, write rules for those under `rules/local/` (the KEV entry's vendor advisory usually
names the vulnerable path), and run `irtex validate`.

## offensive.agency

offensive.agency publishes data by [ONYPHE](https://www.onyphe.io); both ask to be credited.

**Public lists (recommended, nothing is sent).** `tools/irtex_update.py` downloads offensive.agency's
public lists of hosts that run an attack agent, like any other source:

```
python3 tools/irtex_update.py offensiveagency     # also part of a plain `irtex_update.py`
```

| List | Becomes | In a scan |
|---|---|---|
| `api/v1/hosts` (all hosts, whole history) | `iocs/offensive_agency.csv` with agent, confidence, network, first and last seen | exact IP CRITICAL, lowered for long-running hosts, activity far from the sightings, "probable" detections and CDN addresses; ranges and neighbours only as context (see the IOC table above) |
| `api/domains.txt` | `rules/offensiveagency/oa-domain.yml` (OA-DOMAIN) | HIGH when a listed host is in the URL (also URL-encoded in a parameter) or the referrer: callbacks, SSRF targets, payload hosts, agent consoles |

The download sends nothing about your logs; the scan matches locally.

**Bundled snapshot.** Each IRTEX release ships a snapshot of these lists (`iocs/offensive_agency.csv`
and `rules/offensiveagency/oa-domain.yml`; the 0.3.0-alpha snapshot is from 2026-12-24), so a scan
matches known agent hosts even if you never run the updater. The lists change daily, so run
`irtex_update.py offensiveagency` before a case for the newest entries. Offline: put the `api/v1/hosts`
pages (`hosts1.json`, `hosts2.json`, ...; follow `meta.next`), or `ips.txt`, and `domains.txt` in `DIR/offensive-agency/` and run
`irtex_update.py offensiveagency --from-dir DIR`.
The lists are refreshed often, so update before each case.

**Live lookup (opt-in).** The lookup API answers which of up to 10,000 IPs, networks or domains run
an agent, including ones not on the public lists yet. It sends the IPs from your logs to that service,
so it is **off by default**. You have two ways to use it:

```
# irtex sends the public client IPs itself (curl, 10,000 per call), answers kept in <out>/intel/
irtex scan logs -w --lookup-offensive-agency

# or export the IPs (worst first), look them up yourself, and load the answers
irtex scan logs -w --export-ips ips.txt
curl -s https://www.offensive.agency/api/v1/lookup --data-binary @ips.txt > oa.json
irtex scan logs -w --ioc-file oa.json
```

Answers are read as JSON: every IP or network in them becomes an IOC, with the other fields of its
object as context. CSV and plain lists also work. Put files you want on every scan in `iocs/`.

## Focused scans

| Option | Meaning |
|---|---|
| `--from`, `--to` | Only requests in this time window, UTC: `2026-12-01`, `"2026-12-01 10:00"`, `2026-12-01T10:00:00Z`. A bare date in `--to` means the end of that day. The behaviour checks see only the window. |
| `--ip`, `--ip-file` | Check only these IPs or networks (CIDR): every request of theirs goes to the timeline, each gets a report, the tables list only them, and `summary.txt` says which were not seen at all. The rules and checks still run on all requests, so findings that compare IPs stay right. |
| `--keyword`, `--keyword-file` | Flag requests that contain these words (case-insensitive) in the URL (as logged and decoded), user agent, referrer, user, host or the extra fields. Matches get rule KEYWORD at `--keyword-level` (default high). |

For example, the requests of one attacker IP in a two-day window, with their session marker:

```
irtex scan logs -w --ip 203.0.113.7 --from 2026-12-01 --to 2026-12-02 --keyword probe7731
```

## Big cases and live servers

IRTEX is often run on the server whose logs it reads, next to services that must keep running.
So a scan uses only part of the machine by default, and never more memory than its limit:

| `--resources` | Cores | Priority | Memory limit |
|---|---|---|---|
| `min` | one | lowest CPU and disk priority | a quarter of the RAM free at start |
| `standard` (default) | half | below-normal CPU, low disk priority | half of the RAM free at start |
| `max` | all | normal | 90% of the RAM free at start |

The results are the same at every level; only the time differs. `--max-memory 4G` sets a limit of
your own and `--threads N` the number of worker threads. On Windows, `min` and `standard` also give
the scan low memory priority, so Windows takes memory back from IRTEX before other programs.

When a scan reaches its limit, it stops cleanly instead of pushing the machine into swapping. It
writes audit.log (the files found and how far it got), says about how much memory the whole scan
would need, and suggests what to do: `--rules-only`, a higher level, or fewer files per scan.
The limit counts the memory IRTEX really holds in RAM (on Windows, the working set Task Manager
shows). A scan at one of the levels also stops when other programs leave the machine almost out of
free RAM (under 3% of the RAM, at most 1 GB). On Windows every scan also stops when the system is
close to running out of memory to hand out.

**Status line.** While it runs, IRTEX shows one line with the stage, the memory in use (and its
limit) and the time left:

```
[#####.......]  41%  reading 4.1 GB of 10.0 GB  RAM 2.3 GB of 7.5 GB  about 3 min left
```

In a narrow window the memory limit, the bar and then the memory are left out; the time left
always shows. It is estimated from the size of the logs and the speed so far, and gets better as
the scan goes on. When the console output goes to a file, a progress line is written every 30
seconds instead. `-q` turns it off.

**Rules only.** `--rules-only` (or the profile `quick`) checks each request against the rules as it
is read and keeps only the matches, so the memory needed stays about the same however big the logs
are. It writes timeline.csv, detections_by_rule.csv, a short summary.txt (the rules that matched
and the IPs with the worst matches), files.csv and audit.log. There are no behaviour checks, so no
IP table, IP reports or stacking. Use it for a fast first look at a big case, or when a full scan
does not fit in memory. Its timeline rows are the same rule matches a full scan finds (a test
checks this). With `--full-timeline` every request is kept, and memory grows with the logs again.

Measured on a machine with 4 cores and 15 GB of RAM, 42.7 million generated IIS requests (11 GB of
logs in one zip, `core` rules):

| Scan | Time | Peak memory |
|---|---|---|
| IRTEX 0.2.0 (all cores) | 140 s | 7.7 GB |
| full scan, `--resources max` | 130 s | 7.6 GB |
| full scan, `standard` (default) | 196 s | 7.4 GB |
| `--rules-only --resources max` | 61 s | 1.2 GB |
| `--rules-only`, `standard` | 97 s | 0.9 GB |

With `--rules-only --resources min`, 17 million requests (4.4 GB of IIS logs) took 79 s on one
core with 0.5 GB of memory.

## Custom log formats

A delimited file whose first line names the columns needs nothing: IRTEX reads the header line,
maps the names it knows (`time`, `client_ip`, `method`, `url`, `status`, `bytes`, `user_agent`,
`host`, `referer`, `user`, `x_forwarded_for`, `request_time`, and common spellings) and keeps the
other columns in the timeline's `Extra` column.

For a file without a header, describe it once in `config/formats.yaml` and use it by name, or give
it inline:

```
irtex scan logs -w --format pipe_example
irtex scan logs -w --format "sep=|;fields=time,ip,method,url,status,bytes,user_agent,waf_action,session_id;important=waf_action,session_id"
```

`important` columns are kept in `Extra` (`waf_action=block; session_id=81`) and searched by
`--keyword`. `config/formats.yaml` also takes `quote`, `time_format` (strftime), `utc_offset` and
`auto: true` (try the format on every file). Zeek http.log is read without any setting; its `uid`,
`status_msg` and MIME types go to `Extra`.

## Validating rules and formats

```
irtex validate                 # writes irtex_validation/
irtex validate --rule CVE-2024 # only some rules
```

1. **Formats.** A few requests (a page view, a logon, SQL injection, a webshell, a scan) are written
   in all 15 sample layouts IRTEX reads, read back through the normal loader and compared field by
   field.
2. **Rules.** For every rule, IRTEX builds a request from the rule's own conditions (literals,
   regular expressions, `not` filters, numbers), writes it as IIS W3C, Apache combined, JSON, Zeek
   and pipe-delimited lines, reads them back and checks that the rule fires on its own line.

`validation.csv` lists each rule with its result per format (`fires`, `MISSED`, or `n/a` when a
format cannot hold a field the rule tests, such as the host in Apache combined) and the request
used. The sample logs are ordinary logs: `irtex scan irtex_validation/rules` shows every rule firing.
The command exits with an error when a rule does not fire, so it fits a CI job or a check after
`irtex_update.py` and after writing your own rules. A copy of the samples is in `tests/samples/`.

A rule that tests a field access logs do not have (a request header such as Content-Type) cannot
be triggered and is listed as NOT GENERATED.

## Options worth knowing

| Option | Meaning |
|---|---|
| `-p, --profile` | Rule profile; `-w` skips the wizard |
| `--brief` | Only the essential outputs (also set by `-p essential`) |
| `-m, --min-level` | Lowest level in timeline.csv (default low; high with `--brief`) |
| `--format NAME\|inline` | Custom log format (repeatable), see above |
| `--no-hash` | Do not hash the log files for the audit log (faster on very large cases) |
| `--json` | Also write `json/` (NDJSON for a SIEM, Elastic or a notebook) |
| `--full-timeline` | Every request in timeline.csv (and in `json/events.ndjson`) |
| `-t, --top N` | Reports for the N worst IPs (MEDIUM or above; default 25) |
| `--client c-ip\|xff-first\|xff-last` | Which address is the client (behind a load balancer or CDN, use an XFF option) |
| `--rulesets a,b` / `--rule-ids X,Y` | Narrow the rules |
| `--min-rule-level`, `--crs-paranoia`, `--noisy` | Tune the selection |
| `--glob '*.txt'` | Read files with other names |
| `--all-ips` | Every IP in ip_summary.csv |
| `--resources min\|standard\|max` | How much of the machine a scan may use (default standard), see [Big cases and live servers](#big-cases-and-live-servers) |
| `--max-memory 4G` | Memory limit instead of the level's share of the free RAM |
| `--rules-only` | The rules only, without the behaviour checks: fast, and little memory (also `-p quick`) |
| `--threads N` | Worker threads (default: set by `--resources`) |

## Speed

On 4 cores with `--resources max`, 7.2 million requests (2.2 GB, three formats) take about 29
seconds end to end, with 3.4 GB of memory, using the `core` profile. At the default level (two of
the four cores) they take about 36 seconds. Run `python3 tests/gen_logs.py DIR --scale 40` to try
it yourself (see [docs/TESTING.md](docs/TESTING.md)). For bigger cases see
[Big cases and live servers](#big-cases-and-live-servers).

## Building

IRTEX builds with a current stable Rust toolchain (tested with 1.97).

```
cargo build --release                                   # Linux / macOS
cargo build --release --target x86_64-pc-windows-gnu    # Windows, needs mingw-w64 (see .cargo/config.toml)
cargo test --release                                    # unit tests
tools/package.sh                                        # release bundles in dist/
```

The binary looks for `rules/` next to itself (or up to three folders above). It does not look in
the current folder, so a `rules/` folder inside the evidence is never used by accident. Pass `-r`
otherwise.

## Safety

Log files are evidence, and much of what they hold was written by the attacker. IRTEX is built for
that:

- **Read-only on evidence.** It opens log files for reading only and writes nothing outside the
  output folder (`-o`). Copying and hashing the logs first is still good practice.
- **Offline.** A scan sends nothing and starts no programs. The only exception is the opt-in
  `--lookup-offensive-agency`, which runs `curl` to send the client IPs to that service.
  `tools/irtex_update.py` is the only part that downloads, and only when you run it, over HTTPS
  with certificate checks.
- **Nothing in a log or a rule is executed.** Rules are data: strings and regular expressions.
  The regex engine runs in linear time. The shipped rules use no look-around; a look-around
  pattern in your own rules has a backtracking limit, and a value that reaches it counts as a match
  and is reported on the console and in audit.log rather than passing unseen. Rule and config files
  are read with limits on size, nesting and YAML aliases, so a hostile rule file is skipped with a
  warning instead of using up memory.
- **One bad line does not stop a scan.** If a parser bug trips on a line, that line is skipped,
  listed in audit.log with the note `[parser error]`, and the scan goes on. The parsers and the rule
  loader are fuzzed (`fuzz/`); inputs that once crashed them are kept as tests.
- **Links are not followed.** Inside a folder given to scan, symbolic links (to files or folders)
  are listed in audit.log as not read, so a link cannot pull in files from outside the evidence,
  a device or a loop. Give the target on the command line to read it.
- **Safe outputs.** In the CSV files, any cell from the logs that a spreadsheet would run as a
  formula (it starts with `=`, `+`, `@`, a tab, or `-` followed by more than a number) starts with
  a `'`. Remove that first character to get the logged value. Control characters are written as
  `\xNN` and invisible characters that reorder or hide text (bidirectional overrides, zero-width
  characters) as `\u{NNNN}`, so terminal escape codes or a reversed file name in a user agent, URL,
  host or user name cannot act or mislead when you print a report.
  Per-IP folder names keep only letters, digits, `.` and `-`.
- **Gentle on a live server.** By default a scan uses half the cores at below-normal CPU and low
  disk priority, and stops cleanly at a memory limit (half the RAM free at start) rather than
  starving other services. `--resources min` uses one core at the lowest priority. See
  [Big cases and live servers](#big-cases-and-live-servers).
- **Bounded memory on hostile files.** Compressed files and zip members are streamed (a zip inside
  a zip goes to a temporary file, which is deleted after). A run of more than 16 MB without a line
  break (a decompression bomb, or a file that is not a log) is skipped with a warning. A zip member
  that cannot be read (password, unknown method) is named on the console and in audit.log; the
  other members are read.
- **Safe updates.** The updater extracts only plain files from downloaded archives, never links or
  paths outside its work folder. It checks the offensive.agency lists (valid IPs and domain names
  only, no HTML or truncated answers) before using them.
- **Reproducible results.** The same logs and rules give the same outputs on every run and at
  every `--resources` level, down to the order of equal entries. Only the times and the memory
  figures in the headers differ.
- **Reporting a problem.** See [SECURITY.md](SECURITY.md).
- **Not code-signed.** The release binaries are built from this source but are not signed yet.
  Build them yourself (see Building) if your policy requires it. On Windows 11 with Smart App
  Control on, Windows blocks an unsigned `irtex.exe` it does not know yet (the Code Integrity log
  says it "did not meet the Enterprise signing level requirements"), and it has no way to allow a
  single file. Building it yourself does not help there, as Smart App Control also blocks
  unsigned programs you compile. On such a machine, run the Linux build in WSL, or use a machine
  where Smart App Control is off. Signed Windows builds are planned.

## Limits

- Access logs hold the request line and the answer, not bodies or headers. Attacks in POST bodies
  are only seen by their side effects (sizes, timing, status, follow-up requests).
- A flagged request shows what was tried; the answer shows how the server reacted. Confirm on
  the host.
- CRS rules are converted for log lines. libinjection operators, chained rules and body or header
  rules are left out.
- Sigma aggregation conditions (`| count() by`) are not supported. The behaviour checks cover those
  cases.
- IIS writes a space in the user agent as `+`, so a real `+` in a user agent cannot be told apart.
  Rules that look for a `+` in the user agent also try it as a space.
- Password-protected zips and members packed with a method other than Deflate, Deflate64, bzip2,
  LZMA, xz, zstd or PPMd are not read; the warning names them. Unpack them first.
- A zip can hold several files of one name (logs of several IIS sites zipped without their
  folders). IRTEX reads them all, but they share one name in the timeline's LogFile column: the
  `s-sitename` field, when logged, tells the sites apart. Unzipping such a file yourself gives only
  one of them.
- A raw line break (LF or CR LF) inside a URL splits a request over several log lines. IRTEX joins
  such lines back onto the request (up to 256 lines or 1 MB) and counts them in summary.txt. A
  record that never completes, for example a log cut mid-request, stays unreadable.
- A full scan keeps every request in memory for the behaviour checks, so its memory grows with
  the logs (about 0.2 GB per million requests). On a 16 GB laptop with 9 GB free, that is about
  20 million requests at the default level and 40 million with `--resources max`. For a case too
  big for the machine, use `--rules-only` or scan a part at a time.
- An IIS W3C log needs its `#Fields:` line. A file cut out of the middle of a log, without the
  header lines, is not read: put the header line of the original file back on top.

## Roadmap

0.3.0-alpha is an early release. The next releases will focus on:

| Area | Plan |
|---|---|
| Velociraptor | An artifact that runs IRTEX on endpoints through the Velociraptor agent and collects the results (the JSON output is the exchange format), so web servers across a fleet can be triaged at once |
| Notebooks | Jupyter notebooks that aggregate the JSON outputs of many scans: across servers and cases, timelines, IP and cluster views, exfiltration totals |
| GUI | A graphical interface on top of the JSON outputs: run scans, browse timelines, IPs, findings and reports, and pivot between them |
| Detection rules | More rules from new reporting, and exploit rules for more of the web-facing CISA KEV CVEs that have none yet (`kev/coverage_gaps.txt` lists them), where a web log can show the attack |
| ARTEX and agent sources | Following new ARTEX reporting, frameworks and indicator feeds, and turning them into rules, behaviour checks and IOC sources |
| Log anonymization | Best-effort anonymization of logs and outputs (client IPs, user names, hosts, tokens and other secrets in URLs), so samples and results can be shared with vendors, peers or the community |
| AI for outputs | Local and cloud AI support to work with the results: summarize a case, explain an IP's attack chain, draft report text and answer questions about the findings. Local models keep the case data on your machine; cloud models are opt-in |
| Signed Windows builds | A code-signing certificate for `irtex.exe`, so Windows Smart App Control and other application control policies let it run |
| IP check integrations | Opt-in API integrations with IP reputation and threat intelligence services, to check the top IPs during a scan, next to the offensive.agency lookup |

Suggestions and pull requests are welcome, especially rules (`irtex validate` must pass) and log
format samples.

## Sources

[docs/SOURCES.md](docs/SOURCES.md) lists the rule and intelligence sources IRTEX uses, and the
reporting on ARTEX and AI agent attacks its detections are built on.

## License

IRTEX is free to use in all circumstances, including commercial work, under the
[MIT License](LICENSE). It is free to use, copy, change and share. The condition is to credit
the author: keep the copyright notice and licence text with copies and derived work. When IRTEX
helps a report, talk, product or publication, a mention such as "IRTEX by Mario Krbot" is
appreciated.

Third-party rules and data in `rules/`, `iocs/` and `kev/` keep their own licences (Detection
Rule License 1.1, MIT, Apache 2.0, CC BY 4.0, CC0, and offensive.agency's terms; Cyfar's Apache 2.0 NOTICE for the TDGate rules); see
[NOTICE.md](NOTICE.md) and the full texts in [LICENSES/](LICENSES). The Rust libraries compiled
into the binaries are listed with their licences in
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt).

## Author

Mario Krbot
