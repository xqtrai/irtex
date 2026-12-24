# Changelog

## 0.3.0-alpha "Light Footprint" (2026-12-24)

Made for big cases and live servers: a scan now keeps to a share of the machine and stops
cleanly before it runs out of memory, and IRTEX's own rules can be updated between releases.
Tested on a 16 GB Windows laptop with logs of up to 51 million requests.

**Safe on big cases and live servers**
- `--resources min|standard|max` sets how much of the machine a scan may use. The default,
  `standard`, uses half the cores at below-normal CPU and low disk priority, with a memory limit
  of half the RAM free at start. `min` uses one core at the lowest priority and a quarter of the
  free RAM (for a busy server); `max` uses all cores at normal priority and 90% of the free RAM.
  On Windows, `min` and `standard` also set low memory priority. The results are the same at every
  level. Before, a scan always used every core at normal priority, with no memory limit.
- Memory limit: when a scan reaches it (or `--max-memory 4G`), it stops cleanly instead of making
  the machine swap or run out of memory. It writes audit.log with the files found and how far it
  got, says about how much memory the whole scan would need (also when it stops after reading,
  from the memory then), and suggests what to do. The limit
  counts the memory held in RAM (on Windows the working set, not the memory reserved, which ran up
  to twice as high in tests on a 16 GB laptop and stopped scans that had room to finish). A scan
  at one of the levels also stops when the free RAM of the machine falls under 3% of the RAM (at
  most 1 GB). On Windows every scan also stops when less than 512 MB of memory (RAM and page file)
  is left to hand out. On Windows the stop message and summary.txt show the memory reserved
  next to the memory in RAM. The requests of each block of log lines no longer keep room sized for
  short lines (about 30% more memory reserved while reading IIS logs).
- Status line: one line with the stage, the memory in use and the time left, updated in place.
  The time left comes from the size of the logs and the speed so far; on the test sets, from 20
  seconds into the scan on, the expected end was within 20% of the real one. When the console
  output goes to a file, a progress line is written every 30 seconds instead. `-q` turns it off.
- `--rules-only` and the new profile `quick`: each request is checked against the rules as it is
  read, and only the matches are kept, so the memory needed stays about the same however big the
  logs are. It writes the timeline, the rule table, a short summary, files.csv and audit.log,
  without the behaviour checks. On 42.7 million requests (11 GB of IIS logs in one zip) it took
  97 s with 0.9 GB of memory at the default level, where IRTEX 0.2.0 took 140 s and 7.7 GB.
  A test checks that its timeline holds the same rule matches as a full scan.
- Big zip archives open faster: only the parts of a zip that its directory does not account for
  are searched for extra entries, not the whole file (on a 2 GB zip holding 11 GB of logs, the old
  search added 55 s when the file was not in the disk cache).
- A temporary copy (a zip inside a zip, or files of the same name in one zip) is only made when
  it leaves 2 GB of disk space free; otherwise the file is read without it and audit.log says so.
- Same output on every run and at every level. In 0.2.0 some details could change from run to
  run, though the findings did not: the order of entries with equal counts (in the rule and IP
  tables, the stacking tables, the summary and the JSON) and the examples picked for them, the IOC
  named for a match on the same network, and, when the same request is logged in two files, which
  copy carries a behaviour finding, and the numbers of two IP clusters that rank equal (C6 and C7
  could swap). These are now the same in every run.
- Faster reports: the user-agent table is built on all worker threads, and the table of answered
  paths once instead of twice.

**Rule updates between releases**
- `tools/irtex_update.py irtex` downloads IRTEX's newest rules (`rules/irtex/`) and built-in IOCs
  from this repository, so a new detection reaches you the day it is published, without a new
  binary. Each rule is checked with the installed `irtex` binary: one this version cannot load
  keeps its installed copy, and the script says so. The previous files go to `backup/`. A plain
  `irtex_update.py` now includes it.

**New ruleset: CrowdSec virtual patches (`rules/crowdsec/`, 90 rules)**
- `tools/irtex_update.py crowdsec` converts the CrowdSec hub appsec rules for CVEs into IRTEX
  rules. Only rules whose conditions an access log shows are converted (path, query string,
  method, user agent, referrer); an "or" branch that needs the body, cookies or other headers is
  left out, so a converted rule fires only where CrowdSec would block. CVEs that IRTEX already has
  its own rule for are skipped. Level HIGH on a 2xx or 5xx answer, LOW on 404 or 403.
- Among them: PHPUnit `eval-stdin.php`, GLPI htmLawed, Exchange ProxyNotShell, Apache OFBiz, Ivanti
  EPMM, Cisco SD-WAN, ColdFusion, ComfyUI-Easy-Use, D-Link NAS and Zyxel NAS. 33 of the 90 are in
  CISA KEV.
- Query values are read the way CrowdSec reads them (decoded once), so `%2e` in a CrowdSec pattern
  is `%252e` in the log. Conditions that can never match in CrowdSec (a lowercased value compared
  with mixed-case text) are left out rather than turned on.

**New and updated rules**
- AI-TOOL-CREDS: credential files of AI coding tools (`.claude/.credentials.json`, `.claude.json`,
  `.codex/auth.json`, `.gemini/oauth_creds.json`, `.aider.env`, API key files). CRITICAL if
  answered 2xx.
- AI-TOOL-CONFIG: their settings and MCP server files (`.mcp.json`, `.cursor/mcp.json`,
  `claude_desktop_config.json`, `.codex/config.toml`, `.aider.conf.yml` and others), which often
  hold API keys. HIGH if answered 2xx.
- CLOUD-CREDS-FILE adds `.pgpass`, `.my.cnf`, `.msmtprc`, `.dev.vars`, `.awscfg`, `aws/credentials`,
  `aws-keys.yml`, `config/aws.yml`, `.vscode/sftp.json`, `_wpeprivate/config.json` and Jupyter
  server configs.
- SENSITIVE-FILE adds `.env` variants (`.env~`, `.env-prod`, `.env_old`), `.envrc`, `.environment`,
  `.passwd`, shell and database history files (`.bash_history`, `.mysql_history`, ...) and SQL
  dumps (`*.sql`, `*.sql.gz`, `*.sql.zip` ...).
- WEBSHELL-NAME also matches the keyed webshells NemesIIS operators drop after exploitation,
  `_vti_` plus six hex characters `.aspx` (Huntress, 15 December), in any folder. Before, only
  the copies in `aspnet_client` were caught, by SCRIPT-DIR.
- NEMESIIS-STAGER adds the miner, C2 and agent hosts and payload names Huntress published on
  15 December (seven addresses, an R2 bucket, `tesst.json`, `upsupx3.txt`, `EfsRuntime.cs.gz`).
  The addresses are also built-in IOCs, so a request from one of them is marked.
- WEBSHELL-NAME-KNOWN: 131 file names of public webshells (c99 and r57 variants, PhpSpy, zehir,
  NTDaddy, weevely, ...). Generic names such as `1.php` or `up.php` are not included.
- File names for these rules come from CrowdSec sec-lists (MIT).
- Rules that can never match in web access logs are left out when the rules load, and
  `irtex list-rules --warnings` says why. Today this is one SigmaHQ rule, "Potential Java WebShell
  Upload in SAP NetViewer Server", which needs the request's Content-Type header (access logs do
  not record it). CVE-2025-31324 is still covered by CVE-2025-31324 (the upload) and
  SHELL-CVE-2025-31324 (the webshell). `irtex validate` now reports 736 OK and none not generated.
- OpenEMR fax module file read and write (CVE-2026-124450, CVE-2026-124490, CVE-2026-124446,
  CVE-2026-24849), used by attackers since 9 November (VulnCheck). Seven hosts from that report are
  built-in IOCs.
- Lucee: anonymous calls to the admin component `Admin.cfc` (CVE-2026-157914).
- EXPLOIT-POC-UA: an exploit script that names its CVE in the user agent, such as
  `OpenEMR-CVE-2026-124469-PoC/1.0 (authorised-lab)`.
- ARTEX-PROBE, ARTEX-INTENT and ARTEX-UA add the `artx` markers VulnCheck saw in its canaries
  (echo markers, result file names, Ray job names, user agents). AGENT-FRAMEWORK-UA adds AIScan's
  `ai-mass-rce`.

**CISA KEV rules**
- Ten new rules for KEV entries a web log shows, each written from the advisory, the fix or a
  public write-up, and tested in five log formats:
  REDCap survey `__passthru` bypass and Blade cache files (CVE-2026-90817), Collabora Online
  built-in CODE server `proxy.php` command injection (CVE-2026-110447), GeoServer prefixed
  service names such as `service=x/WFS` (CVE-2026-129243), PaperCut NG/MF Tapestry
  `service=direct/1/Error/ConfigEditor/...` (CVE-2026-81578, CVE-2026-82078), Vite dev server
  `/@id/__vite-browser-external:` code injection (CVE-2026-140097), TeamCity `.jspws` pages
  (CVE-2026-63077), JFrog Artifactory `aws/token/` path variants and backdoor plugins
  (CVE-2026-42018, CVE-2026-42016), ColdFusion RDS `ide.cfm?ACTION=FILEIO` (CVE-2026-48282),
  Splunk `postgres/recovery` API (CVE-2026-20253) and Struts S2-032 `method:` OGNL
  (CVE-2016-3081).
- Jenkins Groovy script checks (CVE-2018-1000861, CVE-2019-1003000, CVE-2019-1003029,
  CVE-2019-1003030): the script checks called through `/securityRealm/user/<name>/`, and script
  checks with code that runs while Jenkins compiles it (`@Grab`, `@ASTTest`, `execute()`) in the
  URL. A user's search page, API token page and other form checks are not matched, nor are the
  checks Jenkins itself sends while someone edits a job. CrowdSec's rule for CVE-2018-1000861 can
  never match (it lowercases the URL and compares it with a mixed-case string), and its rule for
  CVE-2019-1003030 matches every script check, also normal ones, so neither is included.
- Roundcube upload settings deserialisation and file read (CVE-2017-16651).
- Movable Type: setup wizard command injection (CVE-2026-125615) and Data API searches for
  users by name, e-mail or privilege (CVE-2026-144980).
- Drupal JSON:API listing of restricted resources (CVE-2026-154269), MEDIUM: only the public
  scanner check and proof of concept can be told apart from normal use in a log.
- PaperCut, Vite, GeoServer, TeamCity and Artifactory serve HTTP themselves: these rules help
  when a reverse proxy, load balancer, CDN or Zeek sensor in front of them writes a log.
- The Langflow rule (CVE-2025-3248) also names CVE-2026-0770 and CVE-2026-9198, which end at the
  same `/api/v1/validate/code` request.
- The FortiWeb rule (CVE-2025-64446) also names CVE-2026-142383 (in KEV since 16 December),
  which enters through `/api/v2.0/system/status.systemstatus%3f/../`. It now catches any
  `/api/v2.0/` path with `%3f/../` before `/cgi-bin/fwbcgi`, and no longer fires on
  `/cgi-bin/fwbcgi` named in a query string or in a longer file name.
- KEV coverage: 161 of the 1,131 web-facing CVEs in the 23 December catalog have a rule (0.2.0:
  137 of 1,097).

**Hardening**
- Fuzzing: `fuzz/` has five cargo-fuzz targets: the log parsers, parsing plus every shipped rule,
  the rule loader, the file reader (zip archives, compressed and plain logs, cut into chunks), and
  the rules-only reading of a chunk, compared with the full scan. IRTEX is now also a library
  crate (`src/lib.rs`) so they can call it.
- Zip archives: offsets and sizes that a damaged or crafted zip gives in its directory no longer
  overflow when IRTEX adds them up to find the parts the directory does not account for.
- The file reader no longer searches a long run without line breaks from its start again each
  time more of it arrives. With the usual 4 MiB reads this cost little, but in small reads (as the
  fuzzer reads) a 672-byte bzip2 file that unpacks to 19 MB without a line break took more than
  30 s; it now takes 0.2 s. Found by fuzzing; the file is kept as a test.
- Fixed two crashes the fuzzer and a review found: an IIS W3C time field with a multi-byte
  character in its first eight bytes, and an Apache `\x` escape followed by a multi-byte character.
  `--from`/`--to` values with non-ASCII characters no longer crash either. The inputs are kept as
  tests (`tests/fuzz-regressions/`).
- One bad line no longer stops a scan: a panic in the line parser is caught, the line is listed in
  audit.log as `[parser error]`, and the scan goes on. The console and audit.log say how many
  lines this happened to. Release builds now unwind on panic instead of aborting.
- Look-around regexes fail closed: a value that reaches the backtracking limit counts as a match
  and is reported (console and audit.log, "Regex limits"). Before, it silently did not match. The
  four shipped rules that used look-around (SQLI, CMD-INJECTION, SHELL-DEWMODE, CVE-2020-10148)
  were rewritten without it; on 600,000 test URLs the old and new patterns agree on every one.
  The rules stage is much faster for it: on 12.8 million generated IIS requests it took 13.5 s
  instead of 161 s on a 16 GB Windows laptop. On Linux the new binary with the 0.2.0 rules was as
  slow as 0.2.0, so the gain comes from the rewritten rules.
- Invisible and control characters: C1 control characters, bidirectional overrides and isolates
  and zero-width characters are now escaped (`\u{202e}`) like C0 control characters, in every
  report. Host, method, user name, X-Forwarded-For and the extra field are cleaned when the line
  is read, so no output can show them raw.
- Symbolic links inside a scanned folder are no longer followed. They are listed in audit.log
  as not read, with their target. A link given on the command line is still read.
- The rules folder is no longer looked up in the current folder, so a `rules/` or `config/` folder
  inside the evidence cannot change what is detected. It is found next to the binary (or up to
  three folders above) or given with `-r`.
- Dependencies: serde_yaml (unmaintained, built on unsafe-libyaml) is replaced by serde-saphyr,
  which reads rule and config files with limits on size, nesting and aliases. A "billion laughs"
  rule file is now refused in 0.1 s (it took 33 s before), and YAML errors name the line. chrono
  (unmaintained) is replaced by the standard library, plus jiff for `time_format` in
  formats.yaml; on 1,700 test times the results match Python's datetime. serde moves past a
  yanked release. `cargo audit` reports no vulnerabilities and no warnings.
- SECURITY.md: how to report a security problem privately.
- irtex.exe carries Windows version information (Properties, Details: product, description,
  version and build, author, copyright). Before it had none.
- README: irtex.exe is not code-signed yet, so Windows 11 Smart App Control blocks it; run the
  Linux build in WSL on such a machine. Signed Windows builds are on the roadmap.

**Data**
- SigmaHQ, ThreatDefence (a new ARTEX collector rule), OWASP CRS and CrowdSec refreshed;
  CISA KEV catalog 2026.12.23 (1,867 CVEs: CVE-2026-142383 and CVE-2026-145705 are listed, and
  the rules that name them carry the KEV flag); offensive.agency snapshot of 24 December:
  23,665 IPs and 1,013 domains.

## 0.2.0-alpha "Battlefield Tested" (2026-12-13)

Built from the first week of the NemesIIS wave: the vendor reporting, WAF rules, hunting queries
and indicators published between 9 and 12 December 2026.

**Detection: NemesIIS (CVE-2026-142748, now in CISA KEV)**
- NEMESIIS-BREAKOUT follows Microsoft's Azure WAF rule v4.0: Unicode white space (no-break and
  ideographic spaces), the VB line continuation ` _`, `&H` hexadecimal line numbers with type
  suffixes, and a `'` or `REM` comment before the line break.
- NEMESIIS-CARRIER: the WinSxS `aspnet_webadmin` page the public chain compiles (no application
  page needed). 404 answers are scanners guessing folder names (MEDIUM); 200 or 500 is CRITICAL.
- NEMESIIS-MARKER: scanner and kit markers (`__NEM_`, `NMS-xxxx`, `NEMESIIS-RCE`, `NemesIISEND-`
  and others), the GuardRepair block `Sub R(__ctrl) #Const P=1 #EndIf`, and code that writes the
  output back in the answer.
- NEMESIIS-STAGER: stager and payload hosts and files reported by Bitdefender, Elastic and
  Velociraptor inside the exploit URL, the `-f[char]47` in-memory loader and the `echo HG<hex>`
  marker.
- NEMESIIS-READBACK: the `o_xxxxxx.txt` command-output file read back.

**Detection: other IIS flaws of the same week**
- IIS-COOKIELESS-BYPASS: CVE-2026-105519 (IIS access-restriction bypass, out-of-band update of
  10 December, in CISA KEV), a cookieless `/(X(A))/` token with a `..` segment ending at the query.
- IIS2Bleed, CVE-2026-145705 (HTTP.sys over-read that leaks web.config): IIS2BLEED-SHORTNAME
  (`WEB~1.CON`), IIS2BLEED-NOACCESS (206 with Win32 status 998), and the new behaviour check
  IIS2BLEED-SEQ (a short-name request and a 206 answer to the same IP within 5 minutes; 38
  behaviour checks in all).
- MACHINEKEY-ACCESS: code in the URL that reads the ASP.NET machine key or web.config (Elastic's
  access-log hunt). Stolen keys survive the patches; the rule tells you to rotate them.

**Detection: campaigns and agents**
- `rules/irtex/campaigns/`, for operations that reuse one payload across many exploits.
  TDGATE-DELIVERY finds the TDGate delivery command (Cyfar) whatever the exploit carrying it:
  cPanel, NetScaler, Ivanti Sentry, Docker APIs, NemesIIS and others. TDGATE-BEACON finds the agent
  calling home in proxy logs (profile `all`).
- AI-PENTEST-SIGNATURE: RedAmon and Zen-AI-Pentest user agents and the Cybermes not-found canary
  (Raven-Gt ai-agent-attack-signatures, framework-exclusive tier). RECON-WORD-UA (LOW).
- Built-in IOCs: NemesIIS scanner and follow-on sources (Bitdefender), TDGate operator and delivery
  sources and 211.167.32.0/19 (Cyfar), the 38.33.137.0/24 stager range.

**Engine**
- Rules can test `sc-substatus` and `sc-win32-status` (IIS W3C fields; `irtex validate` writes them
  in the IIS samples).

**Fixed: IIS logs of several sites zipped without their folders**
- Zipping IIS logs without their folders (for example `Compress-Archive` with a wildcard over
  `W3SVC1` and `W3SVC2`) puts each site's log of a day into the zip under the same name, such as
  two `u_ex261210.log`. Unzip tools and IRTEX 0.1.1 read only one of them, so attacks in the
  other sites' logs were missed. IRTEX now reads every file the zip holds, including copies under
  one name, an older copy left in an updated zip and a zip appended to another. A copy identical
  to another, or that is the first part of a larger one (an earlier copy of the same log), is not
  read twice. The console, summary.txt and audit.log say when a zip holds several files of one
  name, and audit.log lists each with its size and SHA-256.

**Zip archives**
- More zips are read: Deflate64 and 7-Zip's LZMA, xz, zstd and PPMd methods, `.gz`, `.bz2`,
  `.xz` and `.zst` logs inside a zip, and zips inside a zip (three levels deep).
- A member that cannot be read (password-protected, an unknown compression method) no longer stops
  the rest of the archive. The console, summary.txt and audit.log name the member and the reason;
  "no request could be read" now says why.

**Reading**
- A W3C record split over several lines by a raw line break (LF or CR LF) inside the URL is
  joined back into one request (up to 256 lines or 1 MB), and `#` lines inside it are taken as
  part of the URL, so a `#Fields:` line in a URL cannot change the layout. summary.txt counts the
  requests read this way.

**Audit**
- `irtex --version`, audit.log and scan.json name the build (the git commit).
- audit.log lists every member of a zip with its size and SHA-256, as unzipping writes it, and the
  first 20 lines of each file that could not be read, with their line numbers.

**Data**
- ThreatDefence agentic-attack-detections 2.16.0 (CLPZ framework, four new web rules), SigmaHQ,
  OWASP CRS, DB-IP ASN refreshed.
- offensive.agency snapshot refreshed (2026-12-13): 18,157 IPs and 914 domains.
- CISA KEV catalog 2026.12.11: CVE-2026-142748 and CVE-2026-105519 are listed, and the rules above
  carry the KEV flag.

**Testing**
- Zips with several files of one name (sites zipped without folders, an updated zip, two zips
  joined) give the requests of every file; the same NemesIIS logs plain and in zips of every
  kind above give the same hits.
- All 623 rules that a log line can trigger fire in every format they apply to (`irtex validate`).
- No new hits on the benign lines of the public lab captures or on the synthetic test logs, whose
  IP ranking is unchanged; the 0.1.1 NemesIIS hits are unchanged.

**Licences**
- `LICENSES/Apache-2.0-Cyfar.txt` (with Cyfar's NOTICE) and
  `LICENSES/MIT-ai-agent-attack-signatures.txt`; NOTICE.md lists what comes from each.

## 0.1.1-alpha (2026-12-09)

**Detection**
- NemesIIS (CVE-2026-142748), pre-authentication RCE in ASP.NET on .NET Framework (IIS), disclosed
  2026-12-08. Three rules:
  - NEMESIIS-BREAKOUT: the `#ExternalSource` directive breakout in the URL (quote, comma, line
    number, `)` and a line break; ASCII, typographic and full-width quotes, decoded, `%u` or in
    the cp1252 form IIS writes), and a typographic quote followed by U+2028 or U+2029.
  - NEMESIIS-VB-CODE: VB.NET code in the URL (`Shared Sub ... End Sub`, `#End ExternalSource`, or a
    line separator with calls such as `New Net.WebClient`, `DownloadString`, `Process.Start`).
  - NEMESIIS-PATH: the path tricks that reach a real page past the ASP.NET path check (a long
    padded path with `/..%20/` or `/.../`, a cookieless `/(S(...))/` segment ending in `/..`
    before the query, WinSxS, a dot segment next to a typographic quote).
  - A 500 or 200 answer is CRITICAL, a refused attempt (404, 403, an HTTP.sys 400 in HTTPERR) MEDIUM.
  - Tested on public IIS W3C and HTTPERR lab captures and VulnCheck's public proof of concept,
    with no hits on their benign requests or on the synthetic test logs.
- offensive.agency snapshot refreshed (2026-12-09): 16,362 IPs and 676 domains.
- CISA KEV catalog refreshed (2026-12-08). CVE-2026-142748 is not in KEV yet; the KEV flag is
  added on the next `irtex_update.py kev` after CISA lists it.

**Fixes**
- A URL with a multi-byte character (a typographic quote, a line separator) in its first bytes
  stopped the scan. Such URLs are now read like any other.
- IOC files with non-ASCII text in a validity date no longer stop the scan.

**Licences and attribution**
- `LICENSES/` holds the full licence texts of the shipped rules and data: Apache 2.0 (OWASP CRS),
  MIT (ThreatDefence), Detection Rule License 1.1 (SigmaHQ), CC BY 4.0 (DB-IP).
- `THIRD-PARTY-LICENSES.txt` lists the Rust crates compiled into the binaries with their licence
  and notice files (`tools/third_party_licenses.py` generates it).
- The rule author is shown in `detections_by_rule.csv` (`Author`) and in the JSON output
  (`rule.author`), as the Detection Rule License asks.
- ONYPHE is credited next to offensive.agency, in NOTICE.md, the README and `summary.txt`.
- Both bundles include `LICENSES/` and `THIRD-PARTY-LICENSES.txt`.

## 0.1.0-alpha (2026-12)

First public release.

**Reading logs**
- IIS W3C and HTTPERR, Apache/Nginx common, combined and vhost_combined (also with a syslog
  prefix, XFF and request time), Apache ISO time, JSON access logs (nginx, caddy, traefik,
  Cloudflare, GCP, Azure, ECS names), AWS ALB, Classic ELB and CloudFront, HAProxy, Zeek http.log
  (TSV and JSON).
- Delimited files with a header line, and custom layouts by name (`config/formats.yaml`) or
  inline (`--format`).
- Plain, rotated, `.gz`, `.bz2`, `.xz`, `.zst` and `.zip` files, read in parallel.

**Detection**
- Sigma rules with an `irtex:` block (category, OWASP, CVE, level per answer class, formats).
- Rulesets: IRTEX (attacks, CVEs, exfiltration, collection, AI agent patterns), ThreatDefence
  agentic-attack-detections, SigmaHQ web rules, OWASP CRS (paranoia levels 1 and 2), and
  offensive.agency domains.
- CISA KEV flags, and a coverage report of web-facing KEV CVEs without a rule.
- Each request rated by the rule and the server's answer. Soft-404 (catch-all page) detection.
- 37 behaviour checks per IP: exfiltration, collection, AI agent patterns, account abuse,
  exploitation and webshells, scanning.
- IOC matching (exact, range, neighbour, ASN) with offensive.agency first and last seen dates,
  and the opt-in offensive.agency lookup. A snapshot of the offensive.agency lists (2026-12-08)
  ships with the release.
- IP scoring, ranking and clustering.
- Profiles: essential, core, coreplus, all, agentic, exfil, owasp, kev, and your own.

**Focus**
- `--from` / `--to` time window, `--ip` / `--ip-file` focus, `--keyword` / `--keyword-file`.

**Outputs**
- `summary.txt`, `timeline.csv`, `ip_summary.csv`, per-IP reports and timelines, rule and
  response statistics, default pages, clusters, stacking, affected domains and endpoints,
  activity per hour.
- JSON output (`--json`): newline-delimited JSON with Elastic Common Schema field names for
  events, IPs, rules, affected endpoints, activity, clusters, responses and default pages, plus
  `scan.json`, for a SIEM, Elastic, a notebook or a custom interface.
- `audit.log` and `files.csv`: every file read and every output written, with SHA-256.

**Quality**
- `irtex validate`: format samples read back field by field, and a generated triggering request
  for every rule in five log formats.
- `tools/irtex_update.py`: updates rules and intelligence, also offline from downloaded copies.
