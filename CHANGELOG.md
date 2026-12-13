# Changelog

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
