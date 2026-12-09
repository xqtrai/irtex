# Changelog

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
