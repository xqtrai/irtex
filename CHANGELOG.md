# Changelog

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
