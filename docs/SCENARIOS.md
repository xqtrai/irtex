# Planted scenarios in the test logs

What `tests/gen_logs.py` plants in the background traffic (see [TESTING.md](TESTING.md)), and what
a scan with the `core` profile should report. All IPs are documentation or test ranges, except where
a scenario needs a listed IOC.

| Rank | IP | Level | Scenario |
|---|---|---|---|
| 1 | 92.255.57.10 | CRITICAL | ARTEX-like agent: app recon markers, tool families in one minute, 120+ SQL injection variants refined after errors, a time-based SQLi that delayed the answer, sign-up, login, IDOR enumeration of `/api/users/N`, a huge export, a `.git` dump, a webshell upload and use (exact offensive.agency IOC) |
| 2 | 203.0.113.140 | CRITICAL | ARTEX-style intrusion with valid credentials: title probes, a one-minute enumeration burst, API calls fixed after 400 answers (`api-version`), SQL through an API parameter, the MySQL log pointed at a `.jsp`, numbered short-lived webshells, mass notification mail |
| 3 | 203.0.113.210 | CRITICAL | ARTEX case on a helpdesk: package upload, proof file, secret searches through the ticket API, loot files named after Intent IDs fetched from the web root, a self-declared tester user agent |
| 4 | 45.135.10.141 | CRITICAL | the actor of rank 2 back from a new IP after containment, reusing webshell `s40219.jsp` |
| 5 | 45.135.20.11 | CRITICAL | the actor of rank 3 from a rotating proxy, reusing Intent ID `i13245` |
| 6 | 198.51.100.150 | CRITICAL | shell commands in the user agent, App Service token store, Kudu console |
| 7 | 203.0.113.99 | CRITICAL | CVE-2024-4577 PHP-CGI exploit answered 200, then a webshell |
| 8 | 38.244.50.120 | CRITICAL | a listed ARTEX host: a few requests (exact IOC) |
| 9 | 198.51.100.23 | HIGH | password spray on `/wp-login.php` one second apart, then a successful login |
| 10 | 45.135.30.7 | HIGH | forged X-Forwarded-For on every login attempt (rate-limit bypass) |
| 11 | 199.19.77.18 | HIGH | IOC with medium confidence (a Tor exit): HIGH, not CRITICAL |
| 12 | 198.51.100.77 | MEDIUM | scanner: only 404s and catch-all answers |
| 13 | 198.51.100.210 | MEDIUM | headless agent: 40 API routes without a session (401s), 7 HTTP methods on one URL within a second |
| 14 | 203.0.113.50 | MEDIUM | bulk download of 300 documents (about 450 MB) |
| 15 | 192.0.2.80 | MEDIUM | 60 JavaScript chunks and a source map, no images (API route harvesting) |
| — | 192.0.2.44 | not flagged | GPTBot reading the site (benign) |

`clusters.csv` groups ranks 2, 3, 4, 5, 7 and 14 in one cluster (shared webshells, Intent IDs,
attack requests and /24 networks), and ranks 6, 9, 12 and 13 in another.

The levels follow the `core` profile and the IOC files in the release. After a rule or IOC update,
scores and some ranks can move.
