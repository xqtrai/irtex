---
layout: page
title: Documentation
description: "How to use IRTEX: installation, every option, every output, and how to work with the results"
permalink: /docs/
---

<style>
.post-content table { display: block; overflow-x: auto; font-size: 0.9em; }
.post-content td, .post-content th { vertical-align: top; }
.post-content td:first-child code { white-space: nowrap; }
#markdown-toc { columns: 2; column-gap: 2.5em; font-size: 0.92em; }
#markdown-toc > li { break-inside: avoid; margin-bottom: 0.4em; }
@media (max-width: 600px) {
  #markdown-toc { columns: 1; }
  .post-content td:first-child code { white-space: normal; }
  .post-content td, .post-content th { padding: 8px; }
}
</style>

This page explains how to use IRTEX: how to install it, how to run a scan, what every option does,
what every output file holds, and how to work through the results. It is written for
**IRTEX 0.3.0-alpha**. Option names and output columns can still change before 1.0, so if something
here does not match your version, `irtex scan --help` is right and this page is not.

The examples come from real scans of the synthetic demo logs that ship with IRTEX, so you can repeat
them. Some are shortened to fit.

**In a hurry?** Read [Your first scan](#your-first-scan), [How to read a result](#how-to-read-a-result)
and [Working through a case](#working-through-a-case).

* Contents
{:toc}

## What IRTEX does

IRTEX reads web server and proxy access logs and points you to the requests and IP addresses worth
your time. You give it a folder of logs; it gives you a folder of results. In between it:

1. finds and reads the log files, compressed or not, and detects their format;
2. checks every request against detection rules;
3. rates each match by what the server answered (a probe answered 404 matters less than the same
   probe answered 200);
4. checks how each IP behaved over time: downloads, guessing, scanning, agent patterns;
5. compares the IPs with lists of known attacker addresses;
6. ranks the IPs, groups related ones, and writes a summary, a timeline, tables and reports.

It only reads your logs. It never changes them, and a scan sends nothing over the network unless you
ask for [one specific lookup](#the-live-lookup-opt-in).

## Install

Download the bundle for your system from the
[releases page](https://github.com/xqtrai/irtex/releases) and unpack it. There is no installer.

### Check the download

Each release has a `SHA256SUMS.txt` file. Compare it with your download.

Windows (PowerShell):

```powershell
Get-FileHash .\irtex-0.3.0-alpha-windows-x86_64.zip -Algorithm SHA256
```

Linux:

```bash
sha256sum --ignore-missing -c irtex-0.3.0-alpha-SHA256SUMS.txt
```

### Windows

```powershell
Expand-Archive .\irtex-0.3.0-alpha-windows-x86_64.zip -DestinationPath C:\Tools
cd C:\Tools\irtex-0.3.0-alpha-windows-x86_64
.\irtex.exe --version
```

**Smart App Control.** The Windows program is not code-signed yet. On Windows 11 with Smart App
Control turned on, Windows blocks unsigned programs it does not know, and offers no way to allow a
single file. On such a machine, run the Linux bundle in WSL, or use another machine. Signed builds
are on the roadmap.

### Linux

```bash
tar xzf irtex-0.3.0-alpha-linux-x86_64.tar.gz
cd irtex-0.3.0-alpha-linux-x86_64
./irtex --version
```

The Linux bundle needs **glibc 2.39 or newer**, for example Ubuntu 24.04. On an older system, such as
Ubuntu 22.04, it stops with `version 'GLIBC_2.39' not found`. There, build IRTEX from source, or copy the logs to a newer
system and scan them there. `ldd --version` shows your version.

### macOS and other systems

There is no ready-made bundle. Build it from source with a current Rust toolchain:

```bash
git clone https://github.com/xqtrai/irtex
cd irtex
cargo build --release
./target/release/irtex --version
```

### What is in the folder

| Folder or file | What it is |
|---|---|
| `irtex` / `irtex.exe` | The program |
| `rules/` | Detection rules, one folder per source |
| `config/` | Settings you can change: thresholds, profiles, levels, log formats |
| `iocs/` | Lists of known attacker addresses, and the IP-to-network database (`iocs/asn/`) |
| `kev/` | The CISA catalog of exploited vulnerabilities |
| `tools/irtex_update.py` | Downloads newer rules and lists |
| `tests/gen_logs.py` | Writes synthetic demo logs |
| `docs/`, `README.md`, `CHANGELOG.md` | Reference documents |

Keep the program next to these folders: that is where it looks for them. It never uses a `rules/`
folder it finds among your evidence.

In the rest of this page, `irtex` stands for `./irtex` on Linux and `.\irtex.exe` on Windows.

## Your first scan

### Try it on demo logs

If you have no logs at hand, make some. The generator needs Python 3.8 or newer and nothing else:

```bash
python3 tests/gen_logs.py demo/logs
irtex scan demo/logs -w -p core -o demo/out
```

It writes about 183,000 requests in three formats, with attacks planted in normal traffic. The scan
takes a few seconds and ends like this:

```
Top IPs:
   2. 203.0.113.140    CRITICAL SCRIPT-DIR-POST, ATTACKER-ONLY, DB-FILE-WRITE, AI-AGENT-ATTACK, SHELL-SERIES
   3. 203.0.113.210    CRITICAL ARTEX-INTENT-FILE, PLUGIN-UPLOAD, SECRET-HUNT, INTENT-IDS, ACCOUNT-ABUSE
   7. 203.0.113.99     CRITICAL CVE-2024-4577, ATTACKER-ONLY, PHP-WRAPPER, SSRF
   9. 198.51.100.23    HIGH     ACCOUNT-ABUSE, LOGIN-AFTER-FAIL, SPRAY-RHYTHM, AUTH-FAIL, HIGH-RATE
  ...
182759 requests in 2.8s (66090 requests/s; reading 1.8s). Start with demo/out/summary.txt
```

[SCENARIOS.md](https://github.com/xqtrai/irtex/blob/main/docs/SCENARIOS.md) lists what was planted,
so you can compare the results with the truth.

### Scan your own logs

Work on a copy of the logs if you can, then point IRTEX at the folder:

```
irtex scan /cases/web01/logs
```

Without `-w` or `-p`, IRTEX asks a few questions first: which rules, full or short output, how many
IP reports, a time window, IPs or keywords to focus on, JSON or not, and how much of the machine to
use. Press Enter to accept a default. Every question has an option, so you can skip them all:

```
irtex scan /cases/web01/logs -w -p core -o /cases/web01/irtex
```

- `-w` means "no questions".
- `-p core` picks the recommended set of rules (also the default).
- `-o` names the output folder. Without it, IRTEX makes `irtex-YYYYMMDD-HHMMSS` in the current folder.

Then open `summary.txt`.

**Use a new output folder for every scan.** IRTEX overwrites files of the same name, but does not
remove other files from an earlier scan, so results of two scans could get mixed up.

## How to read a result

Five ideas explain almost everything in the outputs.

### 1. The level of a request

| Level | What it usually means |
|---|---|
| CRITICAL | Strong sign of a successful attack, or an address on a list of attackers. Look now |
| HIGH | A clear attack, or an attack step the server answered. Look next |
| MEDIUM | Suspicious; matters most together with other findings of the same IP |
| LOW | An attempt that was refused or not found, or a weak sign |
| INFO | Context, such as "this client is a script" |
| `-` | No rule matched (seen only with `--full-timeline`, or for watched and listed IPs) |

### 2. The answer of the server

A log shows what was asked **and** how the server answered. IRTEX puts each answer in a class, in
the `Response` column:

| Response | Status codes | Effect on the level of most rules |
|---|---|---|
| SUCCESS | 200–299 | keeps the rule's level |
| SOFT-404 | 200–299, but the site's catch-all page | drops to LOW |
| REDIRECT | 300–399 | one level down, not below LOW |
| DENIED | 401, 403, 407 | drops to LOW |
| NOT-FOUND | 404, 410 | drops to LOW |
| REJECTED | other 400–499 | drops to LOW |
| SERVER-ERROR | 500–599 | keeps the rule's level |
| UNKNOWN | none, or not a normal code | keeps the rule's level |

So a request for `/.env` is LOW when answered 404 and HIGH when answered 200. Some rules set their
own level for each answer. The SQL injection rule, for example, gives LOW for a 403, MEDIUM for a
200 and HIGH for a 500, because a server error often means that the injection reached the database.
Rules that look only at the client (a user agent, an IP) keep their level. An exploit that CISA lists as used in ransomware attacks goes one level **up** when it
was answered 2xx.

**SOFT-404** deserves a word. Many sites answer 200 with the same page for every unknown address. A
scanner's 500 probes then look like 500 successes. IRTEX spots this (one answer size for 20 or more
different paths in 5 or more top folders), marks those answers, and leaves them out of the data
volumes.

### 3. One label per request

A request can match many rules. The timeline shows one label, the strongest match, in `RuleTitle`
and `RuleID`. The others are in `MoreRules`, for example `ARTEX-PROBE(high) RECON-404(med)`.

### 4. Findings about an IP

Some things only show when you look at all requests of one IP: 600 IDs read one after another, a
logon after 300 failures, 185 MB downloaded. These are [behaviour checks](#behaviour-checks). In
the timeline they are separate rows with `Kind` = `ip-finding`.

### 5. The level and score of an IP

An IP gets the level of its worst request or finding. The **score** only sorts IPs within the same
level: a CRITICAL match weighs 1000, HIGH 100, MEDIUM 10 and LOW 1, a little more when it repeats,
and double for data theft and webshell rules that were answered 2xx. Do not read it as a
percentage or a risk value.

**What a level is not.** It is not proof. Access logs hold no request bodies and no page content, so
IRTEX sees what was tried and how the server reacted. Confirm on the server itself.

## Working through a case

This is one way to go through the results. It works for most cases.

**Step 1. Check that everything was read.** Look at the top of `summary.txt`:

```
Formats    IIS W3C 60820; Apache/Nginx combined 60658; JSON access log 61281
Files      3 (182759 lines, 182759 read as requests, 0 not readable; audit.log and files.csv list them)
Requests   182759  (2026-12-01 00:00:00 -> 2026-12-04 00:00:00, 3d 00:00:00)
```

Is the number of files right? Is the time range the one you expect, with no missing days? Are there
unreadable lines? `audit.log` also lists the files that were found but **not** read. If something is
missing, fix that first (see [Troubleshooting](#troubleshooting)).

**Step 2. Check the client address.** If all requests seem to come from a few internal addresses, the
server sits behind a load balancer or CDN. Scan again with `--client xff-first` or `--client xff-last`
(see [Client address](#client-address)). Otherwise every per-IP result is wrong.

**Step 3. Read the summary from top to bottom.** TOP IPS shows who; AFFECTED DOMAINS AND ENDPOINTS
shows where; ACTIVITY OVER TIME shows when; KEY EVENTS tells the story of the worst IPs in time order;
DATA EXFILTRATION shows what left.

**Step 4. Read the report of each top IP** in `ips/`. ASSESSMENT says why the IP is rated as it is.
KEY FINDINGS lists each critical and high request with the answer it got. SCRIPTS THIS IP RAN is where
webshells show up.

**Step 5. Answer the case questions:**

| Question | Where to look |
|---|---|
| How did they get in? | The first HIGH or CRITICAL row with `Response` = SUCCESS for the worst IP in `timeline.csv`; KEY EVENTS |
| Is there a webshell? | WEBSHELLS in `summary.txt`; `stacking/rare_scripts_2xx.csv`; the rules `ATTACKER-ONLY` and `SCRIPT-DIR-POST` |
| What data left? | DATA EXFILTRATION; DATA SENT TO THIS IP in the IP report; the `Data` column of `ip_summary.csv` |
| Which accounts are affected? | ACCOUNTS in the IP report; the `Accounts` column of `ip_summary.csv` |
| Did they come back from another address? | `clusters.csv`; RELATED IPS in the IP report |
| Was it an AI agent? | AI AGENT ACTIVITY in `summary.txt`; rules with the category `agentic` |
| When did it start and end? | `activity.csv`; the `First` and `Last` columns of `ip_summary.csv` |

**Step 6. Look for what the rules missed.** Take a webshell name, a user agent or an account you found
and search all logs for it:

```
irtex scan logs -w --keyword s40217.jsp,artex-enrich -o out-keywords
```

Also browse the [stacking lists](#stacking-the-long-tail): rare values are often the interesting ones.

**Step 7. Confirm on the host.** Look for the files, check their times, and line them up with the
operating system, EDR and WAF logs. Each IP report ends with NEXT STEPS that fit what was found.

**Step 8. Keep the evidence trail.** Keep `audit.log` with your case notes. It records what was read,
with SHA-256 hashes, and the exact version, rules and settings.

## Recipes

| You want to | Command |
|---|---|
| Do a normal scan | `irtex scan logs -w -o out` |
| See only what matters most | `irtex scan logs -w -p essential -o out` |
| Get a fast first look at a huge archive | `irtex scan archive.zip -w -p quick -o out` |
| Scan on a busy production server | `irtex scan D:\inetpub\logs -w --resources min -o D:\irtex-out` |
| Use the whole analysis machine | `irtex scan logs -w --resources max -o out` |
| Look at one IP in a time window | `irtex scan logs -w --ip 203.0.113.7 --from 2026-12-01 --to 2026-12-02 -o out` |
| Check a list of IPs from another team | `irtex scan logs -w --ip-file ips.txt -o out` |
| Search for a file name or token | `irtex scan logs -w --keyword x7.php -o out` |
| Check for exploited vulnerabilities only | `irtex scan logs -w -p kev -o out` |
| Look for data theft only | `irtex scan logs -w -p exfil -o out` |
| Send the results to a SIEM or notebook | `irtex scan logs -w --json -o out` |
| Get every request in one normalized table | `irtex scan logs -w --full-timeline -o out` |
| Read logs with unusual file names | `irtex scan logs -w --glob "*.txt" -o out` |
| Read logs from behind a proxy | `irtex scan logs -w --client xff-first -o out` |

You can combine them. You can also give several files and folders at once:
`irtex scan web01/ web02/ extra.log -w -o out`.

## All scan options

`irtex scan [OPTIONS] <PATHS>...`

`<PATHS>` are log files or folders. Folders are searched with everything below them. A file you name
yourself is read whatever its name is.

### Output and questions

| Option | What it does |
|---|---|
| `-o`, `--output DIR` | Output folder. Default: `irtex-YYYYMMDD-HHMMSS` in the current folder |
| `-w`, `--no-wizard` | Ask nothing. Uses the profile you give, or `core` |
| `-q`, `--quiet` | No progress messages. Errors are still shown |
| `--brief` | Only the essential outputs (see [Short output](#short-output)). Part of the `essential` profile |
| `-m`, `--min-level LEVEL` | Lowest level in `timeline.csv`: `informational`, `low`, `medium`, `high` or `critical`. Default: `low`, or `high` with `--brief`. Requests of IPs on an attacker list are always included |
| `--full-timeline` | Every request in `timeline.csv`, also those no rule matched. The file can get very large |
| `--all-ips` | Every IP in `ip_summary.csv`, not only flagged ones |
| `-t`, `--top N` | How many of the worst IPs get a report of their own (MEDIUM or above). Default: 25, or 10 with `--brief` |
| `--json` | Also write the results as JSON (see [JSON output](#json-output)) |
| `--no-hash` | Do not compute SHA-256 of the log files. Faster on very large cases, but the audit log then has no log file hashes |

### Which rules run

| Option | What it does |
|---|---|
| `-p`, `--profile NAME` | A ready-made choice of rules (see [Profiles](#profiles)) |
| `--rulesets A,B` | Only these rule folders: `irtex`, `threatdefence`, `crowdsec`, `sigmahq`, `crs`, `offensiveagency`, or your own |
| `--rule-ids X,Y` | Only these rules, by ID. A misspelled ID gives no warning, so check it with `irtex list-rules -p all` |
| `--min-rule-level LEVEL` | Leave out rules whose own level is lower |
| `--crs-paranoia N` | Highest OWASP CRS paranoia level: 0 (none), 1 or 2. Higher finds more and is wrong more often |
| `--noisy` | Also run the rules listed in `config/noisy_rules.txt` |
| `--rules-only` | Rules without the behaviour checks: fast, and little memory (see [Big cases](#big-cases-and-live-servers)) |

The behaviour checks and the attacker lists still run when you narrow the rules. Only `--rules-only`
turns the behaviour checks off.

### What to look at

| Option | What it does |
|---|---|
| `--from TIME`, `--to TIME` | Only requests in this window, in **UTC**: `2026-12-01`, `"2026-12-01 10:00"` or `2026-12-01T10:00:00Z`. A bare date in `--to` means the end of that day. The behaviour checks see only the window |
| `--ip LIST` | Focus on these IPs or networks, comma separated: `203.0.113.7,198.51.100.0/24` |
| `--ip-file FILE` | The same from a file, one per line; `#` starts a comment |
| `--keyword LIST` | Flag requests that contain these words, comma separated |
| `--keyword-file FILE` | The same from a file, one per line. Use this when a keyword contains a comma |
| `--keyword-level LEVEL` | Level of a keyword match. Default: `high` |

**With `--ip`**, every request of those IPs goes to the timeline, each IP seen gets a report, and the
tables list only them. `summary.txt` gets a WATCHED IPS section that also says which were **not** seen:

```
WATCHED IPS (--ip)
------------------
  203.0.113.99       CRITICAL 8 requests, 2026-12-03 01:00:00 -> 2026-12-03 01:01:50; CVE-2024-4577, ATTACKER-ONLY, PHP-WRAPPER, SSRF
  198.51.100.0/24    not seen in these logs (in this time window)
```

The OVERVIEW and TOP IPS sections of `summary.txt` still cover all IPs, so that you do not miss a worse
one next to it.

**Keywords** ignore upper and lower case. They are searched in the URL (as logged and decoded), user
agent, referrer, user name, host and the extra fields of custom formats. Matches get the rule
`KEYWORD`.

### Reading the logs

| Option | What it does |
|---|---|
| `--glob PATTERN` | Also read files with these names, for example `"*.txt"`. Comma separated |
| `--format NAME` | A custom log format, by name or described inline (see [Custom log formats](#custom-log-formats)). Can be repeated |
| `--client WHICH` | Which address is the client: `c-ip`, `xff-first` or `xff-last` (see below) |

#### Client address

Behind a load balancer, reverse proxy or CDN, the connecting address is the proxy. The real client is
then in the `X-Forwarded-For` field, if the server logs it.

| Value | Uses | When |
|---|---|---|
| `c-ip` | The connecting address (default) | The server faces the internet directly |
| `xff-first` | The first address in X-Forwarded-For | Your proxy sets the field itself and drops what the client sent |
| `xff-last` | The last address in X-Forwarded-For | One proxy that **adds** the address it saw to the end |

A client can send a false X-Forwarded-For. If your proxy only appends to it, the first address is
whatever the attacker wrote, and `xff-last` is the safer choice. When a request has no such field,
IRTEX uses the connecting address. The `XFF` column always shows the logged value.

### Attacker lists

| Option | What it does |
|---|---|
| `--ioc-file FILE` | Load one more list of addresses for this scan (see [Your own list](#your-own-list)). Can be repeated |
| `--export-ips FILE` | Write the public client IPs, worst first, for a lookup you do yourself. Files of 10,000 each: `ips.txt` becomes `ips.1.txt`, `ips.2.txt` and so on when there are more |
| `--lookup-offensive-agency` | **Sends the public client IPs from your logs** to offensive.agency and uses the answer. Off by default |

### Machine use

| Option | What it does |
|---|---|
| `--resources LEVEL` | `min`, `standard` (default) or `max` (see [Big cases and live servers](#big-cases-and-live-servers)) |
| `--max-memory SIZE` | A memory limit of your own, such as `4G` or `800M`. At least 64 MB |
| `--threads N` | Number of worker threads. Default: set by `--resources` |

### Other folders

| Option | What it does |
|---|---|
| `-r`, `--rules DIR` | Rules folder. Default: `rules/` next to the program |
| `--config DIR` | Config folder. Default: `config/` next to the rules folder |
| `--iocs DIR` | Attacker lists. Default: `iocs/` next to the rules folder |

## Profiles

A profile is a named choice of rules. `irtex list-profiles` shows them; `irtex list-rules -p NAME`
lists the rules in one.

| Profile | Rules in 0.3.0 | Use it for |
|---|---|---|
| `core` | 473 | The normal choice. IRTEX, ThreatDefence, CrowdSec and SigmaHQ rules |
| `essential` | 439 | Triage under time pressure: MEDIUM and above, short output |
| `quick` | 473 | Huge archives: the core rules without behaviour checks |
| `coreplus` | 565 | A second look: core plus OWASP CRS paranoia level 1. More false alarms |
| `all` | 736 | Everything, with CRS level 2, proxy rules and noisy rules. For proxy logs, or when you suspect something was missed |
| `agentic` | 111 | AI agent frameworks and what they do |
| `exfil` | 51 | Data theft, collection and webshells |
| `owasp` | 467 | Rules mapped to the OWASP Top 10, for a report by category |
| `kev` | 203 | Vulnerabilities in the CISA catalog of exploited vulnerabilities |

If you are not sure, use `core`. You can add [your own profiles](#your-own-profiles).

## What IRTEX reads

### Files

In a folder, IRTEX picks files that look like logs by name: `*.log`, rotated logs such as
`access.log.1` or `site.log-20261201`, `*_log`, names that start with `access`, `u_ex` or `httperr`,
`*.json`, `*.jsonl`, `*.ndjson`, `*.zip`, and `*.gz` files with "log" or "access" in the name. Everything else is listed in
`audit.log` as not read. Add names with `--glob`.

Compressed files are recognized by content: gzip, bzip2, xz, zstd and zip, including compressed logs
inside a zip and a zip inside a zip. Password-protected zips are not read; unpack them first.

Links inside a folder are not followed. Name the target on the command line if you want it read.

### Formats

The format is detected line by line. You do not have to choose one.

| Format | Notes |
|---|---|
| IIS W3C (`u_ex*.log`) | Needs its `#Fields:` line. A piece cut from the middle of a file is not read |
| IIS HTTPERR | In `C:\Windows\System32\LogFiles\HTTPERR`. Worth collecting: requests that Windows refuses before IIS sees them are only here |
| Apache and Nginx | common, combined, combined with virtual host |
| Apache custom | with ISO time |
| JSON | Nginx, Caddy, Traefik, Cloudflare, GCP, Azure and ECS field names |
| AWS | ALB, Classic ELB, CloudFront |
| HAProxy | HTTP log format |
| Zeek | `http.log`, tab separated or JSON |
| Delimited | `\|`, tab, `;` or `,` with column names in the first line |

More fields give better results. If you can still change the logging, make sure these are logged:
time, client IP, method, URL **with query**, status, bytes sent, user agent, referrer, host, time taken, and
X-Forwarded-For behind a proxy. On IIS also `sc-substatus` and `sc-win32-status`.

All times in the outputs are **UTC**.

### Custom log formats

**With a header line**, nothing is needed. IRTEX maps the names it knows and keeps other columns in
`Extra`:

```
time|client_ip|method|url|status|bytes|user_agent|waf_action
2026-12-01T10:00:00Z|203.0.113.5|GET|/.env|200|512|curl/8|allow
```

**Without a header line**, describe it once on the command line:

```
irtex scan logs -w --format "sep=|;fields=time,ip,method,url,status,bytes,user_agent,waf_action,session_id;important=waf_action,session_id"
```

Or save it in `config/formats.yaml` and use it by name, `--format mywaf`:

```yaml
formats:
  mywaf:
    separator: "|"
    fields: [time, ip, method, url, status, bytes, user_agent, waf_action, session_id]
    important: [waf_action, session_id]
```

| Key | Meaning |
|---|---|
| `separator` | `"|"`, `";"`, `","`, `"\t"`, `"space"` or any text |
| `fields` | Column names in order. Known names: `time`, `date`, `time_of_day`, `ip`, `method`, `url`, `query`, `request`, `status`, `bytes`, `cs_bytes`, `user_agent`, `referer`, `host`, `xff`, `user`, `time_taken`, `server_ip` |
| `important` | Other columns to keep in `Extra` and search with `--keyword` |
| `quote` | Quote character around fields, for example `'"'` |
| `time_format` | For example `"%d.%m.%Y %H:%M:%S"`. Default: ISO 8601, Apache time or epoch |
| `utc_offset` | For times without a zone, for example `"+01:00"`. Default: UTC |
| `flexible` | `true` when more columns may follow |
| `auto` | `true` to try this format on every file without `--format` |

## The outputs

| File | What it answers | Open it with |
|---|---|---|
| [`summary.txt`](#summarytxt) | What happened, in one page | Any text editor |
| [`ips/`](#ip-reports) | What did this IP do? | Any text editor |
| [`timeline.csv`](#timelinecsv) | What happened when, request by request | Timeline viewer, spreadsheet |
| [`ip_summary.csv`](#ip_summarycsv) | Which IPs matter, and why | Spreadsheet |
| [`detections_by_rule.csv`](#detections_by_rulecsv) | Which attacks were tried, and which worked | Spreadsheet |
| [`affected.csv`](#affectedcsv) | Which hosts and pages were hit | Spreadsheet |
| [`activity.csv`](#activitycsv) | When were they active | Spreadsheet |
| [`clusters.csv`](#clusterscsv) | Which IPs belong together | Spreadsheet |
| [`stacking/`](#stacking-the-long-tail) | What is rare or unusual here | Spreadsheet |
| [`default_pages.csv`](#default_pagescsv-and-response_statscsv) | Which answers were catch-all pages | Spreadsheet |
| [`response_stats.csv`](#default_pagescsv-and-response_statscsv) | How the server answered overall | Spreadsheet |
| [`audit.log`, `files.csv`](#auditlog-and-filescsv) | What was read, with which settings | Any text editor |
| [`json/`](#json-output) | The same results for machines | SIEM, notebook, `jq` |

CSV files are UTF-8 with a byte order mark, so spreadsheets read them correctly. A cell from the logs
that a spreadsheet would run as a formula starts with a `'`; remove that character to get the logged
value.

### summary.txt

Start here. Its sections, in order:

| Section | What it shows |
|---|---|
| Header | Files, formats, unreadable lines, client address, rules, attacker lists, time window |
| OVERVIEW | Requests, IPs, levels, answers, soft 404s, matches with attacker lists |
| TOP IPS | The worst IPs with score, requests, data volume and main findings. `[IOC]` marks an IP that is itself on an attacker list |
| WATCHED IPS | Only with `--ip`: each IP you asked for, seen or not |
| AFFECTED DOMAINS AND ENDPOINTS | Where the alerts were, and how many were answered 2xx |
| ACTIVITY OVER TIME | A bar per hour or day |
| KEY EVENTS | For the worst IPs: first request, first HIGH, first success, findings, last request |
| DATA EXFILTRATION | IPs with large or systematic downloads, and why |
| AI AGENT ACTIVITY | IPs that look like an agent framework |
| RULES ACROSS IPS | Each rule with IPs, requests and successes |
| WEBSHELLS AND SCRIPTS ONLY ATTACKERS USED | Scripts answered 2xx to attacking IPs only |
| CLUSTERS OF RELATED IPS | IPs that look like one actor |
| DEFAULT PAGES | The catch-all pages found |
| STACKING HIGHLIGHTS | Rare scripts and user agents |

This is what KEY EVENTS looks like, for an IP that guessed a password:

```
2026-12-01 10:00:00  198.51.100.23   first request: MEDIUM AUTH-FAIL POST /wp-login.php -> 200 SUCCESS
2026-12-01 10:05:21  198.51.100.23   first HIGH+: HIGH LOGIN-AFTER-FAIL POST /wp-login.php -> 302 REDIRECT
2026-12-01 10:05:22  198.51.100.23   finding: HIGH ACCOUNT-ABUSE: account editor
```

### timeline.csv

One row per flagged request, plus one row per finding about an IP, in time order. Most important
columns first:

| Column | Meaning |
|---|---|
| `Timestamp` | Time in UTC |
| `Level` | Level of this request |
| `ClientIP` | Client address, chosen with `--client` |
| `Method`, `Host`, `URL` | The request as logged. For an `ip-finding` row, `URL` holds the finding's text |
| `Status`, `Response`, `Bytes` | Status code, [answer class](#2-the-answer-of-the-server), size of the answer |
| `RuleTitle`, `RuleID` | The label: the strongest matching rule |
| `UserAgent` | User agent |
| `IPLevel` | Level of the IP as a whole, on every row |
| `IOC` | Match with an attacker list: `EXACT source`, `RANGE network`, a neighbour, or the same `ASN` |
| `Category` | `ioc`, `webshell`, `exfil`, `collection`, `exploit`, `creds`, `agentic`, `c2`, `recon`, `info` or `other` |
| `User`, `Referer` | Logged user name and referrer |
| `MoreRules` | Other rules that matched, as `ID(level)` |
| `Note` | Why, in words, for example `took 5210 ms, the payload asked for 5 s` |
| `Extra` | Important fields of custom formats and Zeek |
| `IPFindings` | All findings about this IP, on every row |
| `ASN` | Network operator of the IP, when known |
| `TimeTaken`, `XFF` | Time taken in milliseconds, X-Forwarded-For |
| `CVE`, `OWASP`, `Ruleset` | Vulnerability with KEV flag, OWASP category, where the rule comes from |
| `Kind` | `request` or `ip-finding` |
| `LogFile`, `Line` | Where to find the original line |

**How to use it:**

- **What worked:** filter `Level` = HIGH or CRITICAL and `Response` = SUCCESS.
- **What may have worked:** the same with `Response` = SERVER-ERROR, and MEDIUM rows with SUCCESS.
- **One attacker's story:** filter `ClientIP` and read down.
- **Different attack types:** group by `RuleTitle`.
- **Quiet steps of a bad IP:** filter `IPLevel` = CRITICAL and `Level` = LOW.
- **Back to the evidence:** `LogFile` and `Line` lead to the original line.

The first filter in PowerShell:

```powershell
Import-Csv .\out\timeline.csv |
  Where-Object { $_.Level -in 'HIGH','CRITICAL' -and $_.Response -eq 'SUCCESS' } |
  Select-Object Timestamp, ClientIP, RuleID, URL | Format-Table -AutoSize
```

And in Python:

```python
import csv
with open("out/timeline.csv", encoding="utf-8-sig") as f:
    for r in csv.DictReader(f):
        if r["Level"] in ("HIGH", "CRITICAL") and r["Response"] == "SUCCESS":
            print(r["Timestamp"], r["ClientIP"], r["RuleID"], r["URL"][:80])
```

A spreadsheet holds about one million rows. For a bigger timeline, raise `--min-level`, narrow the
time window, or use the JSON output.

### ip_summary.csv

One row per flagged IP (every IP with `--all-ips`), worst first.

| Column | Meaning |
|---|---|
| `Rank`, `IP`, `Level`, `Score` | Position, address, worst level, [score](#5-the-level-and-score-of-an-ip) |
| `Cluster` | Group in `clusters.csv` |
| `IOC`, `IOCDetail` | Match with an attacker list, and what the list says about it |
| `ASN`, `ASOrg` | Network operator |
| `Requests`, `Flagged` | All requests, and those rated LOW or above |
| `First`, `Last`, `Duration` | Time of activity |
| `IPFindings`, `TopRules`, `Categories` | What it did |
| `2xx`, `Soft404`, `3xx`, `4xx`, `5xx` | Answers by class |
| `DataBytes`, `Data` | Real data sent to it, without catch-all pages |
| `DistinctURLs`, `UserAgents`, `TopUserAgent`, `Methods` | Variety of its requests |
| `Accounts`, `FailedLogons` | User names on successful answers, and failed logons |
| `Hosts` | Which sites it visited |

**How to use it:** sort by `DataBytes` to find large downloads, also by IPs with a low level. Filter
`Accounts` for anything that is not empty. Sort by `First` to see who came first.

### detections_by_rule.csv

One row per rule that matched. The columns `SUCCESS`, `SOFT-404`, `REDIRECT`, `DENIED`, `NOT-FOUND`,
`REJECTED`, `SERVER-ERROR` and `UNKNOWN` count how those requests were answered. Other columns give
the rule's title, set, category, highest level, number of requests and IPs, first and last time, top
IPs, OWASP category, CVE, KEV entry, ATT&CK technique, author and file.

**How to use it:** a rule with 500 requests and 0 `SUCCESS` was noise. A rule with 1 request and 1
`SUCCESS` may be the way in. This file is also the quickest way to find a rule that is too loud on
your site, which you can then [tune](#quiet-a-loud-rule).

### affected.csv

One row per host and per endpoint with requests rated MEDIUM or above: worst level, number of alerts,
how many were answered 2xx (`Succeeded`), IPs, top IPs, top rules, first and last time. `Scope` is
`host` or `endpoint`. A host of `-` means the log does not record the host name.

**How to use it:** give it to the owner of the application. Endpoints with `Succeeded` above 0 come
first.

### activity.csv

One row per hour: requests, flagged requests, how many were MEDIUM, HIGH and CRITICAL, number of
attacking IPs, top IPs and top rules. Hours without attacks are listed too.

**How to use it:** find the first and last hour of the attack, spot pauses, and compare with your
firewall and EDR logs for the same hours. It also makes an easy chart.

### clusters.csv

Groups of IPs that look like one actor, with their members and times. IPs are linked when they share
the same specific attack request, a rare user agent, a rarely used script answered 2xx, or the same
/24 network.

**How to use it:** when you block or investigate one IP, take the whole group. Treat it as a hint:
two attackers can use the same tool. The demo logs use neighbouring example addresses, so some of them are
grouped although they play different attackers.

### IP reports

`ips/001_<ip>/` holds `report.txt` and `timeline.csv` for each of the worst IPs. The timeline has
**all** requests of that IP, not only flagged ones. The report has these sections:

| Section | What it shows |
|---|---|
| ASSESSMENT | Level, rank, and the findings it is based on |
| KEY FINDINGS | Every critical and high request, worst first, with the answers it got |
| ATTACK PHASES | Reconnaissance, exploitation, webshell, exfiltration and so on, with times |
| ACTIVITY BY HOUR | Requests and phases per hour |
| ACCOUNTS | User names on successful answers, failed logons |
| DATA SENT TO THIS IP | Volumes, folders, files and single answers of 1 MB or more |
| USER AGENTS | What it called itself, and how many other IPs used the same |
| SCRIPTS THIS IP RAN | Scripts answered 2xx, and whether anyone else used them |
| INDICATORS | What to search for elsewhere: IP, user agents, accounts, scripts |
| RELATED IPS | IPs that share something with it, and what |
| ALL FINDINGS BY RULE | Every rule with its requests |
| NEXT STEPS | What to do now, depending on what was found |

This is how a webshell shows up. Nobody else ever used these scripts, except one address that
belongs to the same attacker:

```
SCRIPTS THIS IP RAN (2xx) AND WHO ELSE DID
------------------------------------------
  /uploads/s40217.jsp
      this IP: 1 request (POST x1); 2026-12-03 09:20:30 -> 2026-12-03 09:20:30
      other IPs: none <- no one else got a 2xx answer from it
  /uploads/s40219.jsp
      this IP: 1 request (POST x1); 2026-12-03 09:21:00 -> 2026-12-03 09:21:00
      other IPs: 1: 45.135.10.141 (CRITICAL)
```

And this is how stolen data shows up:

```
  Files and pages that sent 1 MB or more:
         52.0 MB  1 answer       /i13840_site.zip
          9.4 MB  1 answer       /i13129_users.jsonl
```

### stacking: the long tail

Stacking means counting every value and looking at the rare ones. Normal traffic repeats; attackers
often stand out by being alone. These lists do not depend on any rule, so they can show what the
rules missed.

| File | How to use it |
|---|---|
| `rare_scripts_2xx.csv` | **Look here first.** Scripts answered 2xx to only one or two IPs: webshells live here |
| `user_agents.csv` | Sort by `Requests`, smallest first. Look for tool names and odd strings |
| `paths_2xx.csv` | Pages that were answered. Look for names you do not know |
| `extensions_2xx.csv` | File types that were answered. Is there `.sql`, `.zip` or `.bak`? |
| `top_talkers.csv` | Top 50 IPs by requests, data, errors, distinct URLs, user agents and accounts |
| `errors_5xx_paths.csv` | Pages that failed: often where an exploit was tried |
| `methods.csv` | HTTP methods. PUT and DELETE deserve a question |
| `hosts.csv` | Host names asked for |
| `referers.csv` | Where requests claimed to come from |
| `hours.csv` | Requests per hour |

### default_pages.csv and response_stats.csv

`default_pages.csv` lists each catch-all page: host, size, number of answers and different paths, and
examples. If a page you know to be real is listed, raise `softpage_paths` in the
[settings](#settings).

`response_stats.csv` counts requests, IPs and bytes per status code, with soft 404s apart.

### audit.log and files.csv

`audit.log` is the record of the scan: version, exact command, settings, a digest of the rules and the
config, the attacker lists used, every log file read (size, time, SHA-256, lines, formats, time range), the first lines that could
not be read, files found but not read, and every output with its SHA-256. `files.csv` has one row per
log file.

**How to use it:** keep it with the case. It lets someone else repeat the scan and check that nothing
changed.

### Short output

With `-p essential` or `--brief` you get only `summary.txt`, `timeline.csv` (HIGH and above),
`ip_summary.csv` (MEDIUM and above), `affected.csv`, `activity.csv`, 10 IP reports, `audit.log` and
`files.csv`.

With `-p quick` or `--rules-only` you get only `timeline.csv`, `detections_by_rule.csv`, a short
`summary.txt`, `audit.log` and `files.csv`.

## JSON output

`--json` adds a `json/` folder. Except for `scan.json`, each file has one JSON object per line (NDJSON). Field names follow the
Elastic Common Schema where it has one; the others start with `irtex.` in the events and IPs files. Empty
fields are left out, and times are ISO 8601 in UTC.

| File | One object per |
|---|---|
| `events.ndjson` | flagged request or IP finding, like `timeline.csv` |
| `ips.ndjson` | IP, with all findings in detail |
| `rules.ndjson` | rule that matched |
| `affected.ndjson` | host or endpoint |
| `activity.ndjson` | hour |
| `clusters.ndjson` | group of IPs |
| `responses.ndjson` | status code and answer class |
| `default_pages.ndjson` | catch-all page |
| `scan.json` | the whole run: version, settings, counts, files with SHA-256 |

With `--rules-only` there are only `events.ndjson`, `rules.ndjson` and `scan.json`.

The most useful fields in `events.ndjson`:

| Field | Meaning |
|---|---|
| `@timestamp`, `source.ip`, `url.original`, `user_agent.original`, `http.response.status_code` | The request |
| `event.kind` | `request` or `finding` |
| `irtex.level`, `event.severity` | Level as a word, and as a number from 0 (info) to 4 (critical) |
| `irtex.response` | Answer class |
| `rule.id`, `rule.name`, `rule.category` | The label |
| `irtex.more_rules` | Other matches, as a list |
| `irtex.ip_level`, `irtex.ip_score`, `irtex.ip_findings`, `irtex.cluster` | The IP as a whole |
| `irtex.ioc`, `vulnerability.id`, `irtex.kev`, `threat.technique.id` | Attacker list, CVE, KEV and ATT&CK |
| `log.file.path`, `irtex.log_line` | The original line |

**On the command line, with `jq`:** critical requests that were answered 2xx:

```bash
jq -r 'select(."irtex.level"=="critical" and ."irtex.response"=="SUCCESS")
  | [."@timestamp", ."source.ip", ."rule.id", ."url.original"] | @tsv' out/json/events.ndjson
```

**In a notebook, with pandas:**

```python
import pandas as pd
ev  = pd.read_json("out/json/events.ndjson", lines=True)
ips = pd.read_json("out/json/ips.ndjson", lines=True)
ev[ev["irtex.level"].isin(["high", "critical"])].groupby(["source.ip", "rule.id"]).size()
ips[["source.ip", "irtex.level", "irtex.score", "irtex.data_bytes"]].head(20)
```

**Into Elasticsearch or OpenSearch:** the bulk API wants an action line before each document:

```bash
jq -c '{"index":{}}, .' out/json/events.ndjson > bulk.ndjson
curl -s -H 'Content-Type: application/x-ndjson' -XPOST 'https://elastic.example:9200/irtex-events/_bulk' --data-binary @bulk.ndjson
```

For a big file, split `bulk.ndjson` into parts with an even number of lines, or use a log shipper. Any
SIEM input that reads newline-delimited JSON can take the files as they are.

## Behaviour checks

These 38 checks look at everything one IP did. They run in every profile except `quick`. Where a
number is given, you can change most of them in [`config/irtex.yaml`](#settings). A range of levels means that the
level rises when the IP also attacked, or when there was more of it.

### Data theft and collection

| Check | What it means | Level |
|---|---|---|
| `EXFIL-VOLUME` | 100 MB or more of real answers in total | LOW to HIGH |
| `BIG-RESPONSE` | One answer of 10 MB or more | LOW |
| `LARGE-ANSWER` | One answer at least 20 times the usual size of that path, and 1 MB or more | MEDIUM to HIGH |
| `BULK-DOWNLOAD` | 200 or more different files | MEDIUM to HIGH |
| `API-HARVEST` | 500 or more different API addresses answered 2xx | MEDIUM to HIGH |
| `GIT-DUMP` | 20 or more paths under `/.git/` answered: the source code can be rebuilt | HIGH |
| `SEQ-ENUM` | 50 or more numeric IDs on one route, mostly in sequence | MEDIUM to HIGH |
| `PAGINATION-SCRAPE` | 50 or more pages of one list | MEDIUM to HIGH |
| `SECRET-HUNT` | 5 or more searches for passwords or keys in the site's own search | MEDIUM to HIGH |

### AI agents

| Check | What it means | Level |
|---|---|---|
| `AGENTIC-PATTERN` | 15 or more attacks in 3 or more techniques, seconds apart, rewritten after errors, no known scanner | MEDIUM to HIGH |
| `AI-AGENT-ATTACK` | An AI agent user agent from an IP that also attacked | HIGH |
| `APP-RECON` | Signs of an agent mapping the application: test pages, unsigned tokens, source maps, API docs | LOW to HIGH |
| `ADAPTIVE-RETRY` | A failed request corrected and answered 2xx within 2 minutes, on 3 or more paths | LOW to MEDIUM |
| `MULTI-STAGE` | Searching, attacking and logging in within the same 10 minutes | MEDIUM |
| `UA-FAMILIES` | 3 or more unrelated tools in the same minute | MEDIUM |
| `INTENT-IDS` | Task numbers of the ARTEX and Cairn frameworks in URLs, user agents or user names | HIGH |
| `JS-HARVEST` | 30 or more JavaScript files with few images: reading the code for API routes | LOW to MEDIUM |
| `MASS-SEND` | 20 or more messages sent through the application in one hour | MEDIUM to HIGH |
| `REFUSED-SWEEP` | 20 or more different paths refused within 5 minutes | MEDIUM |
| `METHOD-SWEEP` | 5 or more HTTP methods on one path within 10 seconds | LOW to MEDIUM |
| `XFF-ROTATION` | 20 or more different X-Forwarded-For values from one address, to get around limits. Only with `--client c-ip` | MEDIUM to HIGH |

### Accounts

| Check | What it means | Level |
|---|---|---|
| `AUTH-FAIL` | Password guessing: from 10 failures in an hour, or 5 user names | MEDIUM to HIGH |
| `LOGIN-AFTER-FAIL` | A logon that worked after 5 or more failures | HIGH |
| `SPRAY-RHYTHM` | 100 or more logon attempts, 2 seconds apart or less, for 5 minutes or longer | MEDIUM |
| `ACCOUNT-ABUSE` | An account used by an IP that attacked | HIGH |
| `ATTACKER-SIGNUP` | A new account registered by an IP that attacked | HIGH |

### Exploitation and webshells

| Check | What it means | Level |
|---|---|---|
| `SQLI-TIME` | An SQL injection asked for a delay, and the answer took that long: it worked | CRITICAL |
| `ATTACKER-ONLY` | A script answered 2xx to this attacking IP and nobody else | LOW to CRITICAL |
| `SHELL-SERIES` | 3 or more new scripts whose names differ only by a number | MEDIUM to HIGH |
| `IIS2BLEED-SEQ` | The request pattern of CVE-2026-145705 on IIS | HIGH to CRITICAL |

### Scanning

| Check | What it means | Level |
|---|---|---|
| `RECON-404` | 20 (LOW) or 100 (MEDIUM) different paths that do not exist | LOW to MEDIUM |
| `HIGH-RATE` | 60 (LOW) or 300 (MEDIUM) requests in one minute | LOW to MEDIUM |
| `UA-ROTATION` | 10 or more user agents from one IP | LOW to MEDIUM |
| `SCAN-BURST` | 100 or more paths and 50 or more errors in one minute | MEDIUM |

### Lists and keywords

| Check | What it means | Level |
|---|---|---|
| `IOC-IP` | The IP is on an attacker list | LOW to CRITICAL |
| `IOC-RANGE` | The IP is in a listed network, or next to a listed IP | INFO to MEDIUM |
| `IOC-ASN` | Same network operator as a listed IP | INFO to LOW |
| `KEYWORD` | A word you searched for with `--keyword` | as you set it |

**Common harmless reasons.** Many people behind one company address can cause `HIGH-RATE` and
`UA-ROTATION`. Backup and monitoring jobs can cause `EXFIL-VOLUME` and `BULK-DOWNLOAD`. A search
engine can cause `RECON-404`. A forgotten password can cause a small `AUTH-FAIL`. A page that only an
administrator uses can look like `ATTACKER-ONLY`. Check who the IP belongs to before you conclude anything.

## Attacker lists

IRTEX compares client IPs with the lists in `iocs/`. The release includes a snapshot of
[offensive.agency](https://www.offensive.agency)'s list of hosts that run attack agents (data by
[ONYPHE](https://www.onyphe.io)), indicators from ThreatDefence, and addresses from published reports.

| Match | Level |
|---|---|
| The exact IP is listed | CRITICAL, lowered step by step when the listing is weak or old |
| The IP is in a listed network | MEDIUM if it also attacked, otherwise LOW |
| The IP is in the same /24 as a listed IP | LOW if it also attacked, otherwise INFO |
| Same network operator (ASN) | LOW if it also attacked and the operator is not a big cloud, otherwise INFO |

An exact match loses one level for each of these: the source is not very sure; the host has been
listed for 30 days or more (more likely a regular scanner); the activity in your logs is more than 30 days
away from when the host was seen. Addresses change owners, so read `IOCDetail` in `ip_summary.csv`:
it shows the source, the confidence and the dates.

### Your own list

Put a file in `iocs/` to use it in every scan, or give it once with `--ioc-file`. Three forms work:

- **Plain text:** one IP or network per line. Text after a space or comma becomes the description;
  `#` starts a comment.
- **CSV** with a header line. Only `indicator` is required:

  ```
  indicator,source,context,confidence,first_seen,last_seen
  203.0.113.99,case 42,webshell operator,high,2026-12-01,2026-12-05
  ```

- **JSON:** every IP or network in it is used.

### The live lookup (opt-in)

offensive.agency can also be asked directly. This **sends client IPs from your logs to an outside
service**, so it is off unless you ask for it. Check that you are allowed to do that in your case.

```
irtex scan logs -w --lookup-offensive-agency -o out
```

This needs `curl`. What was sent and what came back is kept in `out/intel/`. To control the step
yourself, export the IPs, look them up, and load the answer:

```
irtex scan logs -w --export-ips ips.txt -o out1
curl -s https://www.offensive.agency/api/v1/lookup --data-binary @ips.txt -o answer.json
irtex scan logs -w --ioc-file answer.json -o out2
```

IRTEX prints the exact commands for your files. In PowerShell, type `curl.exe`, and put quotes
around `"@ips.txt"`.

## Settings

All settings are text files in `config/`. Changes apply to the next scan, and `audit.log` records a
digest of them.

| File | What you can change |
|---|---|
| `irtex.yaml` | Thresholds of the behaviour checks, number of IP reports |
| `profiles.yaml` | Your own profiles |
| `formats.yaml` | [Custom log formats](#custom-log-formats) |
| `level_tuning.txt` | The level of single rules |
| `exclude_rules.txt` | Rules that never run |
| `noisy_rules.txt` | Rules that run only with `--noisy` or the `all` profile |
| `shared_asns.txt` | Big cloud and hosting networks, where a neighbour means little |

### Change a threshold

Every value in `irtex.yaml` is explained in the file. For a site with large downloads you might set:

```yaml
thresholds:
  exfil_bytes: 1000000000    # EXFIL-VOLUME from 1 GB instead of 100 MB
  bulk_files: 1000           # BULK-DOWNLOAD from 1,000 files instead of 200
  rate_low: 120              # HIGH-RATE from 120 requests a minute instead of 60
```

### Quiet a loud rule

First find the rule in `detections_by_rule.csv`. Then either lower it, in `level_tuning.txt`:

```
HEADLESS-AUTOMATION-UA, informational
```

or turn it off, in `exclude_rules.txt`:

```
TOOL-UA
```

Prefer lowering. A rule you turned off cannot help you in the next case.

### Your own profiles

In `profiles.yaml`:

```yaml
mine:
  description: my rules and the IRTEX rules, medium and above
  rulesets: [irtex, local]
  min_rule_level: medium
```

Then use `-p mine`. Other keys: `categories`, `statuses`, `logsources`, `crs_paranoia`, `owasp_only`,
`kev_only`, `noisy`, `brief` and `rules_only`.

## Write your own rule

Rules are [Sigma](https://sigmahq.io) files, with an optional `irtex:` block. Put yours in
`rules/local/`, which updates never touch.

This rule flags an export page that only people on the internal network should use. Save it as
`rules/local/acme-export.yml`:

```yaml
title: Export function of the Acme shop called
id: 3f0a6d0e-6a8f-4b61-9f0e-2f6f6a1f7a11     # any new UUID
status: experimental
description: The admin export was called from outside the internal network.
author: Your name
logsource:
  category: webserver
detection:
  selection:
    cs-method: GET
    c-uri|contains: '/admin/export.php'
  filter:
    c-ip|cidr: 10.0.0.0/8
  condition: selection and not filter
level: high
irtex:
  id: ACME-EXPORT
  category: exfil
```

Check that it works, then see that it is used:

```
irtex validate --rule ACME-EXPORT
irtex list-rules -p core
```

**Fields you can test:** `c-uri` (path and query), `cs-uri-stem` (path), `cs-uri-query`, `cs-method`,
`sc-status`, `cs-user-agent`, `cs-referer`, `cs-host`, `cs-username`, `c-ip`, `sc-bytes`, `time-taken`,
`sc-substatus`, `sc-win32-status` and `x-forwarded-for`.

**Ways to compare:** `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `cased`, `exists`, `gt`,
`gte`, `lt`, `lte`, `base64`, `base64offset`, `windash`.

**The `irtex:` block:**

| Key | Meaning |
|---|---|
| `id` | Short name shown in the outputs. Default: the file name |
| `category` | `webshell`, `exfil`, `collection`, `exploit`, `creds`, `agentic`, `c2`, `recon`, `ioc`, `info` |
| `cve`, `owasp` | Vulnerability and OWASP category |
| `priority` | Decides which rule becomes the label when levels are equal |
| `fixed: true` | The level does not depend on the answer |
| `response` | A level per answer class, for example `success: critical`, `error: high`, `other: low` |
| `formats` | Only for these log formats, for example `[iis]` |

URLs are tested both as logged and fully decoded, so you do not need to write encoded variants. Avoid
look-around in regular expressions. Sigma's `count() by` is not supported.

## Other commands

### irtex list-profiles

Shows the profiles, also your own.

### irtex list-rules

Lists the rules of a profile: level, set, category, ID and title. `-p NAME` picks the profile,
`--warnings` also shows rules that were left out and why. One SigmaHQ rule is always left out in
0.3.0, because it tests something access logs do not contain.

### irtex validate

Proves that the rules and log formats work on your machine. For every rule it builds a request that
should trigger it, writes it in five log formats, reads it back, and checks that the rule fires. It
takes a few seconds:

```
2. Rules: a triggering request for each of 736 rules, in 5 formats
   OK 736
   IIS        fires  736, missed    0
   Combined   fires  704, missed    0
```

A format can show fewer than 736 without a problem: Apache combined, for example, does not record the
host name, so rules that need it cannot fire there.

| Option | What it does |
|---|---|
| `-o`, `--out DIR` | Where to write the samples and `validation.csv`. Default: `irtex_validation` |
| `--rule TEXT` | Only rules whose ID contains this text |
| `-r`, `--config` | Other rules or config folder |

Run it after an update and after writing a rule. It exits with an error when something does not work,
so it also fits an automated check.

## Update rules and lists

The updater is the only part that downloads anything, and only when you run it. It needs Python 3.8 or
newer, PyYAML (`pip install pyyaml`), and works best with git installed.

```bash
python3 tools/irtex_update.py                          # everything
python3 tools/irtex_update.py irtex offensiveagency    # only some sources
python3 tools/irtex_update.py --list                   # names of the sources
irtex validate                                         # check afterwards
```

On Windows, use `py tools\irtex_update.py`.

| Source | What it updates |
|---|---|
| `irtex` | IRTEX's own rules, also between releases. The old files are kept in `backup/` |
| `sigmahq`, `threatdefence`, `crowdsec`, `crs` | Rules from those projects |
| `kev` | CISA's catalog of exploited vulnerabilities |
| `asn` | Which network an IP belongs to |
| `offensiveagency` | Hosts that run attack agents. This list changes daily |
| `kevcoverage` | No download: writes `kev/coverage.csv` and `kev/coverage_gaps.txt`, which show exploited vulnerabilities without a rule |

**Before each case,** run it once. **Without internet,** download the sources on another machine and use
`--from-dir DIR`, or copy a whole updated IRTEX folder over.

Do not change files in `rules/irtex/`: an update replaces them. Use `rules/local/` and
`level_tuning.txt` instead.

## Big cases and live servers

IRTEX uses only part of the machine by default, and never more memory than its limit:

| `--resources` | Processor cores | Priority | Memory limit |
|---|---|---|---|
| `min` | one | lowest | a quarter of the free memory |
| `standard` (default) | half | below normal | half of the free memory |
| `max` | all | normal | 90% of the free memory |

The results are the same at every level; only the time differs.

**On a live server,** use `--resources min`, and write the output to a disk with free space. Better
still, copy the logs and scan them elsewhere.

**How much memory?** A full scan needs about 0.2 GB per million requests. With `--rules-only` the
need stays about the same however big the logs are.

**Measured** on 4 cores and 15 GB of memory, with 42.7 million requests (11 GB of logs in one zip):

| Scan | Time | Peak memory |
|---|---|---|
| full, `max` | 130 s | 7.6 GB |
| full, `standard` | 196 s | 7.4 GB |
| `--rules-only`, `max` | 61 s | 1.2 GB |
| `--rules-only`, `standard` | 97 s | 0.9 GB |

**A good way through a huge case:** run `-p quick` first. Look at the worst IPs and the time range.
Then run a full scan on the interesting days with `--from` and `--to`. Requests outside the window
are not kept, so it needs less memory.

While it runs, one line shows the progress:

```
[#####.......]  41%  reading 4.1 GB of 10.0 GB  RAM 2.3 GB of 7.5 GB  about 3 min left
```

If the scan reaches its memory limit, it stops cleanly and tells you what to do. It then writes only
`audit.log`, no results.

## Troubleshooting

`irtex` ends with exit code 0 when it worked, 1 when it stopped with an error, and 2 when an option is wrong.

| Message or problem | What to do |
|---|---|
| Windows: an application control policy blocked this file | Smart App Control. See [Windows](#windows) |
| Linux: `version 'GLIBC_2.39' not found` | The system is too old for the bundle. See [Linux](#linux) |
| `no log files found under ...` | The path is wrong, or the file names do not look like logs. Name the file itself, or use `--glob "*.txt"` |
| `no request could be read from these files` | Unknown format. Describe it with [`--format`](#custom-log-formats). For IIS, check that the `#Fields:` line is there |
| `all ... requests are outside the time window` | `--from` and `--to` are in UTC. Check the time range in a scan without them |
| `it reached its memory limit` | Use `--rules-only`, `--resources max`, `--max-memory`, or scan fewer days at a time |
| `unknown profile ...` | Check the name with `irtex list-profiles` |
| `no rules folder at ...` | The program was moved away from its folders. Move it back, or use `-r` |
| Many lines "not readable" | `audit.log` shows the first ones. Often a cut file, or a second format in the same file |
| All requests come from one or two IPs | A proxy in front. Use [`--client`](#client-address) |
| Times are off by some hours | Outputs are in UTC. IIS logs in UTC by default; Apache logs carry their own offset. For a custom format, set `utc_offset` |
| Nothing found, but you are sure there was an attack | Check that the logs cover the time. Try `-p all`. Search with `--keyword`. Attacks in POST bodies do not show in access logs |
| Far too much found | Filter `Response` = SUCCESS first, use `-p essential`, and [quiet loud rules](#quiet-a-loud-rule) |
| A result differs from last time | Compare the two `audit.log` files: version, rules digest, config digest and settings |

Still stuck, or found a bug? Open an [issue](https://github.com/xqtrai/irtex/issues). Please replace
real IPs, host names and user names first. For a security problem, use **Report a vulnerability** in
the repository's [Security tab](https://github.com/xqtrai/irtex/security).

## Good to know

**Limits**

- Access logs do not hold request bodies, most headers or page content. An attack inside a POST body is
  visible only through its effects.
- No finding does not mean no attack. Logs may be missing, or the attacker may have deleted them.
- Rules can be wrong in both directions. Treat them as pointers for a person.

**Privacy**

- The outputs contain what the logs contain: IP addresses, user names, and sometimes passwords and
  tokens in URLs. Protect the output folder like the logs, and check it before you share it.
- A scan works offline. Only `--lookup-offensive-agency` sends anything, and only the updater downloads.

**Handling evidence**

- IRTEX opens log files for reading only, and writes only to the output folder (and to the file you name with `--export-ips`).
- The same logs, rules and settings give the same results on every run.
- Control characters in the logs are shown in a harmless form (`\x1b`), so a crafted user agent cannot
  trick your terminal.

**More to read**

- [README](https://github.com/xqtrai/irtex#readme): the reference, with the sources behind the detections
- [Architecture](https://github.com/xqtrai/irtex/blob/main/docs/ARCHITECTURE.md): how it works inside
- [Changelog](https://github.com/xqtrai/irtex/blob/main/CHANGELOG.md): what each version changed
- [Introducing IRTEX]({{ site.baseurl }}/2026/12/24/introducing-irtex.html): why I built it

If something on this page is unclear or wrong, please
[tell me](https://github.com/xqtrai/irtex/issues). It helps the next person too.
