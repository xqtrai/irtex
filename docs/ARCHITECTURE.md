# IRTEX architecture

IRTEX is one binary, the engine, plus folders of content: rules, intelligence and configuration.
The content is updated on its own schedule, by `tools/irtex_update.py`. A scan reads logs,
evaluates rules once per distinct value, adds what single requests cannot show (answer classes,
behaviour per IP, threat intelligence), and writes reports for people (text and CSV) and for
machines (JSON).

The diagrams below are Mermaid, which GitHub renders as pictures. SVG copies for viewers without
Mermaid are in [`docs/img/`](img/) (`components`, `pipeline`, `engine`, `level`, `ip`, `update`,
`json`, `modules`).

## 1. Components

```mermaid
flowchart LR
    subgraph content["Content (updated on its own)"]
        R["rules/<br/>Sigma YAML + irtex block"]
        K["kev/<br/>CISA KEV catalog"]
        I["iocs/<br/>IOC lists + ASN data"]
        C["config/<br/>profiles, thresholds, tuning, formats"]
    end
    subgraph engine["IRTEX binary"]
        IN["Reader<br/>files, archives, chunks"]
        PA["Parsers<br/>15 log layouts + custom"]
        EV[("Events<br/>interned strings")]
        RL["Rule loader<br/>Sigma to atoms"]
        DE["Detection engine<br/>one pass per distinct value"]
        AN["Analysis<br/>answer class, soft 404,<br/>labels, behaviour checks"]
        TI["Threat intel<br/>IOC, range, ASN"]
        AG["IP aggregation<br/>level, score, clusters"]
        RP["Reports"]
    end
    subgraph outputs["Outputs"]
        TXT["summary.txt<br/>IP reports"]
        CSV["timeline.csv<br/>ip_summary.csv<br/>other tables"]
        JS["json/*.ndjson<br/>json/scan.json"]
        AU["audit.log<br/>files.csv"]
    end
    UP["tools/irtex_update.py"] --> content
    LOGS["Web access logs"] --> IN --> PA --> EV
    R --> RL
    K --> RL
    RL --> DE
    EV --> DE --> AN
    C --> AN
    I --> TI --> AG
    AN --> AG --> RP
    RP --> TXT
    RP --> CSV
    RP --> JS
    RP --> AU
```

## 2. Scan pipeline

```mermaid
flowchart TD
    A["1. Find log files<br/>folders, globs, .gz .bz2 .xz .zst .zip"] --> B["2. Read in parallel<br/>reader threads cut chunks, parser threads parse"]
    B --> C["3. Detect the format per line<br/>IIS, Apache/Nginx, JSON, ALB/ELB, CloudFront,<br/>HAProxy, Zeek, delimited, custom"]
    C --> D["4. Narrow (optional)<br/>--from / --to, --ip, --keyword"]
    D --> E["5. Run the rules<br/>each distinct value once, URLs raw and decoded"]
    E --> F["6. Class the answers<br/>SUCCESS, SOFT-404, REDIRECT, DENIED,<br/>NOT-FOUND, REJECTED, SERVER-ERROR, UNKNOWN"]
    F --> G["7. Rate each request<br/>rule level adjusted by the answer, one label"]
    G --> H["8. Behaviour checks per IP<br/>exfiltration, collection, agents, accounts, scanning"]
    H --> I["9. Threat intelligence<br/>exact IOC, range, neighbour, ASN"]
    I --> J["10. Score, rank and cluster the IPs"]
    J --> K["11. Write outputs<br/>summary, timeline, tables, IP reports, JSON, audit log"]
```

**Resources.** Before reading, `res.rs` works out what the scan may use from `--resources`: the
worker threads, the CPU and disk priority (set before any worker starts, so every thread has it)
and the memory limit (a share of the RAM free at start, or `--max-memory`; in a container, the
container's limit counts). A guard thread reads the memory in use ten times a second. Readers stop
taking new chunks when it is over the limit, and the later stages check it between steps; the scan
then stops, writes audit.log and says what to do instead. The number of threads does not change
the results: chunks are joined back in order, and every sort that can meet equal keys has a
fixed tie-break.

**Status line.** `progress.rs` draws one line on stderr: the stage, its counter, the memory in use
and the time left. While reading, the time left is the rest of reading at its speed so far, plus
the later stages estimated from what has been read (requests, distinct strings, URLs and IPs,
projected to the whole input by how fast each has grown) and from what parsing one request costs
one thread on this machine. Each later stage reports its steps as shares of its time, so its
counter moves evenly. In a stage, the plan counts at first and the speed measured in the stage
takes over as it goes on. The behaviour checks are planned again from how much faster or slower
than planned the rules ran. With `IRTEX_TIMES=1` the scan also prints the time of each step.

**Rules only.** With `--rules-only`, steps 2 and 5 run together. Each parser thread runs the rules
on its chunk, with the chunk's own string table, and keeps only the requests that a rule or
keyword matched or that come from a watched IP (`--ip`, or an exact IOC). Their strings move to the
shared table; when no rule can bring a request to the timeline level, only its IP, method and host
are kept. Counts over every request are kept while reading: per IP, per answer, and the sizes the
soft-404 check needs. Steps 6 and 7 then run on the kept requests, step 8 is left out, and step 9
covers every IP seen. Memory grows with the matches, not with the logs.

## 3. Detection engine

Rules are compiled into **atoms**: one test on one field, such as "URL contains `/.git/config`" or
"status is 200". All literal atoms of all rules on a field are matched together in one pass, and
all regex atoms in one regex set. Every distinct value is tested once, so a user agent repeated a
million times costs one test.

```mermaid
flowchart LR
    subgraph compile["Load time"]
        Y["Sigma YAML"] --> P["Parse condition<br/>and, or, not, 1 of, all of"]
        P --> AT["Atoms<br/>field + view + test"]
        AT --> AC["Literal matcher<br/>per field: all literals"]
        AT --> RS["Regex set<br/>per field and view"]
        AT --> IX["Inverted index<br/>selective atom to rules"]
    end
    subgraph run["Scan time"]
        DV["Distinct values<br/>URL, UA, referrer, host, user, ..."] --> M["Match once<br/>raw and URL-decoded,<br/>path, query, extension views"]
        AC --> M
        RS --> M
        M --> HB["Atom hits per value"]
        HB --> CAND["Candidate rules<br/>from the index"]
        IX --> CAND
        CAND --> EVAL["Evaluate conditions<br/>per request"]
        EVAL --> HITS["Hits per request<br/>compressed"]
    end
```

## 4. How a request gets its level

The same probe means little when the server answers 404 and a lot when it answers 200 with
content. IRTEX rates the request by the rule and the answer together.

```mermaid
flowchart TD
    S["Request matched one or more rules"] --> L["Take the rule with the highest level,<br/>then priority, then phase: the label"]
    L --> Q{"Rule tests only the client<br/>or the status code?"}
    Q -- yes --> KEEP["Keep the rule level"]
    Q -- no --> RESP{"Answer class"}
    RESP -- "SUCCESS, SERVER-ERROR, UNKNOWN" --> KEEP
    RESP -- REDIRECT --> DOWN["One level lower<br/>never below LOW"]
    RESP -- "DENIED, NOT-FOUND,<br/>SOFT-404, REJECTED" --> LOW["LOW"]
    KEEP --> KEV{"KEV CVE used by ransomware<br/>and answered 2xx?"}
    KEV -- yes --> UP["One level higher"]
    KEV -- no --> DONE["Request level"]
    UP --> DONE
    DOWN --> DONE
    LOW --> DONE
```

A rule can set its own level per answer class in its `irtex.response` block, and
`config/level_tuning.txt` can change any rule's level without editing it.

## 5. From requests to IPs

```mermaid
flowchart LR
    RQ["Rated requests"] --> AGG["Per IP: highest level,<br/>rules hit, answers, data volume,<br/>user agents, accounts"]
    BH["Behaviour checks<br/>38 checks over the IP's requests"] --> AGG
    IOC["IOC match<br/>EXACT can reach CRITICAL,<br/>RANGE, NEIGHBOR, ASN are context"] --> AGG
    AGG --> SC["Level and score"]
    SC --> CL["Clusters<br/>same attack request, rare UA,<br/>same 2xx script, same /24, intent IDs"]
    CL --> RK["Ranking"]
    RK --> TOP["Top IPs get a report<br/>and a timeline of their own"]
```

## 6. Content updates

`tools/irtex_update.py` is the only part of IRTEX that goes online, and only when you run it. A
scan works fully offline.

```mermaid
flowchart LR
    SH["SigmaHQ"] --> U["irtex_update.py"]
    TD["ThreatDefence<br/>agentic-attack-detections"] --> U
    CRS["OWASP Core Rule Set"] --> U
    CS["CrowdSec hub<br/>appsec rules"] --> U
    KV["CISA KEV"] --> U
    DB["DB-IP ASN Lite"] --> U
    OA["offensive.agency<br/>public lists"] --> U
    U --> RR["rules/sigmahq<br/>rules/threatdefence<br/>rules/crs<br/>rules/crowdsec<br/>rules/offensiveagency"]
    U --> KK["kev/ + coverage report"]
    U --> II["iocs/ + iocs/asn"]
    RR --> V["irtex validate<br/>every rule must fire"]
```

## 7. JSON output and its consumers

`--json` writes the results as newline-delimited JSON with Elastic Common Schema field names
where one exists. See [JSON output](../README.md#json-output) for the files and fields.

```mermaid
flowchart LR
    SCAN["irtex scan --json"] --> E["json/events.ndjson<br/>flagged requests and IP findings"]
    SCAN --> IP["json/ips.ndjson<br/>one object per IP"]
    SCAN --> T["json/rules, affected, activity,<br/>clusters, responses, default_pages"]
    SCAN --> M["json/scan.json<br/>run metadata and headline numbers"]
    E --> SIEM["SIEM: Elastic, OpenSearch, Splunk<br/>bulk API or a file shipper"]
    IP --> SIEM
    E --> NB["Notebooks<br/>pandas read_json lines=True"]
    IP --> NB
    T --> NB
    M --> UI["GUI<br/>future release"]
    E --> UI
    IP --> UI
```

## 8. Source modules

| Module | Role |
|---|---|
| `main.rs` | Command line, wizard, the scan from start to end, `scan.json` |
| `lib.rs` | The modules below as a library, for `main.rs` and the fuzz targets in `fuzz/` |
| `input.rs` | Finding log files and reading them (plain or compressed) in chunks |
| `load.rs` | Parallel reading: reader threads cut chunks, parser threads make events (with `--rules-only`, they also run the rules and keep only the matches) |
| `parse.rs` | Log line parsers; every format becomes the same `Event` |
| `event.rs` | The request record and the string interner |
| `hunt.rs` | Time window, focus IPs, keywords |
| `rules.rs` | Sigma rules with the `irtex:` block: loading, conditions, atoms, KEV flags |
| `matcher.rs` | Literal matchers and regex sets per field and view |
| `engine.rs` | Runs the rules once per distinct value, with an inverted index |
| `analyze.rs` | Answer classes, soft 404s, labels, behaviour checks, IP aggregation, clusters |
| `intel.rs` | IOC lists, ASN data, the opt-in offensive.agency lookup |
| `net.rs` | IP addresses and networks as integers |
| `config.rs` | Thresholds, profiles, tuning lists, custom formats |
| `report.rs` | Text and CSV outputs, IP reports |
| `report/json.rs` | JSON outputs |
| `audit.rs` | audit.log and files.csv: what was read and written, with SHA-256 |
| `validate.rs` | `irtex validate`: format samples and a triggering request per rule |
| `res.rs` | Resource levels: threads, CPU and disk priority, the memory limit and its guard |
| `progress.rs` | The status line and its estimate of the time left |
| `util.rs` | Time, URL decoding, formatting |

```mermaid
flowchart TD
    main --> input --> load --> parse --> event
    main --> hunt
    main --> rules --> matcher
    main --> engine
    engine --> matcher
    main --> analyze
    main --> intel --> net
    main --> config
    main --> report --> json["report/json"]
    main --> audit
    main --> res
    main --> progress
    main --> validate
    validate --> parse
    validate --> engine
```

## 9. Design choices

- **Rules are data, not code.** Strings and regular expressions in Sigma YAML. The regex engine
  runs in linear time, and the few look-around patterns have a backtracking limit, so a hostile
  rule or log line cannot hang a scan.
- **One label per request.** The worst matching rule is the label; the others are listed next to
  it. Each row is easy to read, and nothing is lost.
- **The answer matters.** A probe answered 404 is noise; the same probe answered 200 is an
  incident. Catch-all pages (soft 404s) are detected so that they do not count as success or as
  data taken.
- **IPs, not only requests.** AI agents and exfiltration show over many requests: volume, rhythm,
  enumeration, retries after errors. The behaviour checks look at each IP's whole activity.
- **Safe next to other services.** A scan often runs on the server whose logs it reads. By
  default it uses half the cores at low priority and stops cleanly at a memory limit; slower is
  fine, starving the server is not.
- **Offline by default.** Nothing in a scan goes online unless you turn on the offensive.agency
  lookup. The audit log records what was read, with which settings and content, and what was
  written.
- **Proven, not assumed.** `irtex validate` builds a triggering request for every rule, writes it
  in several log formats, reads it back and checks that the rule fires.
