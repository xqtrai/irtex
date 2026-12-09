# Third-party content

| Folder | Source | Licence |
|---|---|---|
| `rules/sigmahq/` | SigmaHQ, https://github.com/SigmaHQ/sigma | Detection Rule License 1.1, [LICENSES/DRL-1.1-SigmaHQ.txt](LICENSES/DRL-1.1-SigmaHQ.txt). Each rule keeps its `author` field; IRTEX shows it in `detections_by_rule.csv` and as `rule.author` in the JSON output |
| `rules/threatdefence/` | ThreatDefence agentic-attack-detections, https://github.com/ThreatDefence/agentic-attack-detections | MIT, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors, [LICENSES/MIT-ThreatDefence.txt](LICENSES/MIT-ThreatDefence.txt) |
| `rules/threatdefence/_indicators/`, `iocs/threatdefence.csv` | generated from ThreatDefence `iocs/indicators.csv` | MIT, as above |
| `rules/crs/` | converted from the OWASP Core Rule Set, https://github.com/coreruleset/coreruleset (Copyright 2026 OWASP CRS project). Modified: rewritten as Sigma rules for log lines; rules that need request bodies, headers or libinjection are left out | Apache License 2.0, [LICENSES/Apache-2.0-OWASP-CRS.txt](LICENSES/Apache-2.0-OWASP-CRS.txt) |
| `kev/` | CISA Known Exploited Vulnerabilities catalog | public domain (CC0) |
| `iocs/asn/` | DB-IP IP to ASN Lite, via https://github.com/sapics/ip-location-db | CC BY 4.0. "IP to ASN data by DB-IP.com" (https://db-ip.com), [LICENSES/CC-BY-4.0-DB-IP.txt](LICENSES/CC-BY-4.0-DB-IP.txt) |
| `iocs/offensive_agency.csv`, `rules/offensiveagency/` | snapshot generated from https://www.offensive.agency/ public lists (api/v1/hosts, api/ips.txt, api/domains.txt), refreshed with each IRTEX release | Data by ONYPHE (https://www.onyphe.io), published by offensive.agency; free to use with credit to both; subject to offensive.agency's terms |
| `iocs/irtex_builtin.csv` | addresses published by Microsoft, Wiz, Datadog, CrowdStrike, FBI, Cisco Talos, ReversingLabs and ThreatDefence | facts from public reports |

offensive.agency lists and answers (downloaded by you, by `irtex_update.py offensiveagency` or by
`--lookup-offensive-agency`) are subject to that service's terms.

## Rust libraries in the binaries

The `irtex` and `irtex.exe` programs include about 150 open-source Rust crates, mostly under MIT
or Apache 2.0. Each crate's licence and notice files are in
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt), generated with
`python3 tools/third_party_licenses.py`.
