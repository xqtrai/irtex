# Third-party content

| Folder | Source | Licence |
|---|---|---|
| `rules/sigmahq/` | SigmaHQ, https://github.com/SigmaHQ/sigma | Detection Rule License 1.1, [LICENSES/DRL-1.1-SigmaHQ.txt](LICENSES/DRL-1.1-SigmaHQ.txt). Each rule keeps its `author` field; IRTEX shows it in `detections_by_rule.csv` and as `rule.author` in the JSON output |
| `rules/threatdefence/` | ThreatDefence agentic-attack-detections, https://github.com/ThreatDefence/agentic-attack-detections | MIT, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors, [LICENSES/MIT-ThreatDefence.txt](LICENSES/MIT-ThreatDefence.txt) |
| `rules/threatdefence/_indicators/`, `iocs/threatdefence.csv` | generated from ThreatDefence `iocs/indicators.csv` | MIT, as above |
| `rules/crs/` | converted from the OWASP Core Rule Set, https://github.com/coreruleset/coreruleset (Copyright 2026 OWASP CRS project). Modified: rewritten as Sigma rules for log lines; rules that need request bodies, headers or libinjection are left out | Apache License 2.0, [LICENSES/Apache-2.0-OWASP-CRS.txt](LICENSES/Apache-2.0-OWASP-CRS.txt) |
| `rules/crowdsec/` | converted from the CrowdSec hub appsec rules, https://github.com/crowdsecurity/hub (`appsec-rules/crowdsecurity`). Modified: rewritten as Sigma rules for log lines; only the conditions an access log shows are kept | MIT, Copyright (c) 2025 CrowdSecurity, [LICENSES/MIT-CrowdSec-hub.txt](LICENSES/MIT-CrowdSec-hub.txt) |
| `rules/irtex/webshell/webshell-name-known.yml`, `rules/irtex/creds/ai-tool-credentials.yml`, `rules/irtex/creds/ai-tool-config.yml`, additions to `cloud-creds-file.yml` and `sensitive-file.yml` | file names taken from CrowdSec sec-lists, https://github.com/crowdsecurity/sec-lists (`web/backdoors.txt`, `web/sensitive_data.txt`) | MIT, Copyright (c) 2020 crowdsecurity, [LICENSES/MIT-CrowdSec-sec-lists.txt](LICENSES/MIT-CrowdSec-sec-lists.txt) |
| `kev/` | CISA Known Exploited Vulnerabilities catalog | public domain (CC0) |
| `iocs/asn/` | DB-IP IP to ASN Lite, via https://github.com/sapics/ip-location-db | CC BY 4.0. "IP to ASN data by DB-IP.com" (https://db-ip.com), [LICENSES/CC-BY-4.0-DB-IP.txt](LICENSES/CC-BY-4.0-DB-IP.txt) |
| `iocs/offensive_agency.csv`, `rules/offensiveagency/` | snapshot generated from https://www.offensive.agency/ public lists (api/v1/hosts, api/ips.txt, api/domains.txt), refreshed with each IRTEX release | Data by ONYPHE (https://www.onyphe.io), published by offensive.agency; free to use with credit to both; subject to offensive.agency's terms |
| `rules/irtex/campaigns/tdgate-*.yml`, `rules/irtex/agentic/recon-ua.yml` | adapted from Cyfar's cyfar-detections, https://github.com/boredchilada/cyfar-detections (Copyright 2026 Cyfar, https://cyfar.ca). Modified: Suricata and Sigma logic rewritten as IRTEX rules for web server and proxy logs; author and reference metadata kept | Apache License 2.0 with Cyfar's NOTICE, [LICENSES/Apache-2.0-Cyfar.txt](LICENSES/Apache-2.0-Cyfar.txt) |
| `rules/irtex/agentic/ai-pentest-signatures.yml` | tier T1 signatures of ai-agent-attack-signatures, https://github.com/Raven-Gt/ai-agent-attack-signatures (MIT part only, nothing from its `signatures/agpl/` folder) | MIT, Copyright (c) 2026 ai-agent-attack-signatures contributors, [LICENSES/MIT-ai-agent-attack-signatures.txt](LICENSES/MIT-ai-agent-attack-signatures.txt) |
| `iocs/irtex_builtin.csv` | addresses published by Microsoft, Wiz, Datadog, CrowdStrike, FBI, Cisco Talos, ReversingLabs, ThreatDefence, Bitdefender, Elastic and Cyfar | facts from public reports |

offensive.agency lists and answers (downloaded by you, by `irtex_update.py offensiveagency` or by
`--lookup-offensive-agency`) are subject to that service's terms.

## Rust libraries in the binaries

The `irtex` and `irtex.exe` programs include about 150 open-source Rust crates, mostly under MIT
or Apache 2.0. Each crate's licence and notice files are in
[THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt), generated with
`python3 tools/third_party_licenses.py`.
