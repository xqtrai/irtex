# Third-party content

| Folder | Source | Licence |
|---|---|---|
| `rules/sigmahq/` | SigmaHQ, https://github.com/SigmaHQ/sigma | Detection Rule License 1.1 (keep the authors' attribution in each rule) |
| `rules/threatdefence/` | ThreatDefence agentic-attack-detections, https://github.com/ThreatDefence/agentic-attack-detections | MIT |
| `rules/threatdefence/_indicators/`, `iocs/threatdefence.csv` | generated from ThreatDefence `iocs/indicators.csv` | MIT |
| `rules/crs/` | converted from the OWASP Core Rule Set, https://github.com/coreruleset/coreruleset | Apache License 2.0 |
| `kev/` | CISA Known Exploited Vulnerabilities catalog | public domain (CC0) |
| `iocs/asn/` | DB-IP IP to ASN Lite, via https://github.com/sapics/ip-location-db | CC BY 4.0. "IP to ASN data by DB-IP.com" (https://db-ip.com) |
| `iocs/offensive_agency.csv`, `rules/offensiveagency/` | snapshot generated from https://www.offensive.agency/ public lists (api/v1/hosts, api/ips.txt, api/domains.txt), refreshed with each IRTEX release | subject to offensive.agency's terms |
| `iocs/irtex_builtin.csv` | addresses published by Microsoft, Wiz, Datadog, CrowdStrike, FBI, Cisco Talos, ReversingLabs and ThreatDefence | facts from public reports |

offensive.agency lists and answers (downloaded by you, by `irtex_update.py offensiveagency` or by
`--lookup-offensive-agency`) are subject to that service's terms.
