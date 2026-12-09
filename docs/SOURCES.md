# Sources

The sources behind IRTEX: content it ships or downloads, and the reporting its detections are
built on.

## 1. Content IRTEX uses

These are loaded at scan time or downloaded by `tools/irtex_update.py`. Licences are in
[NOTICE.md](../NOTICE.md).

| Source | Link | Used for | Licence |
|---|---|---|---|
| ThreatDefence agentic-attack-detections | https://github.com/ThreatDefence/agentic-attack-detections | Sigma web and proxy rules, indicator rules, IOC IPs for ARTEX and other AI attack frameworks (`rules/threatdefence/`, `iocs/threatdefence.csv`) | MIT |
| SigmaHQ | https://github.com/SigmaHQ/sigma | Web server rules, emerging threats, threat hunting (`rules/sigmahq/`) | Detection Rule License 1.1 |
| OWASP Core Rule Set | https://github.com/coreruleset/coreruleset | WAF rules converted for log lines, paranoia levels 1 and 2 (`rules/crs/`) | Apache 2.0 |
| OWASP Top 10 | https://owasp.org/Top10/ | The `owasp` mapping of rules and the `owasp` profile | CC BY-SA 4.0 |
| CISA Known Exploited Vulnerabilities | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | KEV and ransomware flags, the `kev` profile, the coverage report (`kev/`) | CC0 |
| offensive.agency | https://www.offensive.agency/ | Public lists of hosts running an attack agent (`api/v1/hosts`, `api/ips.txt`, `api/domains.txt`) and the opt-in lookup API (`api/v1/lookup`) | the service's terms |
| DB-IP IP to ASN Lite, via sapics/ip-location-db | https://db-ip.com, https://github.com/sapics/ip-location-db | ASN of each client IP (`iocs/asn/`) | CC BY 4.0 |

## 2. Reporting on ARTEX and AI agent attacks

The reports below shaped the behaviour checks, rules, IOC IPs and levels. The table in the README
([Reporting behind the agent detections](../README.md#reporting-behind-the-agent-detections))
says what IRTEX took from each.

| Publisher | Title or topic | Link |
|---|---|---|
| Gambit Security | AI cyberattacks and autonomous agents | https://gambit.security/blog-posts/ai-cyberattacks-autonomous-agents |
| Huntress | Detecting ARTEX intrusions | https://www.huntress.com/blog/detecting-artex-intrusions |
| Strand Intelligence | Anatomy of ARTEX: infrastructure, indicators and implications | https://strandintelligence.com/blog/anatomy-of-artex-infrastructure-indicators-and-implications |
| Google Cloud (GTIG / Mandiant) | ARTEX and friends: enter agentic offensive frameworks | https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks |
| OpenAttacks | Project site | https://openattacks.ai/ |
| Aikido | AI incidents: root causes and patterns | https://www.aikido.dev/blog/ai-incidents-root-causes-patterns |
| Okta | How attackers use agentic offensive frameworks | https://www.okta.com/blog/threat-intelligence/how-attackers-use-agentic-offensive-frameworks/ |
| FBI (IC3) | FLASH advisory 261113 on ARTEX, with MITRE ATT&CK mapping | https://www.ic3.gov/CSA/2026/261113.pdf |
| thelocalh0st | ARTEX detection and forensics | https://thelocalh0st.com/posts/artex-detection-forensics/ |
| Manifold Security | ARTEX indicators from its source code | https://www.manifold.security/blog/artex-indicators-source-code |
| Andrew Baker | ARTEX is just the beginning: the next 6 to 12 months of autonomous cyber attacks | https://andrewbaker.ninja/2026/11/28/artex-is-just-the-beginning-the-next-6-to-12-months-of-autonomous-cyber-attacks/ |
| Microsoft Security | Threat actors use agentic AI tooling to find and abuse exposed secrets (2026-11-05) | https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/ |
| Microsoft Security | What defenders need to know about ARTEX, the agentic AI framework threat actors abuse (2026-11-25) | https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/ |
| Wiz | Agentic offensive frameworks: intent IDs, ARTEX and Cairn | https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn |
| Wiz | Agentic attacks: ARTEX and offensive AI frameworks in the wild | https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks |
| ThreatDefence | ARTEX agentic attack framework: detection and hunting | https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting |
| Gabriel Abdelgawad | What my SIEM missed when I ran ARTEX | https://www.gabrielabdelgawad.com/p/what-my-siem-missed-when-i-ran-artex |
| Palo Alto Networks Unit 42 | Autonomous AI agent threat campaigns | https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/ |
| InfraWatch | The autonomy of the autonomous intrusions | https://infrawatch.com/blog/the-autonomy-of-the-autonomous-intrusions |

## 3. New vulnerabilities

| Vulnerability | Publisher | Title or topic | Link |
|---|---|---|---|
| NemesIIS, CVE-2026-142748 | Searchlight Cyber | Disclosure (Adam Kues), 2026-12-08 | https://www.slcyber.io/research/nemesiis |
| NemesIIS, CVE-2026-142748 | Microsoft | Security update guide | https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 |
| NemesIIS, CVE-2026-142748 | Microsoft (Azure Network Security) | Upgrade guidance and Azure WAF mitigations, with the WAF rules | https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359 |
| NemesIIS, CVE-2026-142748 | VulnCheck | Root cause, public proof of concept, Snort and Suricata rules | https://www.vulncheck.com/blog/cve-2026-142748-nemesiis |
| NemesIIS, CVE-2026-142748 | OffSeq | nemesiis-check: host check, exposure scan, IIS and HTTPERR log hunt, lab log captures | https://github.com/offseq/nemesiis-check |
| NemesIIS, CVE-2026-142748 | HoneyLabs | Honeypot timeline, log hunts, 500 answers on vulnerable servers | https://honeylabs.net/blog/nemesiis-cve-2026-142748-iis-aspnet |

