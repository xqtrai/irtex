---
layout: post
title: "IRTEX: incident response for agentic attacks, starting from the web logs"
date: 2026-12-24
author: Mario Krbot
redirect_from:
  - /2026/12/08/introducing-irtex.html
  - /2026/12/09/introducing-irtex.html
  - /2026/12/13/introducing-irtex.html
---

After a few nights of building and testing, I want to share **IRTEX**: an incident response tool
for agentic offensive frameworks, at the level where "ARTEX and friends" (as Google Threat
Intelligence calls them) usually start: the web access logs.

It is an early release, but I already find it useful, so I'm sharing it.

**Update, 24 December:** IRTEX 0.3.0-alpha "Light Footprint" is out. After 0.2.0 I ran it on
bigger cases, and on a laptop a scan of a large IIS archive could take all the free memory. That
should not happen with a tool you may run on a live server, so this release keeps a scan to a
share of the machine and stops it cleanly before memory runs out. For very big cases there is a
rules-only mode that needs little memory, and IRTEX's own rules can now be updated between
releases. It also adds CrowdSec's virtual patches and more rules for web-facing CISA KEV CVEs.
The details are in the [release notes](https://github.com/xqtrai/irtex/releases/tag/v0.3.0-alpha).
(0.2.0-alpha, 13 December, added the rules from the first week of NemesIIS reporting.)

## Who it is for

If you are going through millions of web access log lines connected to an ARTEX intrusion right
now, this tool is for you. I hope it saves you a few long nights.

When the volume is overwhelming and you are in the middle of an incident, sometimes you want to
put the raw logs into your AI agentic stack on cloud models and ask it what happened. Those logs hold sensitive data:
client IPs, user names, session tokens, internal paths. A purpose-built tool is much faster, it gives the same answer every time,
and the logs never leave your machine.

In attacks driven by AI agents, the techniques are mostly the same old ones. What differs is the **speed, volume and diversity**: an agent tries hundreds of variants in minutes,
adapts after every error, rotates IPs and user agents, and goes for the data.

## What it does

[![IRTEX components]({{ site.baseurl }}/assets/img/components.svg)]({{ site.baseurl }}/assets/img/components.svg)
*Click a diagram to open it full size.*

- **Reads many log formats:** IIS, Apache and Nginx, JSON access logs, AWS ALB, ELB and
  CloudFront, HAProxy, Zeek, delimited and custom layouts. Plain, compressed or zipped, in parallel.
- **Embedded detection rules:** SigmaHQ, the ThreatDefence agentic-attack-detections, OWASP Core
  Rule Set and CrowdSec virtual patches (converted for log lines), IRTEX's own rules for
  exploitation, exfiltration and AI agent patterns, and CISA KEV flags. IRTEX's rules can be
  updated between releases.
- **Attacker infrastructure:** IPs and domains from offensive.agency's lists of hosts running
  attack agents, plus IOC ranges and ASNs.
- **Rated by the answer.** A probe answered 404 is noise; the same probe answered 200 is an
  incident. IRTEX also spots catch-all pages (soft 404s), so they don't count as success or as
  data taken.
- **Aggregation to spot anomalies:** suspicious IPs, user agents, requests and responses; 38
  behaviour checks per IP (exfiltration volume, ID enumeration, scraping, password spraying,
  adaptive retries, agent patterns); IPs scored, ranked and clustered.
- **Light on the machine:** a scan uses a share of the cores and memory you choose and stops
  cleanly at its limit, so it can run next to other work or on a busy server.
- **Outputs for people and machines:** a summary, a timeline, one report per top IP, CSV tables,
  JSON for a SIEM or a notebook, and an audit log of every file read and written, with SHA-256.

Three principles drive it:

1. **Deterministic.** The same logs and rules give the same ranks, levels and timeline every time.
2. **Offline.** A scan sends nothing anywhere. The one online lookup is opt-in.
3. **Fast.** Written in Rust. Each distinct value is checked once, so millions of requests take
   seconds, not hours.

The aim is to **speed up human analysis**: you start from the fifty requests that matter
instead of fifty million.

## How to use it in an investigation

[![Scan pipeline]({{ site.baseurl }}/assets/img/pipeline.svg)]({{ site.baseurl }}/assets/img/pipeline.svg)

These are the questions you usually have to answer first:

- **What was the initial vector?** An exploited vulnerability, brute-forced or stolen credentials,
  or a service that was publicly exposed by accident.
- **What left?** Exfiltrated volume, and which endpoints served it.
- **Where to pivot?** Accounts, webshells, payload hosts and IPs that link to other parts of the
  environment.
- **Is there more?** Anything that points to a compromise at the operating system level, which you
  then confirm on the host.

IRTEX puts these up front: the top IPs with what they did and whether it worked, the affected
endpoints, the data volumes, activity over time, and for each of the worst IPs a report and its
full timeline.

## Try it

Download a release from [GitHub](https://github.com/xqtrai/irtex), then:

```
irtex scan /cases/web01/logs                 # a wizard asks what to check
irtex scan /cases/web01/logs -w -p core      # no questions
irtex scan /cases/web01/logs -w --json       # also JSON for a SIEM or a notebook
irtex scan /cases/web01/logs -w --rules-only # a very big case: rule matches only, little memory
```

The [documentation]({{ site.baseurl }}/docs/) covers the rest: how to install it, every option, every
output, and how to work through a case step by step.

No logs at hand? IRTEX ships a generator for synthetic logs with planted ARTEX-style attacks (see
[TESTING.md](https://github.com/xqtrai/irtex/blob/main/docs/TESTING.md)).

## Before the next incident

Tools like this help you after an incident or for threat hunting. Make sure you can also spot these
attacks in your own environment while they happen:

- **Visibility at the application level, in a central place.** If an AI agent is on the system,
  expect log tampering and deletion. Logs that only live on the compromised server may not be
  there when you need them.
- **Blocking and rate limiting.** An agent's speed is its strength; take it away.
- **A well-configured WAF with full coverage**, and application detection and response (ADR),
  which is worth looking at.

## The new normal

Last November, Claude Opus 4.5 was a big deal for AI in general. This November, we are all seeing
the impact on cybersecurity: AI agentic attacks became the new normal.

We are at a very early stage of exploring what is possible, on both sides. Maturity will come with
more sophistication and speed.

If IRTEX helps even one team that is in the middle of an incident right now, it was worth building.
I hope you are not one of them and you are just threat hunting. Either way, this is my small
contribution. It is still an alpha release, so it is far from perfect.

## What's next

This is the first step. The [roadmap](https://github.com/xqtrai/irtex#roadmap) is in the README.
Feedback, rules and log format samples are very welcome:
[github.com/xqtrai/irtex](https://github.com/xqtrai/irtex).

## Useful sources

The reports behind IRTEX's detections, from Google, Microsoft, Wiz, Unit 42, Huntress, the FBI,
ThreatDefence and others, are listed in
[SOURCES.md](https://github.com/xqtrai/irtex/blob/main/docs/SOURCES.md). A few to start with:

- [ARTEX and friends: enter agentic offensive frameworks](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) (Google Cloud)
- [What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) (Microsoft)
- [FBI FLASH 261113](https://www.ic3.gov/CSA/2026/261113.pdf)
- [ARTEX agentic attack framework: detection and hunting](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) (ThreatDefence)
- [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)
- [offensive.agency](https://www.offensive.agency/)

---

*Mario Krbot, incident responder and GIAC certified professional ([credential](https://www.giac.org/certified-professional/Mario-Krbot/237667)).
Find me on [LinkedIn](https://hr.linkedin.com/in/mario-krbot).*
