---
layout: post
title: "IRTEX 0.1.1: looking for NemesIIS in the IIS logs"
date: 2026-12-09 10:00:00 +0000
author: Mario Krbot
---

On 8 December, Searchlight Cyber and Microsoft disclosed **NemesIIS (CVE-2026-142748)**: a
pre-authentication remote code execution in ASP.NET on .NET Framework, the classic ASP.NET that runs
on IIS. One request is enough, and it works against a default IIS installation. Microsoft rates it
9.8 and fixed it in the December .NET Framework updates.

At the time of writing, no exploitation in the wild has been reported, and the CVE is not in CISA's
KEV catalog. HoneyLabs saw no attempt in its honeypots in the first 14 hours. VulnCheck has
published a root cause analysis with a working proof of concept, so I expect that to change soon.

IRTEX 0.1.1 adds three rules for it. If you run IIS, here is how to check your logs.

## What an attempt looks like

ASP.NET puts the page path into a `#ExternalSource("<path>",<line>)` directive in the VB or C#
source it compiles. The path was not escaped, so a URL that carries a quote, a comma, a number, a
closing parenthesis and a line break closes the directive and adds code. Typographic quotes (`”`)
and the Unicode line separator (U+2028) get past the usual character checks. A long padded path with
`/..%20/`, or a cookieless session segment `/(S(...))/`, gets the request past the ASP.NET path
check and to a real page.

| Rule | Looks for |
|---|---|
| `NEMESIIS-BREAKOUT` | The directive breakout: quote, comma, line number, `)` and a line break, in any of the encodings seen so far |
| `NEMESIIS-VB-CODE` | VB.NET code in the URL, such as `New Net.WebClient` or `Shared Sub New` |
| `NEMESIIS-PATH` | The path tricks: long padded paths with odd dot segments, cookieless segments ending in `/..`, WinSxS |

## What the answer tells you

As with every IRTEX rule, the level depends on how the server answered:

- **500 or 200: CRITICAL.** The request reached the compiler. HoneyLabs saw 500 answers to these
  paths on a default IIS 10, where other missing pages answered 404. Check the host: `w3wp.exe`
  starting `vbc.exe` or a shell, and new files under `Temporary ASP.NET Files`.
- **404, 403 or 400: MEDIUM.** An attempt that did not get through. It is still worth knowing who is
  trying.

## Check your logs

```
irtex scan C:\inetpub\logs\LogFiles C:\Windows\System32\LogFiles\HTTPERR -w -p core
```

Include the HTTPERR folder. HTTP.sys refuses most attempts with a 400 before IIS sees them, so they
appear only there. In OffSeq's lab tests, 12 of 19 attempts were logged only in HTTPERR.

I tested the rules on OffSeq's public IIS and HTTPERR lab captures and on VulnCheck's proof of
concept. They flag the attempts and stay quiet on the benign requests in those captures and on the
IRTEX synthetic test logs. These rules are new and the vulnerability is one day old, so expect
updates as more details come out.

Patching is the fix. To check whether a server is patched, OffSeq's `Check-NemesIIS.ps1` compares
`System.Web.dll` with the fixed builds.

The release is on [GitHub](https://github.com/xqtrai/irtex/releases). It also adds the full
third-party licence texts and refreshes the offensive.agency and KEV data.

## Sources

- [NemesIIS](https://www.slcyber.io/research/nemesiis) (Searchlight Cyber, disclosure)
- [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) (Microsoft security update guide)
- [Upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359) (Microsoft)
- [CVE-2026-142748: Microsoft .NET Framework RCE Analysis](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis) (VulnCheck)
- [nemesiis-check](https://github.com/offseq/nemesiis-check) (OffSeq: host check, exposure scan, log hunt)
- [NemesIIS runs code on IIS from one request](https://honeylabs.net/blog/nemesiis-cve-2026-142748-iis-aspnet) (HoneyLabs)

---

*Mario Krbot, incident responder and GIAC certified professional ([credential](https://www.giac.org/certified-professional/Mario-Krbot/237667)).
Find me on [LinkedIn](https://hr.linkedin.com/in/mario-krbot).*
