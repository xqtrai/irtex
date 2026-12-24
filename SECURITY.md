# Security

IRTEX reads logs that attackers partly wrote, so a bug in how it reads them matters. Thank you for
taking the time to report one.

## Reporting

Please report a security problem privately, through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Please do not open a public issue for it.

It helps to include:

- the IRTEX version (`irtex --version`) and the operating system;
- the smallest log line, rule or config file that shows the problem (replace real IP addresses,
  host names and user names first);
- what happened, and what you expected.

IRTEX is a small project maintained in spare time, so an answer can take a few days. Once a fix
is out, the CHANGELOG credits the reporter, unless you would rather not be named.

## What counts

Problems in what IRTEX does with untrusted input, for example:

- a log line or log file that makes a scan crash, hang or use unbounded memory;
- a log value that reaches a report, the console or a file name in a form that can act or
  mislead (terminal escape codes, spreadsheet formulas, reversed text, paths);
- a log line that hides a request from the rules, or makes IRTEX attribute it to the wrong client;
- a rule or config file that makes IRTEX run code, read files it was not given, or hang;
- `tools/irtex_update.py` writing outside its folders or trusting data it should check;
- anything sent over the network without `--lookup-offensive-agency`.

A rule that misses an attack, or a false positive, is not a security problem: please open a normal
issue for those.

## Supported versions

Only the latest release gets fixes. IRTEX is still alpha, so please update before reporting.
