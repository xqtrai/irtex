# Testing IRTEX with synthetic logs

`tests/gen_logs.py` writes synthetic web logs with normal browsing and planted attacks, so you can
try IRTEX, learn its outputs and check that it works on your machine, without real case data.

## Requirements

Python 3.8 or newer. Nothing else.

## Generate the logs

```
python3 tests/gen_logs.py demo/logs                  # Linux, macOS
py tests\gen_logs.py C:\Cases\demo\logs              # Windows
```

It writes three files, one per log format IRTEX reads most often:

| File | Format | Site |
|---|---|---|
| `www_access.log.gz` | Apache/Nginx combined, gzip | www.example.com |
| `shop_access.json.log` | Nginx JSON, with X-Forwarded-For | shop.example.com; it answers every unknown path with its app page (a soft 404) |
| `u_ex261201.log` | IIS W3C | portal.example.com |

The logs cover 1 to 3 December 2026 (UTC) with about 180,000 requests (about 40 MB on disk). The
output is the same on every system and every run, so the results can be compared.

| Option | Meaning |
|---|---|
| `--scale N` | Multiply the background traffic: 1 gives about 180,000 requests, 25 about 4.5 million (1.3 GB), for speed and memory tests |

## Scan them

```
irtex scan demo/logs -w -p core -o demo/out
irtex scan demo/logs -w -p core --json -o demo/out     # with the JSON output
```

Open `demo/out/summary.txt`. The planted attackers come out on top and the benign crawler is not
flagged. [SCENARIOS.md](SCENARIOS.md) lists what is planted and the expected result for each IP.

## Check rules and formats

```
irtex validate -o demo/validation
```

This writes sample logs in every format IRTEX reads plus a triggering request for every rule, reads
them back and reports what fired. It ends with `All format samples read back exactly; every rule
that can be triggered fired.` See [Validating rules and formats](../README.md#validating-rules-and-formats).

## Check the JSON output

```python
import pandas as pd
ev = pd.read_json("demo/out/json/events.ndjson", lines=True)
ips = pd.read_json("demo/out/json/ips.ndjson", lines=True)
print(len(ev), "events;", ips[["source.ip", "irtex.level"]].head(15))
```

`events.ndjson` has the same rows as `timeline.csv`, and `ips.ndjson` the same IPs as
`ip_summary.csv`.
