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

## Fuzz the parsers, the file reader and the rule loader

The fuzz targets in `fuzz/` feed random input to:
- `parse_lines`: the log parsers;
- `detect`: the parsers plus every shipped rule;
- `rules_only`: one chunk read the way the full scan reads it and the way the rules-only scan
  does; a difference in the rules matched, the keyword marks, the requests kept, their texts or
  the counts is a failure;
- `zip_input`: the file reader: zip archives (their directory, entries only a local header names,
  copies of one name, zips inside zips), compressed and plain logs, cut into chunks; every chunk
  must end at a line break, and the chunks of a plain file must hold all of it once, in order;
- `rule_yaml`: the rule loader.

They need a nightly toolchain and cargo-fuzz (`cargo install cargo-fuzz`). `python3 fuzz/seeds.py`
writes the seeds of `zip_input` and `rules_only` (the first byte of their inputs sets the chunk
size or the timeline level).

```
cargo +nightly fuzz run parse_lines fuzz/corpus/parse_lines tests/samples -- -max_total_time=900
cargo +nightly fuzz run rule_yaml fuzz/corpus/rule_yaml rules -- -max_total_time=900
cargo +nightly fuzz run -s none zip_input fuzz/corpus/zip_input -- -max_total_time=900 -max_len=16384
RAYON_NUM_THREADS=1 cargo +nightly fuzz run -s none detect fuzz/corpus/detect tests/samples -- -max_total_time=900
RAYON_NUM_THREADS=1 cargo +nightly fuzz run -s none rules_only fuzz/corpus/rules_only -- -max_total_time=900
```

The targets with the rules test every input against all of them: with AddressSanitizer (the
default) an input takes about a second, with `-s none` and one thread about 14 times less. `-s none`
keeps the overflow checks, and the code these targets test has no `unsafe`. Before `zip_input`, cap
the size of a file (`ulimit -f 1048576`): a small crafted zip can unpack to far more, and copies of
a member go to temporary files.

The folders after the corpus folder are seeds (log samples, rule files). A crash or a timeout is
saved in `fuzz/artifacts/`. After fixing it, copy the input to `tests/fuzz-regressions/parse/`
(a log line) or `tests/fuzz-regressions/read/` (a `zip_input` input, first byte included), where
`cargo test` reads every file in them. With `-jobs`, libFuzzer writes `fuzz-<n>.log` files in the
current folder: delete them afterwards.

