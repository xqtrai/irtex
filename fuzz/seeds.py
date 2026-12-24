#!/usr/bin/env python3
"""Seed inputs for the zip_input and rules_only fuzz targets, made from tests/samples/formats.

  python3 fuzz/seeds.py

zip_input gets zip archives of the kinds IRTEX has to read (stored and deflated members, two
members of one name, a zip appended to another, a zip inside a zip, zip64, data descriptors,
a directory entry, a gz member, junk before the archive, a cut-off archive), compressed logs and
the plain samples. rules_only gets the samples and the detect corpus. The first byte of every seed
is the target's setting (the chunk size, the timeline level), not part of the file.
"""
import bz2
import gzip
import io
import lzma
import os
import zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SAMPLES = os.path.join(ROOT, "tests", "samples", "formats")


def zip_of(members, method=zipfile.ZIP_DEFLATED, zip64=False):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        for name, data in members:
            if zip64:
                with z.open(name, "w", force_zip64=True) as f:
                    f.write(data)
            else:
                z.writestr(name, data)
    return b.getvalue()


class NoSeek(io.RawIOBase):
    """A stream zipfile cannot seek back in, so it writes data descriptors."""

    def __init__(self):
        self.b = bytearray()

    def writable(self):
        return True

    def write(self, d):
        self.b += d
        return len(d)


def zip_streamed(members):
    s = NoSeek()
    with zipfile.ZipFile(s, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            with z.open(name, "w") as f:
                f.write(data)
    return bytes(s.b)


def write(d, name, data):
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


def main():
    import warnings

    warnings.simplefilter("ignore")  # the duplicate name is wanted
    logs = {n: open(os.path.join(SAMPLES, n), "rb").read() for n in sorted(os.listdir(SAMPLES))}
    iis, comb = logs["iis_w3c.log"], logs["apache_combined.log"]
    zips = {
        "one_deflated": zip_of([("W3SVC1/u_ex261207.log", iis)]),
        "one_stored": zip_of([("access.log", comb)], zipfile.ZIP_STORED),
        "two_members": zip_of([("W3SVC1/u_ex261207.log", iis), ("W3SVC2/u_ex261207.log", iis[:600])]),
        "dup_names": zip_of([("u_ex261207.log", iis), ("u_ex261207.log", iis[:700])]),
        "dir_entry": zip_of([("logs/", b""), ("logs/access.log", comb)]),
        "gz_member": zip_of([("access.log.gz", gzip.compress(comb))], zipfile.ZIP_STORED),
        "nested": zip_of([("inner.zip", zip_of([("access.log", comb)]))]),
        "zip64": zip_of([("access.log", comb)], zip64=True),
        "streamed": zip_streamed([("access.log", comb), ("u_ex.log", iis[:500])]),
    }
    zips["appended"] = zip_of([("u_ex.log", iis)]) + zip_of([("u_ex.log", iis[:400])])
    zips["prefixed"] = b"not a zip header\n" * 3 + zips["one_deflated"]
    zips["truncated"] = zips["two_members"][: len(zips["two_members"]) // 2]

    zd = os.path.join(ROOT, "fuzz", "corpus", "zip_input")
    for i, (n, z) in enumerate(sorted(zips.items())):
        write(zd, f"seed_{n}", bytes([i * 37 % 256]) + z)
    for i, (n, d) in enumerate(logs.items()):
        write(zd, f"seed_plain_{n}", bytes([i * 13 % 256]) + d)
    write(zd, "seed_gzip", bytes([5]) + gzip.compress(iis))
    write(zd, "seed_bzip2", bytes([9]) + bz2.compress(comb))
    write(zd, "seed_xz", bytes([17]) + lzma.compress(comb))

    rd = os.path.join(ROOT, "fuzz", "corpus", "rules_only")
    det = os.path.join(ROOT, "fuzz", "corpus", "detect")
    seeds = sorted(os.listdir(det)) if os.path.isdir(det) else []
    for i, name in enumerate(seeds):
        write(rd, name, bytes([i % 5]) + open(os.path.join(det, name), "rb").read())
    for i, (n, d) in enumerate(logs.items()):
        write(rd, f"seed_{n}", bytes([i % 5]) + d)
    print(f"zip_input: {len(os.listdir(zd))} seeds, rules_only: {len(os.listdir(rd))} seeds")


if __name__ == "__main__":
    main()
