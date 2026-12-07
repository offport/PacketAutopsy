"""Make data/geo.bin.gz, the address-to-country table built into the page, from DB-IP's free country list.

    python tests/make_geo.py <dbip-country-lite-YYYY-MM.csv.gz>

The list comes from https://db-ip.com/db/download/ip-to-country-lite (Creative Commons Attribution 4.0).
A new one is published every month.

Layout of geo.bin (little-endian): "PAG1", the month as 7 characters (YYYY-MM), a count of country codes (u16) and
the codes (2 letters each), then two tables. Each table is a count (u32) followed by one entry per range: the distance
from the previous range's first address as a varint, then the country's number (u8). Ranges follow each other without
gaps (a gap is given the code ZZ), so only the first address of each is stored. IPv6 addresses are cut to their
first 64 bits."""
import gzip, io, ipaddress, pathlib, re, struct, sys

src = pathlib.Path(sys.argv[1])
month = re.search(r"(\d{4}-\d{2})", src.name).group(1)
v4, v6 = [], []
with gzip.open(src, "rt", encoding="ascii") as f:
    for line in f:
        a, b, cc = line.strip().split(",")
        if ":" in a:
            v6.append((int(ipaddress.IPv6Address(a)) >> 64, int(ipaddress.IPv6Address(b)) >> 64, cc))
        else:
            v4.append((int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b)), cc))
codes = sorted({r[2] for r in v4 + v6} | {"ZZ"})
assert len(codes) < 256


def varint(n):
    out = bytearray()
    while True:
        if n < 128:
            out.append(n); return bytes(out)
        out.append((n & 127) | 128); n >>= 7


def table(rows, top):
    rows.sort()
    starts, nxt = [], 0                       # (first address, code), contiguous, neighbours with one code merged
    for a, b, cc in rows:
        if b < nxt:
            continue                           # an IPv6 range finer than /64, already covered
        a = max(a, nxt)
        if a > nxt:
            starts.append((nxt, "ZZ"))
        starts.append((a, cc)); nxt = b + 1
    if nxt <= top:
        starts.append((nxt, "ZZ"))
    merged = []
    for a, cc in starts:
        if not merged or merged[-1][1] != cc:
            merged.append((a, cc))
    out, prev = [struct.pack("<I", len(merged))], 0
    for a, cc in merged:
        out.append(varint(a - prev)); out.append(bytes([codes.index(cc)])); prev = a
    return b"".join(out), len(merged)


t4, n4 = table(v4, 2**32 - 1)
t6, n6 = table(v6, 2**64 - 1)
blob = b"PAG1" + month.encode() + struct.pack("<H", len(codes)) + "".join(codes).encode() + t4 + t6
buf = io.BytesIO()
with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=0, filename="") as gz:
    gz.write(blob)
out = pathlib.Path(__file__).parent.parent / "data" / "geo.bin.gz"
out.write_bytes(buf.getvalue())
print(month, n4, "IPv4 ranges,", n6, "IPv6 ranges,", len(codes), "codes,", len(blob), "bytes,", out.stat().st_size, "compressed")
