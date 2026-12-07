#!/usr/bin/env python3
"""Build packettrail.html from the files in src/.  Developers only: users just open packettrail.html.

    python build.py

The example recording is made by tests/make_sample.js (needs node). It is the same on every run,
so it is not kept in the repository.
"""
import base64
import gzip
import hashlib
import io
import pathlib
import re
import subprocess

VERSION = "0.1.0"
ROOT = pathlib.Path(__file__).parent
SRC = ROOT / "src"


def read(name):
    return (SRC / name).read_text(encoding="utf-8").strip("\n")


def example():
    """The made-up recording behind the Example button, compressed. mtime=0 keeps the bytes the same on every build."""
    sample = ROOT / "tests" / "samples" / "example.pcapng"
    if not sample.exists():
        subprocess.run(["node", str(ROOT / "tests" / "make_sample.js")], check=True)
    raw = sample.read_bytes()
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", compresslevel=9, mtime=0, filename="") as gz:
        gz.write(raw)
    return base64.b64encode(out.getvalue()).decode()


def main():
    html = read("index.template.html")
    core = read("core.js")
    if f'PT.VERSION = "{VERSION}"' not in core:
        raise SystemExit("VERSION in build.py and src/core.js differ")
    parts = {
        "STYLE": read("style.css"),
        "FIGURE": (ROOT / "docs" / "overview.svg").read_text(encoding="utf-8").replace(' xmlns="http://www.w3.org/2000/svg"', "").strip(),
        "CORE": core,
        "EXAMPLE": example(),
        "APP": read("app.js"),
        "VERSION": VERSION,
    }
    for key, text in parts.items():
        if "</script" in text.lower():
            raise SystemExit(f"{key} contains a closing script tag")
        if any(ord(ch) < 32 and ord(ch) not in (9, 10) for ch in text):
            raise SystemExit(f"{key} contains a control character; a browser would change it and the script hash would not match")
    csp_slot = "{{CSP}}"
    for key, text in parts.items():
        html = html.replace("{{" + key + "}}", text)

    # Allow exactly the scripts in this file, by hash, and nothing from the network.
    hashes = []
    for body in re.findall(r"<script>(.*?)</script>", html, flags=re.S):
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
        hashes.append(f"'sha256-{digest}'")
    csp = ("default-src 'none'; script-src " + " ".join(hashes) + "; "
           "style-src 'unsafe-inline'; img-src data:; connect-src 'none'; "
           "form-action 'none'; base-uri 'none'")
    html = html.replace(csp_slot, csp)

    out = ROOT / "packettrail.html"
    data = html.encode("utf-8")
    out.write_bytes(data)                      # bytes, so line endings are identical on every system
    sha = hashlib.sha256(data).hexdigest()
    (ROOT / "packettrail.html.sha256").write_text(f"{sha}  packettrail.html\n", encoding="utf-8", newline="\n")
    print(f"packettrail.html  {len(data):,} bytes  sha256 {sha}")


if __name__ == "__main__":
    main()
