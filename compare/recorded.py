"""Hashes of the original's functions and data, so that matches can be checked without the original.

The file has one row per mapped address and size: the hash of the original's bytes there, never the bytes.
Our own bytes count as exact when they hash to it with every relocation filled in from the symbol map.
A row only depends on the original, so a change that alters one instead of adding or removing it is wrong
(`altered`).
"""
import csv
import hashlib
import os
from pathlib import Path
import re

FIELDS = ["address", "size", "sha256"]


def derived(path):
    """Where a tool keeps what it reads from the original: `path`, but for selfcheck's stand-in the folder that DERIVED names.
    It is newer than the original, so what came from it would be taken for the original's from then on."""
    folder = os.environ.get("DERIVED")
    return Path(folder) / Path(path).name if folder else path


def digest(data):
    return hashlib.sha256(bytes(data)).hexdigest()[:32]


def record(path, pe, extents, named=None):
    """Write the hashes of the (address, size) pairs in `extents` from the original's image. named: {(address, size): bytes}
    of what the original has under another form than its bytes there, such as the name of an import. A hash that the
    file has already must be the same."""
    lines = [",".join(FIELDS)]
    named = named or {}
    lines += [f"0x{address:08x},{size},{digest(named.get((address, size)) or pe.read_data(address, size))}"
              for address, size in sorted({*extents, *named})]
    text = "\n".join(lines) + "\n"
    path = Path(path)
    if not path.is_file():
        path.write_text(text)
    elif path.read_text() != text:
        if found := altered(load(path), {(int(a, 16), int(n)): h for a, n, h in (line.split(",") for line in lines[1:])}):
            raise ValueError(f"{path}: {len(found)} hashes are not those of this original, the first at {found[0][0]:#010x} "
                             f"({found[0][1]} B). Its bytes never change: put the file back as it was, or delete it to write it anew")
        path.write_text(text)


def load(path):
    """{(address, size): hash} of a recorded file."""
    with open(path, newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != FIELDS:
            raise ValueError(f"{path}: expected the columns {', '.join(FIELDS)}")
        return {(int(row["address"], 16), int(row["size"])): row["sha256"] for row in reader}


def lengths(path):
    """{address: [each size it has a row for]} of a recorded file, or of a manifest.tsv (annotated/hashes.py)."""
    out = {}
    with open(path) as stream:
        for line in stream:
            if line[0].isalnum() and not line.startswith(FIELDS[0]):
                address, size, _ = re.split(r"[,\t]", line, maxsplit=2)
                out.setdefault(int(address, 16), []).append(int(size))
    return out


def altered(old, new):
    """The (address, size) pairs that both files have with different hashes."""
    return sorted(key for key, value in new.items() if old.get(key, value) != value)
