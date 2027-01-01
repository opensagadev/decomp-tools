"""Unit table: one row per source file of the original, with measures of the game's sources.

The names and boundaries in config/units.csv are kept by hand; this tool measures the current sources against them:

  unit         the target source path (src/...). A source file that includes others is one row;
               the files it includes are listed in `inner_files` (`?` = undetermined). A file without a
               known name has the placeholder `src/<area>/?0x<start>`, which is never a real file.
  marker       the unit-start helper cluster at the start, from the original's .text (compare/units.py)
  functions, bytes                 mapped functions in the range
  implemented, exact_bytes         bytes we compile / bytes that match exactly
  lost, foreign                    objdiff bytes lost, and lost outside the
                                   main (largest) current file
  our_files                        current source files with bytes

The measures come from config/symbols.csv and matching.json (run the match check first for current numbers).

Usage:
  python3 tools/decomp-tools/decomp.py unitmap                    # write the measures into config/units.csv
  python3 tools/decomp-tools/decomp.py unitmap --progress         # source files in their target file vs split
  python3 tools/decomp-tools/decomp.py unitmap --show 0x553700    # one source file with its functions
"""
import argparse
import bisect
import collections
import csv
import json
from pathlib import Path
import re

from compare import units as original_units
from compare.coverage import LIBRARIES
from vc8 import project


# ---------------------------------------------------------------- compilands

UNITS = "config/units.csv"
IDENTITY = ("start", "end", "unit", "inner_files", "area", "evidence", "confidence")
CSV_FIELDS = (*IDENTITY, "marker", "functions", "bytes", "implemented", "exact_bytes", "lost", "foreign", "our_files")


def read_csv(path):
    with open(path, newline="") as stream:
        return list(csv.DictReader(stream))


def is_placeholder(unit):
    return "/?0x" in unit


def compilands(rows):
    """The rows of the unit table, with their addresses as numbers."""
    return [{**{key: row[key] for key in IDENTITY}, "start": int(row["start"], 16), "end": int(row["end"], 16)} for row in rows]


def identity(c):
    return {**{key: c[key] for key in IDENTITY}, "start": f"0x{c['start']:06x}", "end": f"0x{c['end']:06x}"}


def assign(comps, functions):
    """Attach the mapped game functions (not library code, not funclets) to
    their compiland by address."""
    starts = [c["start"] for c in comps]
    for c in comps:
        c["functions"] = []
    for f in functions:
        if f["library"] or f["funclet"]:
            continue
        i = bisect.bisect_right(starts, f["va"]) - 1
        if i >= 0 and f["va"] < comps[i]["end"]:
            comps[i]["functions"].append(f)
    return comps


def measure(c, markers=None):
    fs = c["functions"]
    ours = collections.Counter()
    for f in fs:
        if f["ours"]:
            ours[f["ours"][0]] += f["size"]
    main = ours.most_common(1)[0][0] if ours else None
    lost = foreign = 0.0
    for f in fs:
        if f["percent"] is None:
            continue
        loss = f["size"] * (100 - f["percent"]) / 100
        lost += loss
        if (f["ours"][0] if f["ours"] else None) != main:
            foreign += loss
    first = fs[0]["va"] if fs else c["end"]
    marker = next((label for va, label in sorted((markers or {}).items()) if c["start"] <= va <= first), "")
    return {**identity(c), "marker": marker,
            "functions": len(fs), "bytes": sum(f["size"] for f in fs),
            "implemented": sum(f["size"] for f in fs if f["ours"]),
            "exact_bytes": sum(f["size"] for f in fs if f["exact"]),
            "lost": round(lost), "foreign": round(foreign),
            "our_files": " ".join(f"{name}:{n}" for name, n in ours.most_common())}


# ---------------------------------------------------------------- progress

def stem_path(path):
    return path.rsplit(".", 1)[0]


def placement(c):
    """Where the compiland's implemented code lives today:
    target       all of it in the target file
    target-ext   all of it in the target path with another extension (C/C++)
    one-file     all of it in one other file (a rename completes it)
    split        several files
    empty        nothing implemented
    undetermined no target name yet"""
    if is_placeholder(c["unit"]):
        return "undetermined"
    files = {f["ours"][0] for f in c["functions"] if f["ours"]}
    target = c["unit"].removeprefix("src/")
    if not files:
        return "empty"
    if len(files) > 1:
        return "split"
    (only,) = files
    if only == target:
        return "target"
    return "target-ext" if stem_path(only) == stem_path(target) else "one-file"


PLACEMENTS = ("target", "target-ext", "one-file", "split", "empty", "undetermined")


def progress(comps):
    """Counts per placement, plus functions/bytes already in their target file."""
    out = {kind: {"compilands": 0, "functions": 0, "bytes": 0} for kind in PLACEMENTS}
    in_place = {"functions": 0, "bytes": 0}
    total = {"functions": 0, "bytes": 0}
    for c in comps:
        kind = out[placement(c)]
        kind["compilands"] += 1
        target = None if is_placeholder(c["unit"]) else stem_path(c["unit"].removeprefix("src/"))
        for f in c["functions"]:
            if not f["ours"]:
                continue
            kind["functions"] += 1
            kind["bytes"] += f["size"]
            total["functions"] += 1
            total["bytes"] += f["size"]
            if target and stem_path(f["ours"][0]) == target:
                in_place["functions"] += 1
                in_place["bytes"] += f["size"]
    return {"compilands": len(comps), "by_placement": out, "functions_in_target_file": in_place,
            "implemented": total}


def print_progress(stats, comps, verbose=False):
    labels = {"target": "all code in the target file", "target-ext": "  same path, other extension",
              "one-file": "all code in one other file (rename)", "split": "split over several files",
              "empty": "nothing implemented", "undetermined": "undetermined (no target name)"}
    print(f"{stats['compilands']} compilands (config/units.csv)")
    for kind in PLACEMENTS:
        k = stats["by_placement"][kind]
        print(f"  {labels[kind]:38} {k['compilands']:4}  {k['functions']:6} functions {k['bytes']:9} bytes")
        if verbose and kind != "target":
            for c in comps:
                if placement(c) == kind:
                    files = collections.Counter(f["ours"][0] for f in c["functions"] if f["ours"])
                    print(f"      0x{c['start']:06x} {c['unit']:44} {' '.join(f'{p}:{n}' for p, n in files.most_common())}")
    t, p = stats["implemented"], stats["functions_in_target_file"]
    print(f"functions in their target file (up to extension): {p['functions']}/{t['functions']} "
          f"({p['bytes']}/{t['bytes']} bytes)")


# ---------------------------------------------------------------- driver

def read_functions(symbols, matching, text_start, text_end):
    """Functions in .text, one per address, with our source files and status."""
    scores = {}
    if matching and Path(matching).is_file():
        for f in json.loads(Path(matching).read_text())["functions"]:
            scores[int(f["address"], 16)] = f
    out, seen = [], set()
    for row in read_csv(symbols):
        if not row["size"] or not row["address"]:
            continue
        va = int(row["address"], 16)
        if not text_start <= va < text_end or va in seen:
            continue
        seen.add(va)
        score = scores.get(va, {})
        units = [u.removeprefix("src/") for u in score.get("units") or []]
        out.append({"va": va, "size": int(row["size"]), "symbol": row["symbol"], "ours": units,
                    "status": score.get("status") or "", "exact": bool(score.get("exact_match")),
                    "percent": score.get("objdiff_percent"), "library": bool(units) and all(
                        u.startswith(LIBRARIES) for u in units), "funclet": is_funclet(row["symbol"])})
    out.sort(key=lambda f: f["va"])
    # Import thunks (`jmp [iat]`) and unmapped pieces after library code are library code too.
    previous = None
    for f in out:
        if f["size"] == 6 and re.fullmatch(r"_\w+@\d+", f["symbol"]) and not f["ours"]:
            f["library"] = True
        elif not f["ours"] and previous is not None and previous["library"]:
            f["library"] = True
        previous = f
    return out


def is_funclet(symbol):
    """EH handlers and dynamic initializers/atexit thunks: the linker groups them
    by section name (.text$x, .text$di/$yd) after all ordinary code."""
    return symbol.startswith(("__ehhandler$", "??__E", "??__F", "__unwindfunclet$"))


def load_functions():
    """Mapped .text functions with our files and scores."""
    root = project.game.root
    return read_functions(root / project.game.symbols, root / "matching.json", *project.game.text_range())


def markers(functions):
    """{address: helper functions} where one of the original's source files starts, read from the original."""
    pe, (start, end) = project.game.program(), project.game.text_range()
    text = pe.read_va(start, end - start)
    pieces = original_units.text_pieces(text, start, [(f["va"], f["size"], f["symbol"]) for f in functions])
    return dict(original_units.marker_clusters(text, start, pieces, original_units.helper_patterns(text, start, pieces)))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--csv", default=str(project.game.root / UNITS), help="the unit table")
    parser.add_argument("--show", help="print the functions of the compiland containing this address")
    parser.add_argument("--progress", action="store_true", help="summarize compilands in their target file vs split")
    parser.add_argument("--verbose", action="store_true", help="with --progress: list the compilands per class")
    parser.add_argument("--json", action="store_true", help="with --progress: print JSON")
    args = parser.parse_args(argv)
    functions = load_functions()
    comps = assign(compilands(read_csv(args.csv)), functions)
    if args.progress:
        stats = progress(comps)
        if args.json:
            print(json.dumps(stats, indent=1))
        else:
            print_progress(stats, comps, args.verbose)
        return 0
    if args.show:
        va = int(args.show, 16)
        for c in comps:
            if c["start"] <= va < c["end"]:
                print(json.dumps(measure(c), indent=1))
                for f in c["functions"]:
                    pct = "-" if f["percent"] is None else f"{f['percent']:.1f}"
                    print(f"0x{f['va']:06x} {f['size']:6} {pct:>6} {'X' if f['exact'] else ' '} "
                          f"{((f['ours'] or ['-'])[0]):40} {f['symbol']}")
                return 0
        print("no compiland contains", args.show)
        return 1
    markers, from_exe = project.game.unit_markers(functions)
    rows = [measure(c, markers) for c in comps]
    with open(args.csv, "w", newline="") as stream:
        writer = csv.DictWriter(stream, CSV_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    by_conf = collections.Counter(r["confidence"] for r in rows)
    print(f"wrote {len(rows)} compilands to {args.csv} ({dict(by_conf)}; markers from "
          f"{'the original' if from_exe else 'an older table'})")
    return 0
