"""matching.json: which functions of the game are written, and which of those are exact.

    results                     write it, from src/ and the hashes of the original's functions (needs the compiler). Refuses
                                when a function that was exact no longer is
    results 0xADDRESS...       the same, and these may stop being exact
    results --check             fail when it does not fit the symbol file and the lists in the repository (needs no compiler)

It is for a game that keeps its addresses in a symbol file (annotated/symbols.py). One line per function: `exact`,
`different` (written, not exact) or `unwritten`. `match` and `manifest.py verify` compare the exact ones and treat the
different ones as known: such a function fails neither. A new function that differs fails both until this is run.
`objdiff_percent` is annotated/fuzzy.py's score of a different function; without the original the last score is kept.
"""
import contextlib
import io
import json
import re
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

import progress
from report import matching

FILE = progress.ROOT / "matching.json"


def rows():
    """The functions as the committed file has them."""
    return json.loads(FILE.read_text())["functions"] if FILE.is_file() else []


_instead = None  # what unfinished() says while main() finds it out anew


def unfinished():
    """The addresses of the functions that are written but not exact."""
    return recorded() if _instead is None else _instead


@lru_cache(maxsize=1)
def recorded():
    return frozenset(int(row["address"], 16) for row in rows() if row["status"] == "different")


def differing():
    """The addresses of the written functions that manifest.py does not accept as exact. Exits when it can't tell."""
    import manifest
    global _instead
    _instead, out = frozenset(), io.StringIO()  # compare every function
    with contextlib.redirect_stdout(out):
        manifest.verify([])
    lines = out.getvalue().splitlines()
    if other := [line for line in lines if re.match(r"(?:LINT|DUP|LAYOUT|VTABLE|GAP|DATA) ", line)]:
        sys.exit("\n".join(other) + "\nresults: fix these first; matching.json is as it was")
    return {int(found[1], 16) for line in lines if (found := re.match(r"DIFF\s+([0-9a-f]{8}) ", line))}


def scores(funcs):
    """{address: percent} of the different functions, as far as something knows them."""
    known = {int(row["address"], 16): row["objdiff_percent"] for row in rows() if row["status"] == "different"}
    if progress.EXE.is_file() and unfinished():
        import decomp  # noqa: F401  (tells the shared tools which game this is)
        from .fuzzy import stub_scores
        known |= stub_scores(lambda address: funcs[address][0] if address in funcs else None)
    return known


def report(percent):
    """What matching.json says, by the repository's own lists and `unfinished`; percent: the scores."""
    from . import symbols
    funcs, lib, names, state = progress.load()
    places = symbols.placed()
    out, total, exact, near = [], 0, 0, 0.0
    for address, (size, _) in sorted(funcs.items()):
        if address in lib:
            continue
        written, same = address in places, state[address] == progress.MATCHED
        path, symbol = places.get(address, (None, ""))
        score = 100.0 if same else round(percent.get(address, 0.0), 4) if written else 0.0
        out.append({"name": names.get(address) or source_name(symbol) or f"fun_{address:08x}", "symbol": symbol,
                    "address": f"{address:#010x}", "units": [path] if path else [], "target_size": size,
                    "exact_match": same, "status": "exact" if same else "different" if written else "unwritten",
                    "objdiff_percent": score})
        total, exact, near = total + size, exact + size * same, near + size * score / 100
    count = {status: sum(row["status"] == status for row in out) for status in ("exact", "different", "unwritten")}
    return {"format_version": 3, "functions": out, "data": [], "progress": {
        "mapped_code_bytes": total, "exact_match_bytes": exact, "exact_match_percent": 100 * exact / total,
        "fuzzy_coverage_percent": 100 * near / total, "functions": len(out), "exact_functions": count["exact"],
        "different_functions": count["different"], "unwritten_functions": count["unwritten"]}}


def source_name(symbol):
    from mapped.symbols import source_name
    return source_name(symbol) if symbol else ""


def main(argv):
    global _instead
    from . import symbols
    if not symbols.kept_file():
        sys.exit("results: this game has no symbol file; its // STUB: comments say what is not exact")
    if argv == ["--check"]:
        if not FILE.is_file():
            sys.exit("results: there is no matching.json: run tools/decomp.py results")
        with tempfile.TemporaryDirectory() as folder:
            fresh = Path(folder) / FILE.name
            matching.write_committed(fresh, report({int(row["address"], 16): row["objdiff_percent"] for row in rows()}))
            if fresh.read_bytes() != FILE.read_bytes():
                sys.exit("results: matching.json is not up to date: run tools/decomp.py results and commit it")
        return
    if any(not re.fullmatch(r"0x[0-9a-fA-F]+", arg) for arg in argv):
        sys.exit(__doc__)
    before = {int(row["address"], 16) for row in rows() if row["status"] == "exact"}
    _instead = frozenset(differing())
    progress.marks.cache_clear()
    new = report(scores(progress.load()[0]))
    after = {int(row["address"], 16): row for row in new["functions"]}
    lost = [a for a in sorted(before - {int(arg, 16) for arg in argv}) if a not in after or not after[a]["exact_match"]]
    if lost:
        sys.exit("".join(f"LOST  {a:08x} {after[a]['name'] if a in after else ''}\n" for a in lost)
                 + f"results: {len(lost)} function(s) were exact and are not now; matching.json is as it was. If that is "
                 "meant, give their addresses: tools/decomp.py results " + " ".join(f"{a:#010x}" for a in lost[:5]))
    matching.write_committed(FILE, new)
    done = new["progress"]
    print(f"results: {done['exact_functions']} exact, {done['different_functions']} different, "
          f"{done['unwritten_functions']} unwritten; {done['exact_match_percent']:.2f}% exact, "
          f"{done['fuzzy_coverage_percent']:.2f}% with the scores of the different ones")
