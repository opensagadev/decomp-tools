"""matching.json: which functions and variables of the original are written, and which of those are exact.

    results                     write it, from src/ and the hashes of the original's functions (needs the compiler). Refuses
                                when a function that was exact no longer is
    results 0xADDRESS...       the same, and these may stop being exact
    results --check             fail when it does not fit the symbol file and the lists in the repository (needs no compiler)

One line per function, and one per variable
or literal that has bytes in the original's file: `exact`, `different` (written, not exact) or `unwritten`. Those of the
libraries are there too, with the object that has them as their unit. `match` and `manifest.py verify` compare the exact ones
and treat the different ones as known: such a function fails neither. A new function that differs fails both until this is
run. `objdiff_percent` is annotated/fuzzy.py's score of a different function, and the share of equal bytes of a variable;
without the original the last score is kept. `progress` has the numbers, as compare/share.py counts them, and `program` what
they are a share of: this needs the original the first time. With the original it also
has how many bytes of the whole linked program are the original's (compare/layout.py): of what annotated/link.py links. README.md shows the numbers (report/readme.py) where it has a pair of `<!-- progress -->` marks.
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
from annotated import symbols
from compare import share
from mapped.symbols import library_of, source_name
from report import badges, matching, readme
from vc8.placed import Addresses, locators

FILE = progress.ROOT / "matching.json"


def rows(kind="functions"):
    """The functions, or the "data", as the committed file has them."""
    return json.loads(FILE.read_text())[kind] if FILE.is_file() else []


_instead = None  # what unfinished() says while main() finds it out anew


def unfinished():
    """The addresses of the functions and variables that are written but not exact."""
    return recorded() if _instead is None else _instead


@lru_cache(maxsize=1)
def recorded():
    return frozenset(int(row["address"], 16) for row in [*rows(), *rows("data")] if row["status"] == "different")


def differing():
    """({functions}, {variables}) by address: the written ones that manifest.py does not accept as exact. Exits when it can't
    tell."""
    import manifest
    global _instead
    _instead, out = frozenset(), io.StringIO()  # compare every function
    with contextlib.redirect_stdout(out):
        manifest.verify([])
    lines = out.getvalue().splitlines()
    words = ("LINT", "DUP", "LAYOUT", "GAP", "ROW", "LIBRARY", "MADE")
    if other := [line for line in lines if re.match(rf"(?:{'|'.join(words)}) ", line)]:
        sys.exit("\n".join(other) + "\nresults: fix these first; matching.json is as it was")
    return tuple({int(found[1], 16) for line in lines if (found := re.match(rf"{word}\s+([0-9a-f]{{8}}) ", line))}
                 for word in ("DIFF", "DATA"))


def scores(funcs, wrong=()):
    """{address: percent} of the different functions and variables, as far as something knows them. wrong: {address: Piece} of
    the variables."""
    known = {int(row["address"], 16): row["objdiff_percent"] for row in [*rows(), *rows("data")] if row["status"] == "different"}
    if progress.EXE.is_file() and unfinished():
        import decomp  # noqa: F401  (tells the shared tools which game this is)
        from .fuzzy import stub_scores
        known |= stub_scores(lambda address: funcs[address][0] if address in funcs else None)
        if wrong:
            from . import retail
            image = retail.Original().image
            known |= {address: likeness(piece, image.read(address, piece.size)) for address, piece in wrong.items()}
    return known


def likeness(piece, theirs):
    """The percentage of bytes of a variable that are the original's. An address that is not known counts as wrong."""
    known = Addresses(symbols.in_use().rows)

    def find(unit, symbol):
        with contextlib.suppress(LookupError):
            return known.find(unit, symbol)
        return 0
    ours = piece.filled(find)
    return round(100 * sum(map(int.__eq__, ours, theirs)) / len(theirs), 4) if theirs else 0.0


def program():
    """compare/share.py's description of the original: from the exe, else as the committed file has it."""
    if progress.EXE.is_file():
        import decomp  # noqa: F401
        from mapped import unmapped
        from vc8 import project
        pe = project.game.program()
        slots, size = pe.directories[12]
        low, high = progress.THUNKS
        # an original whose load configuration was changed later says its handler table by a row
        table = [(row["address"], row["size"]) for row in symbols.in_use().rows
                 if row["size"] and row["symbol"] == "___safe_se_handler_table"]
        return share.of_exe(pe, [*table, *((address, size) for address, size, _ in unmapped.pe_structures(pe)),
                                 (pe.image_base + slots, size), *([(low, high + 5 - low)] if low else ())])
    known = json.loads(FILE.read_text()).get("program") if FILE.is_file() else None
    return known or sys.exit("results: the first run needs the original, for the size of its code and data")


def whole():
    """How much of the whole linked program is the original's: measured where both are here, else as the committed file has it."""
    if progress.EXE.is_file() and (ours := linked()):
        from compare.layout import executable
        return executable(progress.EXE.read_bytes(), ours)
    known = json.loads(FILE.read_text())["progress"] if FILE.is_file() else {}
    return {name: value for name, value in known.items() if name.startswith("executable_")}


def linked():
    """The bytes of our linked program, or None when there is none to measure."""
    import settings
    from vc8 import project
    chosen = getattr(settings, "LINK", None)
    if chosen is None and (progress.ROOT / "tools/exe.py").is_file():  # lb1, until its tools/settings.py has LINK
        own = project.game.executable
        ours = own.read_bytes() if own.is_file() else b""
        return ours if b".rsrc" in ours[:0x400] else None  # without its resources the number says how it was linked
    import match
    from annotated import link
    out = match.BUILD / progress.EXE.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            if link.main(["-o", str(out)]):
                raise SystemExit
    except SystemExit:  # link has said why
        print("results: src/ does not link, so the whole exe match stays as it was", file=sys.stderr)
        return None
    ours = out.read_bytes()
    return ours if b".rsrc" in ours[:0x400] or not (chosen or {}).get("resources") else None


def shown(numbers):
    """{path in the repository: text} of README.md and its badges with these numbers. Empty for a README that has no place
    for them."""
    page = progress.ROOT / "README.md"
    text = page.read_text() if page.is_file() else ""
    return readme.files(text, numbers, getattr(progress, "BESIDE_BADGES", "")) if readme.MARK in text else {}


def made_name(symbol):
    """The name of a function outside the game's code, where what the compiler makes on its own stands: what an initializer,
    an atexit destructor or a funclet belongs to."""
    symbol = symbol.rpartition(":")[2]
    for mark, what in (("??__E", "dynamic initializer for"), ("??__F", "dynamic atexit destructor for")):
        if symbol.startswith(mark):  # what follows is the variable
            return f"{what} {source_name(symbol.removeprefix(mark))}"
    if symbol.startswith("__ehhandler$"):
        return f"exception handler of {made_name(symbol.removeprefix('__ehhandler$'))}"
    if symbol.startswith("__unwindfunclet$"):
        function, _, number = symbol.removeprefix("__unwindfunclet$").rpartition("$")
        return f"unwind funclet {number} of {made_name(function)}"
    for mark, sign in (("??0", ""), ("??1", "~")):
        if symbol.startswith(mark):
            return sign + symbol.removeprefix(mark).removeprefix("?$").split("@")[0]
    return source_name(symbol)


def report(percent, defined, original, executable=()):
    """What matching.json says, by the repository's own lists and `unfinished`; percent: the scores; defined: {address: whether
    it is code} of what a library has, of each function, variable and literal of src/; original: program()."""
    funcs, lib, names, state = progress.load()
    places, listed = symbols.placed(), symbols.in_use().rows
    ranges = {kind: [tuple(int(edge, 16) for edge in pair) for pair in pairs] for kind, pairs in original.items()}

    def lies(address, kind):
        return any(low <= address < high for low, high in ranges[kind])

    def entry(address, size, symbol, unit, status, name=None):
        score = 100.0 if status == "exact" else round(percent.get(address, 0.0), 4) if status == "different" else 0.0
        return {"name": name or source_name(symbol) or f"fun_{address:08x}", "symbol": symbol, "address": f"{address:#010x}",
                "units": [unit] if unit else [], "target_size": size, "exact_match": status == "exact", "status": status,
                "objdiff_percent": score}
    functions, data = {}, {}
    for address, (size, name) in funcs.items():
        path, symbol = places.get(address, (None, ""))
        if address in lib:  # a template or a helper of the compiler can be in an object of ours
            status = "unwritten" if path is None else "different" if address in unfinished() or address not in defined else "exact"
            functions[address] = entry(address, size, symbol, path, status, name) | {"library": True}  # no unit says so
        else:
            written, same = address in places, state[address] == progress.MATCHED
            functions[address] = entry(address, size, symbol, path, "exact" if same else "different" if written else "unwritten",
                                       names.get(address))
    libraries = set(lib) - set(places)
    pointers = [{"address": address, "symbol": symbol, "size": 4, "unit": ""} for address, symbol in locators(listed).items()]
    for row in [*listed, *pointers]:
        address, size, symbol, unit = row["address"], row["size"], row["symbol"], symbols.unit_of_row(row)
        if not size or address in places or lies(address, "linker"):
            continue
        status = "different" if address in unfinished() else "exact" if address in defined else "unwritten"
        if lies(address, "code") and defined.get(address, True):
            if library_of(row):
                functions[address] = entry(address, size, symbol, row["unit"], status)
                libraries.add(address)
            elif unit:  # ours, outside the game's code: it counts once it has been compared
                if status != "unwritten":
                    functions[address] = entry(address, size, symbol, f"src/{unit}", status, made_name(symbol))
            elif address in defined:  # a jump of an import library
                functions[address] = entry(address, size, symbol, "", status)
                libraries.add(address)
        elif lies(address, "code") or lies(address, "data"):
            functions.pop(address, None)
            if address not in data or size > data[address]["target_size"]:
                data[address] = entry(address, size, symbol, f"src/{unit}" if unit else row["unit"], status, source_name(symbol) or symbol)
    out, data = [functions[a] for a in sorted(functions)], [data[a] for a in sorted(data)]
    known = [(row["address"], row["size"]) for row in [*listed, *pointers] if row["size"]]
    return {"format_version": 4, "program": original, "functions": out, "data": data,
            "progress": share.progress(original, out, data, known, libraries, executable)}


def covered(address, size, exact):
    """Whether other rows have all bytes of one that is gone: an array that took it in, or the parts it was divided into, with
    the fill in front of an aligned part. exact: {address: size}."""
    place, end = address, address + size
    for start in sorted(exact):
        stop = start + exact[start]
        if stop <= place:
            continue
        if start > place and (start % 16 or start - place >= 16):
            return False
        place = stop
        if place >= end:
            return True
    return False


def main(argv):
    global _instead
    if not symbols.kept_file():
        sys.exit("results: this game has no symbol file; its // STUB: comments say what is not exact")
    if argv == ["--check"]:
        if not FILE.is_file():
            sys.exit("results: there is no matching.json: run tools/decomp-tools/decomp.py results")
        with tempfile.TemporaryDirectory() as folder:
            fresh = Path(folder) / FILE.name
            old = [*rows(), *rows("data")]
            matching.write_committed(fresh, report(
                {int(row["address"], 16): row["objdiff_percent"] for row in old},
                {int(row["address"], 16): code for code, some in ((False, rows("data")), (True, rows())) for row in some
                 if row["status"] == "exact"},
                json.loads(FILE.read_text()).get("program") or sys.exit("results: matching.json is of an older version: run "
                                                                        "tools/decomp-tools/decomp.py results with the original"),
                {k: v for k, v in json.loads(FILE.read_text())["progress"].items() if k.startswith("executable_")}))
            if fresh.read_bytes() != FILE.read_bytes():
                sys.exit("results: matching.json is not up to date: run tools/decomp-tools/decomp.py results and commit it")
        files = shown(json.loads(FILE.read_text())["progress"])
        if stale := badges.stale(progress.ROOT, files) if files else ():
            sys.exit(f"results: {', '.join(stale)} not up to date: run tools/decomp-tools/decomp.py results and commit it")
        return
    if any(not re.fullmatch(r"0x[0-9a-fA-F]+", arg) for arg in argv):
        sys.exit(__doc__)
    before = {int(row["address"], 16): row["target_size"] for row in [*rows(), *rows("data")] if row["status"] == "exact"}
    code, wrong = differing()
    _instead = frozenset(code | wrong)
    progress.marks.cache_clear()
    import manifest
    new = report(scores(progress.load()[0], manifest.differing), manifest.defined, program(), whole())
    after = {int(row["address"], 16): row for row in [*new["data"], *new["functions"]]}
    exact = {a: row["target_size"] for a, row in after.items() if row["exact_match"]}
    counted = [tuple(int(edge, 16) for edge in pair) for kind in ("code", "data") for pair in new["program"][kind]]
    lost = [a for a in sorted(before.keys() - {int(arg, 16) for arg in argv}) if any(low <= a < high for low, high in counted)
            and a not in exact and (a in after or not covered(a, before[a], exact))]
    if lost:
        sys.exit("".join(f"LOST  {a:08x} {after[a]['name'] if a in after else ''}\n" for a in lost)
                 + f"results: {len(lost)} function(s) or variable(s) were exact and are not now; matching.json is as it was. If that is "
                 "meant, give their addresses: tools/decomp-tools/decomp.py results " + " ".join(f"{a:#010x}" for a in lost[:5]))
    matching.write_committed(FILE, new)
    done = new["progress"]
    badges.write(progress.ROOT, shown(done))
    print(f"results: {done['exact_functions']} of {done['functions']} functions exact ({done['exact_library_functions']} of libraries), "
          f"{done['different_functions']} different, {done['unwritten_functions']} unwritten; of {done['total_bytes']:,} bytes of "
          f"code and data {done['exact_match_percent']:.3f}% exact, {done['fuzzy_coverage_percent']:.3f}% fuzzy"
          + (f"; whole exe {done['executable_match_percent']:.4f}%" if "executable_match_percent" in done else ""))
