"""The symbol file of a game whose source has an address above each function: written from those comments, and checked.

    symbols               write FILE from the comments in src/ and the compiled objects
    symbols --check       say where FILE and the comments disagree, and what to run then; changes nothing
    symbols --problems    list what a link would refuse: an address with two names, a name with two addresses, and a
                          variable that runs into the next one

FILE is build/symbols.csv, or the one that --file or the variable SYMBOLS names. It has one row for each function and
variable whose address src/ gives, under the name the linker knows it by (mapped/symbols.py). A file-local name says which
file's copy it is: `game/menu.cpp:?VecSet@@YAXPAUVec@@MMMM@Z`. For a game with two builds the addresses are the ones src/
is annotated with. A function's row has a size when src/ has the function, and none when a file only calls it by that name.

With SYMBOLS=FILE set, the game's match.py, reloccheck.py and manifest.py take every name and address from that file
instead of from // FUNCTION:, // SYNTHETIC: and // GLOBAL: comments. A // STUB: is not compiled, so it has no linker name:
it stays a comment and gets no row.
"""
import argparse
import os
import re
import sys
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from mapped.symbols import Map, differences, load, problems, write

STATIC, EXTERNAL, FUNCTION = 3, 2, 32  # as an object file has them
# what an address of ours is never looked up for: literals, imports, sections and labels
NOT_NAMED = ("??_C@", "__real@", "__imp_", "$SG", "$L", ".", "@comp")


class Exact(str):
    """In place of a source parameter list in match.SIG: the very function of the object that is meant."""


# --- the game's objects ----------------------------------------------------------

def unit_of(src):
    import match
    return Path(src).resolve().relative_to(match.SRC.resolve()).as_posix()


@lru_cache(maxsize=1)
def in_use():
    """The Map that SYMBOLS names, or None: then the comments in src/ say it all."""
    path = os.environ.get("SYMBOLS")
    if not path:
        return None
    try:
        return Map(load(path))
    except (OSError, ValueError) as error:
        sys.exit(f"{error}\nwrite it again: tools/decomp.py symbols --file {path}")


def is_function(symbol):
    return symbol.type == FUNCTION and symbol.section_idx > 0 and symbol.storage_class in (STATIC, EXTERNAL)


def owned():
    """{unit: [(address, symbol of its object)]}: the functions that the Map places, each in the unit it counts for."""
    import match
    import reloccheck
    names, objects = in_use(), {}
    sources = reloccheck.sources()
    match.compile_all(sources)
    for src in sources:
        obj, error = match.build(src)
        if not error:  # whoever needs this file says why it does not compile
            objects[unit_of(src)] = match.coff.parse(obj)
    match.demangle({s.name for obj in objects.values() for s in obj.symbols})
    functions = {unit: [s for s in obj.symbols if is_function(s)] for unit, obj in objects.items()}
    owners = names.owners({unit: [(s.name, s.storage_class == STATIC) for s in found] for unit, found in functions.items()})
    return {unit: sorted((address, s) for s in found if s.storage_class == STATIC or owners.get(s.name) == unit
                         for address in names.code(unit, s.name, s.storage_class == STATIC))
            for unit, found in functions.items()}


_owned = lru_cache(maxsize=1)(owned)


def functions(src):
    """[(address, name, linker name, what the demangler makes of it)] of src by the Map: what match.annotations() reads
    from the comments."""
    import match
    import reloccheck
    out = []
    for address, symbol in _owned().get(unit_of(src), ()):
        shown = match.demangle([symbol.name]).get(symbol.name, symbol.name)
        found = reloccheck.CALLCONV.search(match.untemplate(shown))
        out.append((address, found[1] if found else shown if shown != symbol.name else reloccheck.data_key(shown, shown),
                    symbol.name, shown))
    return out


def variables():
    """[(unit or None, name, address)] of the Map's rows that are no function of ours, by the name src/ has for them."""
    import match
    import reloccheck
    ours = {address for found in _owned().values() for address, _ in found}
    rows = [(*row["symbol"].rpartition(":")[::2], row["address"]) for row in in_use().rows if row["address"] not in ours]
    shown = match.demangle({name for _, name, _ in rows})
    return [(unit or None, reloccheck.data_key(shown.get(name, name), name), address) for unit, name, address in rows]


def collect():
    """(rows, {(address, symbol): a source file that uses it}, {(unit, name) without a row}) by the comments in src/."""
    import manifest
    import match
    import reloccheck
    from annotated.hashes import Recorded
    sources = reloccheck.sources()
    match.compile_all(sources)
    tus = [reloccheck.TU(src, match.compile_tu(src)) for src in sources]
    reloccheck.demangle_all(tus)
    checker = reloccheck.Checker(tus, Recorded(manifest.load(match.VERSION), match.VERSION))
    sizes, places, unclear = defaultdict(int), {}, set()

    def row(address, tu, symbol, size):
        key = (address, f"{unit_of(tu.src)}:{symbol.name}" if symbol.storage_class == STATIC else symbol.name)
        sizes[key] = max(sizes[key], size or 0)
        places.setdefault(key, tu.src)

    for tu in tus:
        mine = defaultdict(set)
        for address, _, name in tu.mangled():
            mine[name].add(address)
        for s in tu.obj.symbols:
            if s.storage_class not in (STATIC, EXTERNAL) or s.name.startswith(NOT_NAMED):
                continue
            if s.storage_class == STATIC and s.section_idx <= 0:
                continue
            here = mine.get(s.name) if s.type == FUNCTION else None
            found = here or checker.candidates(tu, s)
            if len(found) != 1 and not here:
                if found:
                    unclear.add((unit_of(tu.src), s.name))
                continue
            size = 0
            if here and s.section_idx > 0:
                size = len(tu.secs[s.section_idx - 1].content) - s.value
            elif s.section_idx > 0:
                size = tu.types[s][0] if s in tu.types else 0
            elif s.section_idx == 0:
                size = s.value  # a C variable without a value: the linker places it
            for address in found:
                row(address, tu, s, size)
    rows = [{"address": address, "symbol": symbol, "size": size or None, "ctype": ""}
            for (address, symbol), size in sorted(sizes.items())]
    return rows, places, unclear


def commented_at():
    """{address: file:line} of the comments in src/ that give one."""
    import match
    mark = re.compile(r"//\s*(?:FUNCTION|SYNTHETIC|GLOBAL):\s*" + match.MODULE + r"\s+0x([0-9a-fA-F]+)")
    out = {}
    for path in sorted(p for p in match.SRC.rglob("*") if p.suffix in (".c", ".cpp", ".h")):
        for number, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
            if found := mark.search(line):
                out.setdefault(int(found[1], 16), f"{path.relative_to(match.ROOT).as_posix()}:{number}")
    return out


def main(argv):
    import match
    parser = argparse.ArgumentParser(prog="symbols", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--file", type=Path, default=Path(os.environ.get("SYMBOLS") or match.ROOT / "build/symbols.csv"))
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--problems", action="store_true")
    args = parser.parse_args(argv)
    os.environ.pop("SYMBOLS", None)  # here the comments speak
    rows, places, unclear = collect()
    found = problems(rows)
    if args.problems:
        for kind, text in found:
            print(f"{kind}: {text}")
        return min(len(found), 125)
    again = f"tools/decomp.py symbols --file {args.file}"
    if args.check:
        try:
            wrong = differences(load(args.file), rows)
        except (OSError, ValueError) as error:
            sys.exit(f"{error}\nwrite it again: {again}")
        comments = commented_at() if wrong else {}
        for address, symbol, why in wrong:
            src = places.get((address, symbol))
            at = comments.get(address) or (src and src.relative_to(match.ROOT).as_posix())
            print(f"{address:#010x} {symbol}: {why}" + (f"   [{at}]" if at else ""))
        if wrong:
            print(f"\n{len(wrong)} rows are out of date. Update them: {again}")
        else:
            print(f"{args.file} has what the comments in src/ say: {len(rows)} rows")
        return min(len(wrong), 125)
    write(args.file, rows)
    count = {kind: sum(k == kind for k, _ in found) for kind in ("two names", "two addresses", "overlap")}
    print(f"{args.file}: {len(rows)} rows")
    print(f"{count['two names']} addresses with two names, {count['two addresses']} names with two addresses, "
          f"{count['overlap']} variables that run into the next one (symbols --problems)")
    if unclear:
        print(f"{len(unclear)} names without a row in a file that uses them: the comments give several addresses")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
