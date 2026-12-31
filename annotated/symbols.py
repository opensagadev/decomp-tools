"""The symbol file of a game: every name and address of src/ in one place, written, updated and checked.

    symbols               bring FILE up to date with src/
    symbols --check       say which rows of FILE are out of date, and what to run then; changes nothing
    symbols --problems    list what a link would refuse: an address with two names, a name with two addresses, and a
                          variable that runs into the next one

FILE has one row for each function and variable of src/ whose address is known, under the name the linker knows it by
(mapped/symbols.py). A file-local name says which file's copy it is: `game/menu.cpp:?VecSet@@YAXPAUVec@@MMMM@Z`. For a game
with two builds the addresses are those of the first. A function's row has a size when src/ has the function, and none when
a file only calls it by that name. A row with a size and no file is a library's function.

While src/ has the addresses in comments, those are what counts. FILE is build/symbols.csv, or the one that --file names,
and is written from them. With the variable SYMBOLS=FILE, the game's match.py, reloccheck.py and manifest.py take every
name and address from FILE instead. A // STUB: is not compiled, so it has no linker name: it stays a comment.

A game whose tools/progress.py sets SYMBOL_FILE has no such comments: that file is what counts, and it is committed.
After a function or variable got another name, signature or file, `symbols` finds its address again: by its old name in
another file, by what the original has where matched code refers to it, or by the function's own bytes. What it cannot
tell it says, and leaves the row for `symbols --set 0xADDRESS NAME`, where NAME is the linker's, or the one in the source
if only one function or variable of src/ is called that. That is also how a new function gets its row, unless matched code refers to it and the functions around it are of the same file: then
`symbols` finds it. `--drop` forgets what src/ does not have any more.
"""
import argparse
import os
import re
import sys
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from vc8.coff import steady
from vc8.placed import THUNK, is_published, thunk
from mapped.symbols import Map, differences, load, problems, unit_of as unit_of_row, write

STATIC, EXTERNAL, FUNCTION = 3, 2, 32  # as an object file has them
# what an address of ours is never looked up for: literals, imports, sections, labels and the linker's own
NOT_NAMED = ("___ImageBase", "??_C@", "__real@", "__imp_", "$SG", "$L", ".", "@comp")

COMPILER_MADE = ("??_7", "??_8", "??_R", "__CT", "__TI")  # vtables, type information and what a throw names


class Exact(str):
    """In place of a source parameter list in match.SIG: the very function of the object that is meant."""


# --- the game's objects ----------------------------------------------------------

def unit_of(src):
    import match
    return Path(src).resolve().relative_to(match.SRC.resolve()).as_posix()


def kept_file():
    """The committed symbol file of a game without address comments, or None."""
    import progress
    return getattr(progress, "SYMBOL_FILE", None)


@lru_cache(maxsize=1)
def in_use():
    """The Map that SYMBOLS or the game names, or None: then the comments in src/ say it all."""
    path = os.environ.get("SYMBOLS") or kept_file()
    if not path:
        return None
    try:
        # a row without an address is a function that the original only has inlined
        return Map([row for row in load(path, units=True) if row["address"] is not None])
    except (OSError, ValueError) as error:
        sys.exit(f"{error}\nafter a merge, take both sides' rows and run tools/decomp.py symbols")


def placed():
    """{address: (source file under the checkout, the name's own part)} of the functions that the symbol file in use says
    src/ has. Reads that file only."""
    from annotated.counting import in_game
    src = "src/"
    return {row["address"]: (src + unit, row["symbol"].rpartition(":")[2]) for row in in_use().rows
            if row["size"] and (unit := unit_of_row(row)) and in_game(row["address"])}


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
    rows = [(*row["symbol"].rpartition(":")[::2], row["address"]) for row in in_use().rows
            if row["address"] not in ours and not is_published(row["symbol"])]
    shown = match.demangle({name for _, name, _ in rows})
    return [(unit or None, reloccheck.data_key(shown.get(name, name), name), address) for unit, name, address in rows]


def objects():
    """[TU] of every source file, compiled."""
    import match
    import reloccheck
    sources = reloccheck.sources()
    match.compile_all(sources)
    tus = [reloccheck.TU(src, match.compile_tu(src)) for src in sources]
    reloccheck.demangle_all(tus)
    return tus


def original():
    """The original as far as the repository records it."""
    import manifest
    import match
    if getattr(manifest, "HASHES", None):
        from annotated.retail import Original
        return Original()
    from annotated.hashes import Recorded
    return Recorded(manifest.load(match.VERSION), match.VERSION)


def named(tu):
    """The symbols of an object that could have a row."""
    for s in tu.obj.symbols:
        if s.storage_class in (STATIC, EXTERNAL) and not s.name.startswith(NOT_NAMED) and (
                s.storage_class == EXTERNAL or s.section_idx > 0):
            yield s


def key_of(tu, symbol):
    name = steady(symbol.name)
    return f"{unit_of(tu.src)}:{name}" if symbol.storage_class == STATIC else name


def data_size(tu, symbol):
    if symbol.section_idx > 0:
        if symbol.name.startswith(COMPILER_MADE):  # it has no type, but a section of its own
            return len(tu.secs[symbol.section_idx - 1].content) - symbol.value
        return tu.types[symbol][0] if symbol in tu.types else 0
    return symbol.value if symbol.section_idx == 0 else 0  # a C variable without a value: the linker places it


def code_size(tu, symbol):
    return len(tu.secs[symbol.section_idx - 1].content) - symbol.value


def collect():
    """(rows, {(address, symbol): a source file that uses it}, {(unit, name) without a row}): by the symbol file if the
    game keeps one, else by the comments in src/."""
    return updated(load(kept_file(), units=True))[:3] if kept_file() else from_comments()


def from_comments():
    import reloccheck
    tus = objects()
    checker = reloccheck.Checker(tus, original())
    sizes, places, units, unclear = defaultdict(int), {}, {}, set()
    for tu in tus:
        mine = defaultdict(set)
        for address, _, name in tu.mangled():
            mine[name].add(address)
        for s in named(tu):
            here = mine.get(s.name) if s.type == FUNCTION and s.section_idx > 0 else None
            found = here or checker.candidates(tu, s)
            if len(found) != 1 and not here:
                if found:
                    unclear.add((unit_of(tu.src), s.name))
                continue
            size = code_size(tu, s) if here else 0 if s.type == FUNCTION else data_size(tu, s)
            for address in found:
                key = (address, key_of(tu, s))
                if size and s.storage_class == EXTERNAL:
                    units.setdefault(key, unit_of(tu.src))
                sizes[key] = max(sizes[key], size)
                places.setdefault(key, tu.src)
    rows = [row_of(*key, size, units.get(key)) for key, size in sizes.items()] + libraries({a for a, _ in sizes})
    return sorted(rows, key=lambda r: (r["address"], r["symbol"])), places, unclear


def libraries(ours):
    """The rows of the libraries' functions between the game's own, by the names in its list of functions. A colon
    would make the front of a name a file."""
    import progress
    from annotated.counting import library, read_funcs
    if not progress.FUNCS.exists():
        return []
    funcs = read_funcs()
    return [row_of(a, funcs[a][1].replace(":", "_"), funcs[a][0], "") for a in library(funcs) - ours if not funcs[a][1].startswith("FUN_")]


def row_of(address, symbol, size, unit, ctype=""):
    return {"address": address, "symbol": symbol, "size": size or None, "ctype": ctype, "unit": unit or ""}


def updated(rows, drop=False, second=None):
    """(rows, places, unclear, lost, notes): the rows of a symbol file as src/ is now, without any comment. lost: the rows
    kept for a function that src/ no longer has, each with the new names it could have. notes: what was changed, in words.
    second: takes {name: address} of the names that get no row because the address has one already."""
    from annotated import libraries as members
    from annotated.counting import in_game
    from mapped.symbols import library_of
    tus, orig = objects(), original()
    uses, defined = defaultdict(list), defaultdict(list)  # symbol -> [(TU, symbol)]
    for tu in tus:
        for s in named(tu):
            uses[key_of(tu, s)].append((tu, s))
            if s.section_idx > 0 or s.type != FUNCTION and s.value:
                defined[key_of(tu, s)].append((tu, s))
    published = [r for r in rows if is_published(r["symbol"])]
    rows = [r for r in rows if not is_published(r["symbol"])]
    old = Map(rows)
    where = {key: set(addresses) for key, addresses in old.at.items() if key in uses}
    library = {(r["address"], r["symbol"]): r for r in rows if library_of(r)}
    inside = members.named() if library else ()  # the libraries' own calls and variables, whether src/ uses them or not
    foreign = [r for r in rows if r["symbol"] not in uses and not unit_of_row(r)
               and (r["size"] or r["symbol"] in inside or library and re.match(r"[^:]+#\d+:", r["symbol"]))]
    gone = {r["address"]: r for r in rows if r["symbol"] not in uses and r["size"] and unit_of_row(r)}
    taken = {a for addresses in where.values() for a in addresses} | {r["address"] for r in foreign}
    sized = {(a, key) for a, key in old.sized if key in uses}
    copies = defaultdict(list)
    for key in defined:
        copies[key.rpartition(":")[2]].append(key)
    home = {r["address"]: unit_of_row(r) for r in rows if r["size"] and in_game(r["address"])}
    notes, names, at_address = [], defaultdict(list), defaultdict(set)
    for r in rows:
        names[r["address"]].append(r)
    for key, addresses in where.items():
        for a in addresses:
            at_address[a].add(key)

    def bind(key, address, why):
        """Give a name its address. The function that had it there keeps its file, if that has the new name too."""
        if address in gone and key in defined and twin(key, address):
            for k in copies[key.rpartition(":")[2]]:
                if k not in where and not twin(k, address):
                    bind(k, address, why)
        where[key] = {address}
        taken.add(address)
        was = gone.pop(address, None)
        if key in defined and is_function(defined[key][0][1]) and not any((address, k) in sized for k in at_address[address]):
            homes = {unit_of(tu.src) for tu, _ in defined[key]}
            if was or in_game(address) and fits_between(address, homes, home) and any(
                    check_code(orig, address, tu, s) is None for tu, s in defined[key]):
                sized.add((address, key))
                home[address] = unit_of_row(was) if was else min(homes)
        at_address[address].add(key)
        notes.append(f"{address:#010x} " + (f"{was['symbol']} is now {key} ({why})" if was else f"{key} is new ({why})"))

    def welcome(key, address):
        """Whether a name can join those that an address has: a copy of the function there, or what had the name before."""
        return address not in taken or any(r["symbol"] not in uses for r in names[address]) or (
            key in defined and is_function(defined[key][0][1]) and ":" in key
            and check_code(orig, address, *defined[key][0]) is None)

    def twin(key, address):
        """0 if the name is of the same kind as the lost one that had the address, so that it goes first."""
        was = gone.get(address)
        return 0 if was and (":" in key) == (":" in was["symbol"]) and any(
            unit_of(tu.src) == unit_of_row(was) for tu, _ in defined.get(key, ())) else 1

    # the same file-local name in another file, and the file it was in lost it
    moved = defaultdict(list)
    for address, r in gone.items():
        moved[r["symbol"].rpartition(":")[2]].append(address)
    fresh = [key for key in uses if key not in where and key in defined]
    for key in fresh:
        local = key.rpartition(":")[2]
        if len(moved.get(local, ())) == 1 and sum(k.rpartition(":")[2] == local for k in fresh) == 1:
            bind(key, moved[local][0], "moved")
    # what the original has where code of ours refers to the name; each name found can lead to the next
    while True:
        seen = referred(tus, where, sized, orig)
        found = {key: next(iter(bases)) for key, bases in seen.items() if len(bases) == 1}
        odd = {key: a for key, a in found.items() if not welcome(key, a)}
        found = {key: a for key, a in found.items() if key not in odd}
        if not found:
            break
        for key, address in sorted(found.items(), key=lambda i: (i[1], twin(*i), i[0])):
            if key not in where:
                bind(key, address, "by what refers to it")
    # what is left has no matched code that refers to it: by the name, the code and the place in the file
    notes += [f"{a:#010x} is {', '.join(sorted(at_address[a]))}, but src/ calls it {key} too: no row for that"
              for key, a in sorted(odd.items(), key=lambda i: i[1])]
    if second is not None:
        second.update(odd)
    every, lines = fitting(gone, {key: found[0] for key, found in defined.items() if key not in where}, orig), {}
    while True:
        unit_at = {address: unit_of_row(r) for address, r in gone.items()}
        fits = {address: left for address, keys in every.items() if address in gone and (left := keys - set(where))}
        found = {address: choice for address in gone
                 if (choice := chosen(gone[address], fits, unit_at, where, defined, lines))}
        if not found:
            break
        for address, (key, why) in found.items():
            if key not in where:
                bind(key, address, why)

    # a variable that no matched code refers to: by its name, or else its type, in the file it was in
    fresh = {key: (unit_of(tu.src), data_size(tu, s)) for key, found in defined.items() for tu, s in found[:1]
             if key not in where and s.type != FUNCTION}
    for of in (plain, lambda key: key.partition("@@")[2]):
        kinds, was = defaultdict(set), defaultdict(set)
        for key, (unit, size) in fresh.items():
            if key not in where:
                kinds[unit, size, of(key)].add(key)
        for address, row in gone.items():
            was[unit_of_row(row), row["size"], of(row["symbol"])].add(address)
        for kind in kinds.keys() & was.keys():
            if len(kinds[kind]) == len(was[kind]) == 1:
                bind(*kinds[kind], *was[kind], "the only one like it in its file")

    out, places, ctype = [], {}, {(r["address"], r["symbol"]): r["ctype"] for r in rows}
    owners = Map([row_of(a, key, (a, key) in sized or 0, old.unit.get(key)) for key, addresses in where.items()
                  for a in addresses]).owners(
        {unit_of(tu.src): [(s.name, s.storage_class == STATIC) for s in tu.obj.symbols if is_function(s)] for tu in tus})
    lost = []
    for key, addresses in where.items():
        tu, s = (defined.get(key) or uses[key])[0]
        for address in addresses:
            if (address, key) in library:
                out.append(library[address, key])
                continue
            size, unit = 0, ""
            if s.type != FUNCTION:
                sizes = [(data_size(t, x), unit_of(t.src)) for t, x in uses[key]]
                size = max(n for n, _ in sizes)
                unit = next((u for n, u in sizes if n == size), "") if size else ""
            elif (address, key) in sized and key in defined:
                owner = owners.get(key, unit_of(tu.src))
                tu, s = next(((t, x) for t, x in defined[key] if unit_of(t.src) == owner), (tu, s))
                size, unit = code_size(tu, s), unit_of(tu.src)
            elif (address, key) in sized:
                row = next(r for r in rows if (r["address"], r["symbol"]) == (address, key))
                if unit_of_row(row):
                    gone[address] = row
                else:  # a library's function, which src/ only calls
                    out.append(row)
                continue
            out.append(row_of(address, key, size, unit if s.storage_class == EXTERNAL else "", ctype.get((address, key))))
            places[address, key] = tu.src
    kept = {r["address"] for r in out if r["size"]}
    for address, r in sorted(gone.items()):
        alike = sorted(key for key, of in fresh.items() if key not in where and of == (unit_of_row(r), r["size"]))
        if address not in kept and (in_game(address) or alike):
            lost.append((r, sorted(fits.get(address, alike))))
            if not drop:
                out.append(r)
        else:
            notes.append(f"{address:#010x} {r['symbol']} is gone")
    out += foreign
    out += rethunked(published, out, {r["symbol"] for r in rows}, called(tus), thunk_hashes())
    unclear = {(unit_of(tu.src), s.name) for key, found in uses.items() if key not in where for tu, s in found[:1]}
    return sorted(out, key=lambda r: (r["address"], r["symbol"])), places, unclear, lost, notes


def called(tus):
    """The names of the functions that code of ours refers to."""
    return {key_of(tu, r.symbol) for tu in tus for sec in tu.secs for r in sec.relocations if r.symbol.type == FUNCTION}


def thunk_hashes():
    """{address: hash} of what the published hashes have 5 bytes of, as a thunk has."""
    import manifest
    from compare import recorded
    path = getattr(manifest, "HASHES", None)
    return {address: digest for (address, size), digest in recorded.load(path).items() if size == 5} if path and path.is_file() else {}


def rethunked(published, rows, before, used, hashes):
    """The rows of literals, imports and thunks once functions have new names. rows: all the others, before: the names that
    those had, used: the names that src/ calls. A thunk goes to the address that its hash fits."""
    from compare.recorded import digest
    at, names, out, targets, fresh = defaultdict(set), defaultdict(set), [], {}, set()
    for r in rows:
        at[r["symbol"]].add(r["address"])
        names[r["address"]].add(r["symbol"])
    lost = {}
    for r in published:
        name = r["symbol"].partition("(")[2][:-1] if r["symbol"].startswith(THUNK) else None
        if name and name not in at:
            lost.setdefault(r["address"], []).append(r)
            continue
        out.append(r)
        if name and len(at[name]) == 1:
            targets[next(iter(at[name]))] = r["address"], r["symbol"].partition("(")[0]
    for address, old in lost.items():
        target = next((a for a in names if a != address and digest(thunk(address, a)) == hashes.get(address)), None)
        if target is None:
            out += old
        else:
            targets[target] = address, old[0]["symbol"].partition("(")[0]
            fresh.add(target)
    have = {r["symbol"].partition("(")[2][:-1] for r in out if r["symbol"].startswith(THUNK)}
    for target, (address, number) in targets.items():
        out += [row_of(address, f"{number}({name})", 5, "") for name in names[target] & used - have
                if target in fresh or name not in before]
    return out


def fits_between(address, units, home):
    """Whether a function of one of these files can stand at an address that no row has: a file's functions are together.
    home: {address: file} of the functions with one."""
    before = home.get(max((a for a in home if a < address), default=None))
    after = home.get(min((a for a in home if a > address), default=None))
    return bool(units & {before, after}) or before != after and not units & set(home.values())


def fitting(gone, fresh, orig):
    """{address in gone: the names of fresh, {name: (TU, symbol)}, whose code the original can have there}."""
    fits = defaultdict(set)
    for key, (tu, s) in fresh.items():
        if is_function(s):
            for address in gone:
                if check_code(orig, address, tu, s) is None:
                    fits[address].add(key)
    return fits


def chosen(row, fits, unit_at, where, defined, lines):
    """(name, why) for a function whose name src/ no longer has, if one of the new names has to be it; else None."""
    address, unit = row["address"], unit_of_row(row)
    can = fits.get(address, set())
    inside = {key for key, found in defined.items() if key not in where and is_function(found[0][1])
              and unit_of(found[0][0].src) == unit}
    same = {key for key in can | inside if plain(key) == plain(row["symbol"])}
    if len(same) == 1:
        return same.pop(), "the same name"
    alone = [key for key in can if sum(key in found for found in fits.values()) == 1]
    if len(can) == 1 and alone:
        return alone[0], "by its code"
    lost_here = [a for a in fits if a == address or unit_at.get(a) == unit]
    here = {key for key in can & inside if sum(key in fits[a] for a in lost_here) == 1}
    if len(here) == len(can & inside) == 1:
        return here.pop(), "by its code, in the same file"
    between = can & neighbours(address, inside, where, placed_lines(unit, defined, lines))
    if len(between) == 1:
        return between.pop(), "by its code and its place in the file"
    return None


def placed_lines(unit, defined, cache):
    """{name: (file, line)} of the functions of a source file."""
    if unit not in cache:
        cache[unit] = {key: line for key, found in defined.items() for tu, s in found[:1]
                       if is_function(s) and unit_of(tu.src) == unit and (line := lines_of(tu.src).get(s.name))}
    return cache[unit]


def neighbours(address, names, where, at):
    """Those names of a source file that stand between the functions whose addresses are around this one."""
    known = sorted((a, at[key]) for key in at.keys() & where.keys() for a in where[key])
    before = max((k for k in known if k[0] < address), default=None)
    after = min((k for k in known if k[0] > address), default=None)
    return {key for key in names if key in at
            and (before is None or before[1][0] == at[key][0] and before[1][1] < at[key][1])
            and (after is None or after[1][0] == at[key][0] and at[key][1] < after[1][1])}


def plain(key):
    """The name a function has in the source, without its file, class and parameters."""
    from mapped.symbols import source_name
    return source_name(key.rpartition(":")[2])


def check_code(orig, address, tu, symbol):
    """None if the original can have this function of an object at address, else why not."""
    from annotated.hashes import check
    section = tu.secs[symbol.section_idx - 1]
    relocs = [r.address - symbol.value for r in section.relocations if r.address >= symbol.value]
    return check(orig.man.get(address), section.content[symbol.value:], relocs)


def referred(tus, where, sized, orig):
    """{symbol without an address: {the addresses the original has where a function with one refers to it}}."""
    from vc8 import coff
    out = defaultdict(set)
    for tu in tus:
        for s in tu.obj.symbols:
            if not is_function(s):
                continue
            key = key_of(tu, s)
            for address in where.get(key, ()):
                if (address, key) not in sized:
                    continue
                section = tu.secs[s.section_idx - 1]
                size = len(section.content) - s.value
                for r in section.relocations:
                    to = r.symbol
                    if (r.address < s.value or r.type not in (coff.DIR32, coff.REL32) or to is None
                            or to.section_idx == s.section_idx or to.storage_class not in (STATIC, EXTERNAL)
                            or to.name.startswith(NOT_NAMED) or key_of(tu, to) in where):
                        continue
                    target = orig.operand(address, size, r.address - s.value, r.type == coff.REL32)
                    if target is not None:
                        addend = int.from_bytes(section.content[r.address:r.address + 4], "little", signed=True)
                        out[key_of(tu, to)].add((orig.thunk(target) - addend) & 0xffffffff)
    return out


def source_line(src, address):
    """file:line of the function that the symbol file has at address in src, by the debug info of its object."""
    import match
    symbol = next((s for a, s in _owned().get(unit_of(src), ()) if a == address), None)
    return symbol and line_of(src, symbol) or Path(src).relative_to(match.ROOT).as_posix()


def line_of(src, symbol):
    """file:line where the code of a function of src starts, or None."""
    import match
    found = lines_of(src).get(symbol)
    path = found and match.on_disk(re.sub("^[A-Za-z]:", "", found[0]).replace("\\", "/"))
    if not path or not Path(path).is_relative_to(match.ROOT.resolve()):
        return None
    return f"{Path(path).relative_to(match.ROOT.resolve()).as_posix()}:{found[1]}"


@lru_cache(maxsize=None)
def lines_of(src):
    import match
    from vc8 import coff
    return {s.name: at for s, at in coff.source_lines(coff.parse(match.compile_tu(src))).items()}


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
    import progress
    parser = argparse.ArgumentParser(prog="symbols", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--file", type=Path,
                        default=Path(kept_file() or os.environ.get("SYMBOLS") or match.ROOT / "build/symbols.csv"))
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--problems", action="store_true")
    parser.add_argument("--set", nargs="+", action="extend", default=[],
                        metavar="0xADDRESS NAME", help="NAME, as the source or the linker has it (UNIT:NAME for a static), is at the address")
    parser.add_argument("--drop", action="store_true", help="forget what src/ does not have any more")
    args = parser.parse_args(argv)
    if len(args.set) % 2:
        parser.error("--set needs a name for each address")
    if getattr(progress, "SYMBOLS_BY_HAND", False):
        sys.exit("symbols: the symbol file of this game is written by hand")
    if (args.set or args.drop) and not kept_file():
        parser.error("here the comments in src/ have the addresses: change them")
    os.environ.pop("SYMBOLS", None)  # here the comments speak, or the game's own file
    lost, notes = [], []
    if kept_file():
        try:
            before = load(args.file, units=True)
        except (OSError, ValueError) as error:
            sys.exit(str(error))
        wanted = args.set[1::2]
        if any(map(from_source, wanted)):
            defined = {key_of(tu, s) for tu in objects() for s in named(tu) if s.section_idx > 0}
            wanted = [linker_name(name, defined) if from_source(name) else name for name in wanted]
        rows, places, unclear, lost, notes = updated(renamed(before, dict(zip(wanted, args.set[::2]))), args.drop)
    else:
        rows, places, unclear = from_comments()
    found = problems([r for r in rows if not is_published(r["symbol"])])
    if args.problems:
        for kind, text in found:
            print(f"{kind}: {text}")
        return min(len(found), 125)
    shown = args.file.relative_to(match.ROOT) if args.file.is_relative_to(match.ROOT) else args.file
    again = "tools/decomp.py symbols" + ("" if kept_file() else f" --file {shown}")
    if args.check:
        try:
            wrong = differences(load(args.file, units=True), rows)
        except (OSError, ValueError) as error:
            sys.exit(f"{error}\nwrite it again: {again}")
        comments = commented_at() if wrong and not kept_file() else {}
        for address, symbol, why in wrong:
            src = places.get((address, symbol))
            at = comments.get(address) or (src and declared(src, symbol))
            print(f"{'inlined' if address is None else f'{address:#010x}'} {symbol}: {why}" + (f"   [{at}]" if at else ""))
        say_lost(lost)
        if wrong:
            print(f"\n{len(wrong)} rows are out of date. Update them: {again}")
        elif not lost:
            print(f"{shown} has what src/ says: {len(rows)} rows")
        return min(len(wrong) + len(lost), 125)
    for note in notes:
        print(note)
    write(args.file, rows)
    count = {kind: sum(k == kind for k, _ in found) for kind in ("two names", "two addresses", "overlap")}
    print(f"{shown}: {len(rows)} rows")
    print(f"{count['two names']} addresses with two names, {count['two addresses']} names with two addresses, "
          f"{count['overlap']} rows that run into the next one (symbols --problems)")
    if kept_file():
        say_lost(lost)
        return min(len(lost), 125)
    if unclear:
        print(f"{len(unclear)} names without a row in a file that uses them: the comments give several addresses")
    return 0


def from_source(name):
    """Whether a name is written as in the source: the linker's start with `?`, `_` or `@`, or with their file."""
    return re.fullmatch(r"[A-Za-z]\w*(::~?\w+)*", name)


def linker_name(name, defined):
    """The linker's name of what src/ calls `name`, with its class if it has one, out of all that src/ defines."""
    def written(key):
        local = key.rpartition(":")[2]
        return "::".join(reversed(local[1:].split("@@")[0].split("@"))) if re.match(r"\?\w", local) else plain(key)
    found = sorted(key for key in defined if written(key) == name)
    if len(found) > 1:
        sys.exit(f"{len(found)} things in src/ are called {name}. Say which one, by its linker name:\n  " + "\n  ".join(found))
    if not found:
        near = sorted(key for key in defined if name.rpartition("::")[2] in key)[:20]
        sys.exit(f"nothing in src/ is called {name}. " + ("Is it one of these linker names?\n  " + "\n  ".join(near) if near else
                                                         "Write it first, or give its linker name"))
    return found[0]


def renamed(rows, wanted):
    """rows after `--set`: each name at its address, instead of the function or variable that was there."""
    for name, address in wanted.items():
        address = int(address, 16)
        old = next((r for r in rows if r["address"] == address and r["size"]), None)
        rows = [r for r in rows if r["address"] != address and r["symbol"] != name]
        rows.append(row_of(address, name, old["size"] if old else 1, old.get("unit") if old else ""))
    return rows


def declared(src, symbol):
    """Where the source file src has a symbol: file:line, or the file alone if it has no code there."""
    import match
    rel = Path(src).relative_to(match.ROOT).as_posix()
    return line_of(src, symbol.rpartition(":")[2]) or rel


def say_lost(lost):
    """Name what has an address and is not in src/ now, and what could be there instead."""
    if not lost:
        return
    print(f"\n{len(lost)} functions and variables of the file are not in src/ any more:")
    for r, names in lost:
        print(f"  {r['address']:#010x} {r['symbol']}   [{unit_of_row(r)}]" + (", could be:" if names else ""))
        for name in names[:8]:
            print(f"      {name}")
        if len(names) > 8:
            print(f"      or one of {len(names) - 8} more with the same code")
    print("Say which one has the address: tools/decomp.py symbols --set 0xADDRESS NAME. "
          "If they are meant to go: tools/decomp.py symbols --drop")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
