"""The library functions in the original: which function of which .lib stands at which address.

    libmatch [--rest]                  the C and C++ runtime and the DirectX SDK's libraries of the toolchain
    libmatch --library FILE.lib ...    these as well, looked up before those
    libmatch --write                   write what is found into the symbol file, with the libraries' variables

Prints the address, the size, the object in its library and the symbol of each, then how much of the code outside the game's
own they are. A function is listed when it is byte for byte the library's with every address in it filled in
(compare/libmatch.py). `--rest` lists the runs of code that no library explains.

A row of the symbol file says in `unit` which object defines it: `libcmt.lib:freea.obj`. From then on it is compared and
counted like the functions of src/ (annotated/libraries.py). A variable is found by the code and the tables that point to it
and by its own bytes (mapped/unmapped.py). Run `retail` after it, for the hashes.

The names that tools/reloccheck.py gives to library functions are compared with what is found, too.
"""
import argparse
import contextlib
import re
from pathlib import Path

import match
import progress
import reloccheck
from annotated import libraries, symbols
from compare import archive, libmatch
from mapped import unmapped
from mapped.symbols import library_of, member_name
from vc8 import project

SHORTEST = 16  # bytes of a run worth listing


def members(files=()):
    """(archive, index, name, extracted object) of every object of the libraries that can be in the game, those of `files`
    first; the first of two libraries of a name counts."""
    seen = set()
    for library in [*map(Path, files), *project.game.library_data]:
        name = library if isinstance(library, str) else library.name
        with contextlib.suppress(ValueError):  # not every toolchain has all of them
            path = project.game.archive_path(name) if isinstance(library, str) else library
            if path.name.lower() not in seen and path.is_file():
                seen.add(path.name.lower())
                for index, member, body in archive.archive_members(path):
                    yield name, index, member, project.game.library_member_path(name, index, body)


def runs(code, text_va, taken):
    """(start, end) of the code in no range of `taken`, without the padding around it."""
    at, out = text_va, []
    for start, end in [*libmatch.code_ranges([{"address": a, "size": b - a} for a, b in taken]),
                       (text_va + len(code), text_va + len(code))]:
        a, b = at, max(start, at)
        at = max(at, end)
        while a < b and code[a - text_va] in b"\xcc\x90\0":
            a += 1
        while a < b and code[b - 1 - text_va] in b"\xcc\x90\0":
            b -= 1
        if a < b:
            out.append((a, b))
    return out


def pieces(code, text_va, taken):
    """runs() cut at int3 padding: what may be one function."""
    for start, end in runs(code, text_va, taken):
        for m in re.finditer(rb"(?:(?!\xcc\xcc).)+", code[start - text_va:end - text_va], re.S):
            yield start + m.start(), start + m.end()


def identify(library, taken, imports):
    """({address: function} of `library` in the code outside `taken`, the game's own ranges, {name: address} of what these
    refer to)."""
    records = [{"address": a, "symbol": f"game {a:#x}", "size": b - a} for a, b in taken]
    bindings, found = {}, {}
    while True:  # what is known places more
        recorded = {}
        for f in found.values():
            recorded.setdefault((f["archive"], f["index"]), []).append(f["symbol"])
        new = libmatch.find(library, records, bindings, imports, recorded=recorded,
                            extents=list(pieces(library.code, library.text_va, taken)))
        if not new.accepted:
            return found, bindings
        for f in new.accepted:
            found[f["va"]] = f
            records.append({"address": f["va"], "symbol": f["symbol"], "size": f["size"]})
            taken = [*taken, (f["va"], f["va"] + f["size"])]
        bindings = {**bindings, **{name: address for name, (address, _) in new.needed.items()}}


def unit_of(library, member):
    return f"{library}:{member_name(member)}"


def write(found, needed):
    """Bring the symbol file up to date with the functions of identify(), what they refer to, and the libraries' variables."""
    rows = symbols.load(progress.SYMBOL_FILE, units=True)
    ours = {row["address"] for row in rows if symbols.unit_of_row(row)}
    at = {(row["address"], row["symbol"]): row for row in rows}

    def put(address, symbol, size, unit):
        row = at.get((address, symbol))
        if row is None:
            row = at[address, symbol] = symbols.row_of(address, symbol, size, unit)
            rows.append(row)
        elif not symbols.unit_of_row(row):
            row.update(size=size or row["size"], unit=unit or row["unit"])

    names = {row["symbol"]: row["address"] for row in rows}
    for address, f in found.items():
        if address not in ours and names.get(f["symbol"], address) == address:  # equal copies are told apart by the file alone
            put(address, f["symbol"], f["size"], unit_of(f["archive"], f["member"]))
    names = {row["symbol"] for row in rows}
    for name, address in needed.items():
        if name not in names:
            put(address, name, None, "")
    save(rows)
    context = unmapped.Context(project.game.program(), rows)
    used = {(entry["archive"], entry["index"]) for entry in project.game.library_entries()}
    where = {(library, index): member for library, index, member, _ in members()}
    owners = {}
    for library, index, _, defined in unmapped.archive_objects():
        for symbol in defined:
            owners.setdefault(symbol["name"], []).append(((library, index) not in used, unit_of(library, where[library, index])))
    known, placed = {key: dict(row) for key, row in at.items()}, {}
    for (address, symbol), size in unmapped.library_layout(context).items():
        if symbol in owners and len({a for a, name in at if name == symbol} | {address}) == 1:
            placed[address, symbol] = [unit for _, unit in sorted(owners[symbol], key=lambda owner: owner[0])]
            put(address, symbol, size, placed[address, symbol].pop(0))
    while True:  # an object that defines the name otherwise is not the one the original was linked with
        save(rows)
        forget(symbols.in_use, libraries.members)
        wrong = [(item.row["address"], item.row["symbol"]) for item in libraries.items()
                 if item.problem or item.data != context.read(item.row["address"], len(item.data))]
        if not (again := [key for key in wrong if key in placed]):
            break
        for key in again:
            if placed[key]:
                put(*key, at[key]["size"], placed[key].pop(0))
            else:
                del placed[key]
                if key in known:
                    at[key].update(known[key])
                else:
                    rows.remove(at.pop(key))
    count = [row for row in rows if library_of(row)]
    print(f"{progress.SYMBOL_FILE.name}: {len(count)} rows of libraries, {sum(row['size'] or 0 for row in count):,} bytes")


def forget(*cached):
    for function in cached:
        function.cache_clear()


def save(rows):
    symbols.write(progress.SYMBOL_FILE, sorted((r for r in rows if r["address"] is not None), key=lambda r: (r["address"], r["symbol"]))
                  + [r for r in rows if r["address"] is None])


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--library", nargs="+", default=[], metavar="FILE", help="more .lib files; one replaces its namesake")
    p.add_argument("--write", action="store_true", help="write them into the symbol file")
    p.add_argument("--rest", action="store_true", help="list the code that no library explains")
    args = p.parse_args(argv)
    exe = reloccheck.Exe()
    exe.pe.parse_data_directories()
    imports = {i.address: i.name.decode() for d in exe.pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
    text = next(s for s in exe.pe.sections if s.Name.startswith(b".text"))
    text_va = exe.base + text.VirtualAddress
    code = text.get_data()[:text.Misc_VirtualSize]
    # The game's own code, but not the library functions that lie in it.
    funcs, lib, _, _ = progress.load()
    own = [(a, a + size) for a, (size, _) in funcs.items() if a not in lib and size]
    taken = own + [(progress.THUNKS[0], progress.THUNKS[1] + 5)]
    found, needed = identify(libmatch.scan(members(args.library), code, text_va), taken, imports)
    if args.write:
        return write(found, needed)
    for address, f in sorted(found.items()):
        print(f"{address:#010x} {f['size']:6} {f['archive']}:{Path(f['member'].replace(chr(92), '/')).name} {f['symbol']}")
    rest = runs(code, text_va, taken + [(a, a + f["size"]) for a, f in found.items()])
    if args.rest:
        print("\nin no library:")
        for start, end in rest:
            if end - start >= SHORTEST:
                print(f"{start:#010x} {end - start:6}")
    print(f"\n{len(found)} library functions, {sum(f['size'] for f in found.values()):,} bytes; "
          f"{sum(b - a for a, b in rest):,} bytes are in neither a listed game function nor a library's")
    names = {f["symbol"]: address for address, f in found.items()}
    for symbol, address in sorted(reloccheck.CRT.items()):
        if names.get(symbol, address) != address:
            print(f"tools/reloccheck.py has {symbol} at {address:#x}, but it is at {names[symbol]:#x}")
