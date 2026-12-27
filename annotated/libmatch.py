"""The library functions in the original: which function of which .lib stands at which address.

    libmatch [--rest]                  the C and C++ runtime and the DirectX SDK's libraries of the toolchain
    libmatch --library FILE.lib ...    these as well, looked up before those

Prints the address, the size, the object in its library and the symbol of each, then how much of the code outside the game's
own they are. A function is listed when it is byte for byte the library's with every address in it filled in
(compare/libmatch.py). `--rest` lists the runs of code that no library explains.

The names that tools/reloccheck.py gives to library functions are compared with what is found, too.
"""
import argparse
import re
from pathlib import Path

import match
import progress
import reloccheck
from compare import archive, libmatch
from vc8 import project

SHORTEST = 16  # bytes of a run worth listing


def libraries():
    """The .lib files whose code can be in a game, the ones nothing in the repository chose included."""
    return [match.VC8 / "lib/libcmt.lib", match.VC8 / "lib/libcpmt.lib",
            *(match.DXSDK / "Lib/x86" / name for name in ("DxErr9.lib", "dinput.lib", "dinput8.lib", "dxguid.lib"))]


def members(paths):
    """(archive, index, name, extracted object) of every object of the libraries; the first of two of a name counts."""
    seen = set()
    for path in map(Path, paths):
        if path.name.lower() in seen or not path.is_file():
            continue
        seen.add(path.name.lower())
        folder = Path(project.game.build) / "lib" / path.name
        folder.mkdir(parents=True, exist_ok=True)
        for index, name, body in archive.archive_members(path):
            obj = folder / f"{index:05d}.obj"
            if not obj.is_file() or obj.read_bytes() != body:
                obj.write_bytes(body)
            yield path.name, index, name, obj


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
    """{address: function} of `library` in the code outside `taken`, the game's own ranges."""
    records = [{"address": a, "symbol": f"game {a:#x}", "size": b - a} for a, b in taken]
    bindings, found = {}, {}
    while True:  # what is known places more
        recorded = {}
        for f in found.values():
            recorded.setdefault((f["archive"], f["index"]), []).append(f["symbol"])
        new = libmatch.find(library, records, bindings, imports, recorded=recorded,
                            extents=list(pieces(library.code, library.text_va, taken)))
        if not new.accepted:
            return found
        for f in new.accepted:
            found[f["va"]] = f
            records.append({"address": f["va"], "symbol": f["symbol"], "size": f["size"]})
            taken = [*taken, (f["va"], f["va"] + f["size"])]
        bindings = {**bindings, **{name: address for name, (address, _) in new.needed.items()}}


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--library", nargs="+", default=[], metavar="FILE", help="more .lib files; one replaces its namesake")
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
    found = identify(libmatch.scan(members([*args.library, *libraries()]), code, text_va), taken, imports)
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
