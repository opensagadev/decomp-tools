"""The game's retail-hashes.csv: a match is exact when our bytes, with every address filled in, hash to the original's.

    retail               write the file, and the addresses of the literals, imports and thunks into the symbol file.
                         Needs the exe
    retail --base OLD    fail when a hash of OLD, an earlier version of the file, was altered: the original never changes

compare/recorded.py has the file's form: address, size and hash. It has a row for

    - each length that a function of the game can have at each start (annotated/hashes.py), so a new match has its row
      before anybody writes it
    - each variable that src/ defines

An address comes from the symbol file only. There the names that have no annotation have rows too: string literals and
float constants (??_C@, __real@), import slots (__imp_), and the incremental-link thunks, as `@ILT+N(NAME)`: a function
that has one is called through it. A function that uses a name without an address is not exact.

A game's tools/manifest.py names the file as HASHES. Then `verify` judges by it (annotated/verifying.py), and what
annotated/hashes.py writes, with an address for each operand, is only a help for the tools: it stays in build/.
"""
import argparse
from collections import defaultdict
import sys

import match
import progress
import reloccheck
from annotated import symbols
from compare import recorded
from vc8.placed import LITERAL, PUBLISHED, THUNK, Addresses, Piece


def functions(tus):
    """[Piece] of the functions that the symbol file gives an address and a size."""
    for tu in tus:
        for address, name in tu.ann:
            try:
                symbol = tu.symbol(address, name)
            except LookupError:
                continue
            yield Piece(tu, symbols.unit_of(tu.src), symbol, address, symbols.code_size(tu, symbol))


def variables(tus, rows):
    """[Piece] of the variables that src/ defines and the symbol file gives an address."""
    at = defaultdict(set)
    for row in rows:
        at[row["symbol"]].add(row["address"])
    for tu in tus:
        for s in tu.obj.symbols:
            if s.type == symbols.FUNCTION or s.name.startswith(symbols.NOT_NAMED) or not (s.section_idx > 0 or s.value):
                continue
            size = symbols.data_size(tu, s)
            for address in at.get(symbols.key_of(tu, s), ()) if size else ():
                yield Piece(tu, symbols.unit_of(tu.src), s, address, size)


class Original(reloccheck.Exe):
    """The exe, with annotated/hashes.py's idea of where a function's operands are."""

    def __init__(self):
        import manifest
        super().__init__()
        self.man = manifest.load()

    def operand(self, address, size, at, relative):
        entry = self.man.get(address, {}).get(size)
        return entry and entry[1].get(at, entry[2].get(at))


class Judge:
    """What the published hashes say of our functions and variables."""

    partial = False

    def __init__(self, path):
        self.hashes, self.lengths = recorded.load(path), recorded.lengths(path)
        rows = symbols.in_use().rows
        self.addresses = Addresses(rows)
        self.rows = rows
        self.strings = {row["address"] for row in rows if row["symbol"].startswith("??_C@")}

    def string_at(self, value):
        return "a string" if value in self.strings else None

    def why_not(self, piece):
        """None if the piece is exact, else why it is not."""
        wanted = self.hashes.get((piece.address, piece.size))
        if not wanted:
            sizes = " or ".join(map(str, sorted(self.lengths.get(piece.address, ()))))
            return f"{piece.size} B; the original's {f'could be {sizes} B' if sizes else 'has no hash there (tools/decomp.py retail)'}"
        try:
            ours = piece.filled(self.addresses.find)
        except LookupError as error:
            return str(error)
        return None if recorded.digest(ours) == wanted else "not the original's bytes, or an address in them is another one"


def published(rows, pieces, exe):
    """The rows for the literals, imports and thunks that the pieces use."""
    known, seen, out = Addresses(rows), defaultdict(set), []
    for piece in pieces:
        for key, address in (piece.named_by(exe.image.read(piece.address, piece.size)) or {}).items():
            seen[key].add(address)
    for key, found in seen.items():
        for address in found if len(found) == 1 else ():
            if key.startswith(LITERAL):
                out.append(symbols.row_of(address, key, 0, ""))
            elif (function := exe.thunk(address)) != address and function in known.at.get(key, ()):
                out.append(symbols.row_of(address, f"{THUNK}{address - reloccheck.ILT_LO}({key})", 5, ""))
    return out


def write():
    import manifest
    tus, exe = symbols.objects(), Original()
    rows = [r for r in symbols.load(progress.SYMBOL_FILE, units=True) if not r["symbol"].startswith(PUBLISHED)]
    data = list(variables(tus, rows))
    rows += published(rows, [*functions(tus), *data], exe)
    symbols.write(progress.SYMBOL_FILE, sorted(rows, key=lambda r: (r["address"], r["symbol"])))
    extents = {(address, size) for address, sizes in exe.man.items() for size in sizes} | {(p.address, p.size) for p in data}
    recorded.record(manifest.HASHES, exe.image, extents)
    print(f"retail: {len(extents)} hashes -> {manifest.HASHES.relative_to(match.ROOT)}")


def altered(base):
    import manifest
    found = recorded.altered(recorded.load(base), recorded.load(manifest.HASHES))
    for address, size in found[:20]:
        print(f"  altered hash {address:#010x} ({size} B)")
    if found:
        sys.exit(f"retail: {len(found)} hashes of the original changed; its bytes never do")
    print("retail: no hash was altered")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", metavar="OLD")
    args = parser.parse_args(argv)
    altered(args.base) if args.base else write()
    return 0


if __name__ == "__main__":
    sys.exit(main())
