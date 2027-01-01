"""The game's retail-hashes.csv: a match is exact when our bytes, with every address filled in, hash to the original's.

    retail               write the file, and the addresses of the literals, imports and thunks into the symbol file.
                         Needs the exe. Fails if a hash that the file has already is another one
    retail --base OLD    fail when a hash of OLD, an earlier version of the file, was altered, or when a function has none any
                         more: the original never changes

compare/recorded.py has the file's form: address, size and hash. It has a row for

    - each length that a function of the game can have at each start (annotated/hashes.py), so a new match has its row
      before anybody writes it, and the length that each function of src/ has
    - each variable that src/ defines
    - each library function and variable that has a size in the symbol file, and each variable of annotated/made.py
    - each literal, import and thunk that the symbol file has a row for. An import's hash is that of its name

An address comes from the symbol file only. There the names that have no annotation have rows too: string literals and
float constants (??_C@, __real@; UNIT:$SG... for a literal of a file that is compiled without /GF), import slots (__imp_), and the incremental-link thunks, as `@ILT+N(NAME)`: a function
that has one is called through it. A literal gets its row only where the original has the same bytes, an import only where it has the
same name, and `verify` compares each with its hash. A function that uses a name without an address is not exact.

The module manifest names the file as HASHES. Then `verify` judges by it (annotated/verifying.py), and what
annotated/hashes.py writes, with an address for each operand, is only a help for the tools: it stays in build/.
"""
import argparse
from collections import Counter, defaultdict
import sys

import match
import progress
import reloccheck
from annotated import libraries, made, symbols
from compare import recorded
from mapped.symbols import library_of
from vc8.placed import IMPORT, THUNK, UNPOOLED, Addresses, Piece, is_constant, is_published, key_of, locators, thunk


def functions(tus):
    """[Piece] of the functions that the symbol file gives an address and a size. Those that matching.json calls different
    are among them: one that matches by now needs the rows of its literals before `results` can call it exact."""
    for tu in tus:
        for address, name in [*tu.ann, *match.annotations(tu.src, stubs=True)]:
            try:
                symbol = tu.symbol(address, name)
            except LookupError:
                continue
            yield Piece(tu, symbols.unit_of(tu.src), symbol, address, symbols.code_size(tu, symbol))


def variables(tus, rows):
    """[Piece] of the variables that src/ defines and the symbol file gives an address."""
    at = defaultdict(dict)
    for row in rows:
        at[row["symbol"]][row["address"]] = row["size"]
    pointers = locators(rows)
    for tu in tus:
        for s in tu.obj.symbols:
            if s.type == symbols.FUNCTION or s.name.startswith(symbols.NOT_NAMED) or not (s.section_idx > 0 or s.value):
                continue
            size = symbols.data_size(tu, s)
            for address, listed in at.get(symbols.key_of(tu, s), {}).items():
                if size or listed:  # an object has no type for a variable that nothing in its file uses
                    yield Piece(tu, symbols.unit_of(tu.src), s, address, size or listed)
                if s.value == 4 and address - 4 in pointers:
                    yield Piece(tu, symbols.unit_of(tu.src), s._replace(value=0), address - 4, 4)


def constants(tus):
    """{name: Piece without an address} of the string literals and float constants that src/ uses."""
    out = {}
    for tu in tus:
        unit, ends = symbols.unit_of(tu.src), defaultdict(set)
        for s in tu.obj.symbols:
            ends[s.section_idx].add(s.value)
        for s in tu.obj.symbols:
            if s.section_idx > 0 and is_constant(s.name) and (key := key_of(unit, s)) not in out:
                end = len(tu.secs[s.section_idx - 1].content)
                if s.name.startswith(UNPOOLED):  # its section has the file's other literals too
                    end = min((v for v in ends[s.section_idx] if v > s.value), default=end)
                out[key] = Piece(tu, unit, s, None, end - s.value)
    return out


def import_name(symbol):
    return reloccheck.undecorated(symbol[len(IMPORT):]).encode()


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

    def __init__(self, path):
        self.hashes, self.lengths = recorded.load(path), recorded.lengths(path)
        rows = symbols.in_use().rows
        self.addresses = Addresses(rows)
        self.rows = rows
        self.strings = {row["address"] for row in rows if is_constant(row["symbol"]) and not row["symbol"].startswith("__real@")}

    def string_at(self, value):
        return "a string" if value in self.strings else None

    def why_not(self, piece):
        """None if the piece is exact, else why it is not."""
        wanted = self.hashes.get((piece.address, piece.size))
        if not wanted:
            sizes = " or ".join(map(str, sorted(self.lengths.get(piece.address, ()))))
            return f"{piece.size} B; the original's {f'could be {sizes} B' if sizes else 'has no hash there (tools/decomp-tools/decomp.py retail)'}"
        try:
            ours = piece.filled(self.addresses.find)
        except LookupError as error:
            return str(error)
        return None if recorded.digest(ours) == wanted else "not the original's bytes, or an address in them is another one"

    def gaps(self, placed):
        """[(address, length)] of the game's functions that placed, [(start, end)], does not have."""
        from annotated.hashes import holes, within  # it imports the game's manifest.py, which imports this module
        have = sorted([*placed, *((row["address"], row["address"] + (row["size"] or 1)) for row in self.rows if library_of(row))])
        empty = holes(have)
        return [(address, min(sizes)) for address, sizes in sorted(self.lengths.items())
                if address not in progress.LIBRARY and within(empty, address, address + min(sizes))]

    def constants(self, tus):
        """The addresses of the literals and thunks of the symbol file that src/ has."""
        ours = constants(tus)
        return [row["address"] for row in self.rows if not library_of(row) and (row["symbol"] in ours or row["symbol"].startswith(THUNK))]

    def misplaced(self, tus):
        """[(address, name, why)] of the literals, imports and thunks whose row is wrong."""
        out, ours = [], constants(tus)
        for row in self.rows:
            address, name = row["address"], row["symbol"]
            if library_of(row):
                continue  # annotated/libraries.py compares it
            if name in ours:
                size, data = ours[name].size, ours[name].code
            elif name.startswith(IMPORT):
                size, data = 4, import_name(name)
            elif name.startswith(THUNK):
                size, targets = 5, self.addresses.at.get(name.partition("(")[2][:-1], ())
                data = thunk(address, next(iter(targets))) if len(targets) == 1 else b""
            else:
                continue
            if self.hashes.get((address, size)) != recorded.digest(data):
                out.append((address, name, "the original has something else there (tools/decomp-tools/decomp.py retail)"))
        return out


def published(rows, pieces, exe, ours):
    """The rows for the literals, imports and thunks that the pieces use. ours: constants()"""
    known, seen, out = Addresses(rows), defaultdict(Counter), []
    for piece in pieces:
        for key, address in (piece.named_by(exe.image.read(piece.address, piece.size)) or {}).items():
            if key in ours and exe.image.read(address, ours[key].size) != ours[key].code:
                continue
            if key.startswith(IMPORT) and exe.imports.get(address, "").encode() != import_name(key):
                continue
            seen[key][address] += 1
    for key, found in seen.items():
        # the linker keeps one copy of a literal: the few that read an equal value elsewhere have a variable there
        (address, most), *others = found.most_common(2)
        for address in [address] if not others or others[0][1] < most else ():
            if key in ours or key.startswith(IMPORT):
                out.append(symbols.row_of(address, key, 0, ""))
            elif (function := exe.thunk(address)) != address and function in known.at.get(key, ()):
                out.append(symbols.row_of(address, f"{THUNK}{address - reloccheck.ILT_LO}({key})", 5, ""))
    return out


def write():
    import manifest
    tus, exe = symbols.objects(), Original()
    every = symbols.load(progress.SYMBOL_FILE, units=True)
    before = {(r["address"], r["symbol"]): r for r in every
              if r["address"] is not None and is_published(r["symbol"]) and not library_of(r)}
    inlined = [r for r in every if r["address"] is None]
    rows = [r for r in every if r["address"] is not None and (r["address"], r["symbol"]) not in before]
    data, written = list(variables(tus, rows)), list(functions(tus))
    ours = constants(tus)
    library = {(item.row["address"], item.row["symbol"]): item.row for item in libraries.items()}
    found = [r for r in published(rows, [*written, *data], exe, ours) if (r["address"], r["symbol"]) not in library]
    rows += found
    for r in found:
        size = ours[r["symbol"]].size if r["symbol"] in ours else 4 if r["symbol"].startswith(IMPORT) else 5
        r.update(size=size, ctype=before.get((r["address"], r["symbol"]), r)["ctype"])
    beside = libraries.named() - {r["symbol"] for r in found} if library else ()  # what only the libraries use
    slots = {r["address"] for r in found}  # an import may be used by its thunk alone, and have a number instead of a name
    exe.pe.parse_data_directories()
    named = {slot.address: slot.name and reloccheck.undecorated(slot.name.decode())
             for dll in exe.pe.DIRECTORY_ENTRY_IMPORT for slot in dll.imports}
    jumps = set()
    for r in rows:  # the jump of an import library: annotated/libraries.py compares it by the row of its slot
        if r["size"] == 6 and not library_of(r) and (code := exe.image.read(r["address"], 6))[:2] == b"\xff\x25":
            slot, name = int.from_bytes(code[2:], "little"), IMPORT + r["symbol"]
            if slot in named and (slot, name) not in before and slot not in slots and named[slot] in (None, import_name(name).decode()):
                before[slot, name] = symbols.row_of(slot, name, 4, "")
                jumps.add((r["address"], 6))
    kept = [r for r in before.values() if r["symbol"] in beside or r["symbol"].startswith(IMPORT) and r["address"] not in slots
            and named.get(r["address"], "") in (None, import_name(r["symbol"]).decode())]
    # a file without /GF has the literals of its dropped calls too, which nothing refers to: their rows were written by hand
    placed = {r["symbol"] for r in found}
    for r in before.values():
        if (unit := ours.get(r["symbol"])) and UNPOOLED in r["symbol"] and r["symbol"] not in placed \
                and exe.image.read(r["address"], unit.size) == unit.code:
            kept.append({**r, "size": unit.size})
    rows += kept
    found += kept
    extents = {(address, size) for address, sizes in exe.man.items() for size in sizes} | {(p.address, p.size) for p in [*written, *data]}
    extents |= {(item.address, len(item.data)) for item in made.items() if item.data is not None}
    extents |= jumps | {(r["address"], r["size"]) for r in [*found, *library.values()] if r["size"] and not r["symbol"].startswith(IMPORT)}
    imports = {(r["address"], 4): import_name(r["symbol"]) for r in found if r["symbol"].startswith(IMPORT)}
    try:
        recorded.record(manifest.HASHES, exe.image, extents, imports)
    except ValueError as error:
        sys.exit(f"retail: {error}")
    symbols.write(progress.SYMBOL_FILE, sorted(rows, key=lambda r: (r["address"], r["symbol"])) + inlined)
    print(f"retail: {len(extents) + len(imports)} hashes -> {manifest.HASHES.relative_to(match.ROOT)}")


def altered(base):
    import manifest
    from annotated import results
    before, now = recorded.load(base), recorded.load(manifest.HASHES)
    found = recorded.altered(before, now)
    for address, size in found[:20]:
        print(f"  altered hash {address:#010x} ({size} B)")
    if found:
        sys.exit(f"retail: {len(found)} hashes of the original changed; its bytes never do")
    lost = {address for address, _ in before} - {address for address, _ in now}
    if lost := lost & {int(row["address"], 16) for row in results.rows()}:
        sys.exit(f"retail: {len(lost)} functions have no hash any more, such as {min(lost):#010x}; run tools/decomp-tools/decomp.py retail again")
    print("retail: no hash was altered")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", metavar="OLD")
    args = parser.parse_args(argv)
    altered(args.base) if args.base else write()
    return 0


if __name__ == "__main__":
    sys.exit(main())
