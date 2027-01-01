"""The library functions and variables of a game with a symbol file, compared like those of src/, without the original.

A row whose unit is `ARCHIVE:OBJECT`, such as `libcmt.lib:freea.obj`, is defined by that object of a static library
(mapped/symbols.py). The library comes with the toolchain, so its bytes are at hand: with every address filled in from the
symbol file they have to hash to the original's, as retail-hashes.csv has them. The jumps of the import libraries count too.
"""
from functools import lru_cache
import struct
from typing import NamedTuple

from annotated import symbols
from compare import recorded
from compare.archive import prepare_member
from compare.binary import COFF, BinaryError, ObjectAnalysis, PreparedBindings, compared_data, relocate_function
from mapped.symbols import bindings_for, library_of
from vc8 import project
from vc8.placed import IMPORT, is_constant, locators

HANDLERS = "___safe_se_handler_table"


class Item(NamedTuple):
    row: dict           # of the symbol file
    unit: str           # ARCHIVE:OBJECT
    function: bool
    data: bytes         # as the library has it with the addresses filled in; b"" when that can't be done
    problem: str        # why it can't, else None


@lru_cache(maxsize=1)
def members():
    """{(archive, index): (the object, names of its rows)} of the library objects that the symbol file names."""
    import decomp  # noqa: F401  (tells the shared tools which game this is)
    out = {}
    for entry in project.game.library_entries():
        archive, index = entry["archive"], entry["index"]
        obj = prepare_member(COFF(project.game.library_member_path(archive, index)), archive, index)
        out[archive, index] = ObjectAnalysis(obj), entry["symbols"]
    return out


def items():
    """[Item] of each library row with a size."""
    rows = symbols.in_use().rows
    at = {row["symbol"]: row for row in rows if library_of(row)}
    bindings = library_bindings(rows)
    prepared, out, pointers = PreparedBindings(bindings), [], locators(rows)
    for obj, names in members().values():
        # its own copy of a literal, which src/ can have too, at another address
        own = {name: at[name]["address"] for name in names if name not in bindings and is_constant(name)}
        inside = labels(obj, bindings) | own
        known = PreparedBindings(bindings | inside) if inside else prepared
        kinds = {s["name"]: bool(s["type"] & 0x20) for s in obj.defined_symbols()}
        for name in names:
            row, function, data, problem = at[name], kinds.get(name, False), b"", None
            if not row["size"]:
                continue
            try:
                if name not in kinds:
                    raise BinaryError("its object in the library does not define it")
                data = (relocate_function(obj, name, row["address"], known) if function
                        else compared_data(obj, name, row["address"], row["size"], known))[0]
                if len(data) != row["size"]:
                    problem = f"{len(data)} B in the library, the symbol file says {row['size']}"
            except (BinaryError, ValueError) as error:
                problem = str(error)
            out.append(Item(row, row["unit"], function, data, problem))
            if row["address"] - 4 in pointers:
                there = pointers[row["address"] - 4]
                front = {"address": row["address"] - 4, "symbol": there, "size": 4, "unit": row["unit"]}
                out.append(Item(front, row["unit"], False, struct.pack("<I", bindings.get(there, 0)), None))
    for row in rows:  # what an import library has for a call without __declspec(dllimport): jmp [slot]
        slot = bindings.get(IMPORT + row["symbol"])
        if slot and row["size"] == 6 and not library_of(row):
            out.append(Item(row, "import library", True, b"\xff\x25" + struct.pack("<I", slot), None))
    return sorted(out, key=lambda item: item.row["address"])


def library_bindings(rows):
    """{name: address} that a library's code can refer to."""
    bindings = bindings_for(rows)
    for name in [name for name in bindings if name.startswith("??_G")]:  # the compiler has two names for a deleting destructor
        bindings.setdefault("??_E" + name[4:], bindings[name])
    if handlers := next((row["size"] for row in rows if row["symbol"] == HANDLERS), None):
        bindings.setdefault(HANDLERS[:-5] + "count", handlers // 4)  # the linker's: a number, not an address
    return bindings


def labels(obj, bindings):
    """{name: address} of the names without a row in the code of the object, by a function of the same section that has one."""
    placed = {s["section"]: bindings[s["name"]] - s["value"] for s in obj.symbols
              if s["section"] > 0 and s["type"] & 0x20 and s["name"] in bindings}
    return {s["name"]: placed[s["section"]] + s["value"] for s in obj.symbols
            if s["section"] in placed and s["name"] not in bindings and not s["name"].startswith((".", "$L"))}


def why_not(item, hashes):
    """None if the library has the original's bytes, else why not. hashes: compare/recorded.py's"""
    if item.problem:
        return item.problem
    wanted = hashes.get((item.row["address"], item.row["size"]))
    if not wanted:
        return "the original's has no hash (tools/decomp-tools/decomp.py retail)"
    return None if recorded.digest(item.data) == wanted else "not the original's bytes, or an address in them is another one"


def named():
    """The names that the library objects in use define or refer to: their literals and imports have rows too."""
    return {s["name"] for obj, _ in members().values() for s in obj.symbols}
