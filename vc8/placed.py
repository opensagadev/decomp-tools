"""A compiled function or variable as it would be at its address in the original (annotated/retail.py)."""
from collections import defaultdict
import contextlib
from functools import cached_property
import struct

from . import coff

THUNK = "@ILT+"  # `@ILT+N(NAME)`: the incremental-link thunk through which the original calls a function
CONSTANT = ("??_C@", "__real@")  # a string literal, a float constant
UNPOOLED = "$SG"  # a string literal without /GF: each file has its own copies (coff.literal_names)
IMPORT = "__imp_"
EXCEPTION_LIST = "__except_list"  # the offset 0 of `fs:[0]`, for which Visual C++ 2003 writes a relocation
LITERAL = (*CONSTANT, IMPORT)
PUBLISHED = (THUNK, *LITERAL)  # the rows of a symbol file that annotated/retail.py writes


def is_constant(name):
    """Whether a name of an object or of the symbol file is that of a string literal or a float constant."""
    return name.startswith((*CONSTANT, UNPOOLED)) or f":{UNPOOLED}" in name


def is_published(name):
    """Whether annotated/retail.py writes the row of the name."""
    return name.startswith(PUBLISHED) or is_constant(name)


def locators(rows):
    """{address: name} of the pointers to type information that lie in front of the vtables: they are in the vtable's section
    and have no symbol. A vtable has one if its class has a `??_R4`."""
    names = {row["symbol"] for row in rows}
    return {row["address"] - 4: other for row in rows
            if row["symbol"].startswith("??_7") and (other := "??_R4" + row["symbol"][4:]) in names}


def thunk(address, target):
    """The bytes of an incremental-link thunk at the address: a jump to the target."""
    return b"\xe9" + struct.pack("<I", (target - address - 5) & 0xffffffff)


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
        out += [{"address": address, "symbol": f"{number}({name})", "size": 5, "ctype": "", "unit": ""} for name in names[target] & used - have
                if target in fresh or name not in before]
    return out


def key_of(unit, symbol):
    """The name of a symbol in the symbol file. A float constant is the same in every unit."""
    name = coff.steady(symbol.name)
    return f"{unit}:{name}" if symbol.storage_class == coff.STATIC and not name.startswith(LITERAL) else name


class Addresses:
    """What the symbol file says a name of our objects is in the original."""

    def __init__(self, rows):
        self.at, self.thunks = defaultdict(set), {}
        ours = {row["symbol"] for row in rows if is_constant(row["symbol"]) and not row.get("unit")}
        for row in rows:
            if row.get("unit") and row["symbol"] in ours:
                continue  # a library's own copy of a literal that src/ has too
            if row["symbol"].startswith(THUNK):
                self.thunks[row["symbol"].partition("(")[2][:-1]] = row["address"]
            else:
                self.at[row["symbol"]].add(row["address"])

    def find(self, unit, symbol):
        """The address that `unit` means by the symbol. LookupError if the file doesn't tell."""
        if symbol.name == EXCEPTION_LIST:
            return 0
        key = key_of(unit, symbol)
        if key in self.thunks:
            return self.thunks[key]
        found = self.at.get(key, ())
        if not found and key.startswith("??_E"):  # the compiler's other name for it, where nothing deletes an array
            found = self.at.get("??_G" + key[4:], ())
        if len(found) != 1:
            raise LookupError(f"{'no address' if not found else 'several addresses'} for {key} in the symbol file")
        return next(iter(found))


class Piece:
    """A function or variable of an object, at its address in the original. tu.secs has the object's sections."""

    def __init__(self, tu, unit, symbol, address, size):
        self.tu, self.unit, self.symbol, self.address, self.size = tu, unit, symbol, address, size

    @cached_property
    def section(self):
        return self.tu.secs[self.symbol.section_idx - 1] if self.symbol.section_idx > 0 else None

    @cached_property
    def code(self):
        if not self.section:
            return bytes(self.size)
        return self.section.content[self.symbol.value:self.symbol.value + self.size]

    @cached_property
    def relocations(self):
        """[(offset, symbol, whether it is relative, the number that is added)]"""
        out = []
        for r in self.section.relocations if self.section else ():
            at = r.address - self.symbol.value
            if 0 <= at <= self.size - 4 and r.type in (coff.DIR32, coff.REL32):
                out.append((at, r.symbol, r.type == coff.REL32, struct.unpack_from("<i", self.code, at)[0]))
        return out

    def filled(self, find):
        """Our bytes as they are at the address; find(unit, symbol) gives the address of another one."""
        out = bytearray(self.code)
        for at, symbol, relative, addend in self.relocations:
            if symbol.section_idx > 0 and symbol.section_idx == self.symbol.section_idx:
                target = self.address + symbol.value - self.symbol.value
                # the original can have more room between two variables of a file, and an incremental link lets a function
                # that has a thunk call itself through it
                if self.symbol.type != coff.FUNCTION or relative and symbol.name == self.symbol.name:
                    with contextlib.suppress(LookupError):
                        target = find(self.unit, symbol)
            else:
                target = self.elsewhere(find, symbol)
            struct.pack_into("<I", out, at, (target + addend - (self.address + at + 4 if relative else 0)) & 0xffffffff)
        return bytes(out)

    def elsewhere(self, find, symbol):
        """The address of a symbol of another section: its own, or for a label in a function (the code of a `catch`) that
        of the function and the way to it."""
        try:
            return find(self.unit, symbol)
        except LookupError:
            for s in self.tu.obj.symbols if symbol.section_idx > 0 else ():
                if s.section_idx == symbol.section_idx and s.type == coff.FUNCTION and s.name != symbol.name:
                    with contextlib.suppress(LookupError):
                        return find(self.unit, s) + symbol.value - s.value
            raise

    def named_by(self, theirs):
        """{key: address} of what the original has where this refers to something else, if the rest is the same."""
        found, ours = {}, bytearray(self.code)
        for at, symbol, relative, addend in self.relocations:
            ours[at:at + 4] = theirs[at:at + 4]
            if symbol.section_idx <= 0 or symbol.section_idx != self.symbol.section_idx:
                there = struct.unpack_from("<I", theirs, at)[0] + (self.address + at + 4 if relative else 0)
                found[key_of(self.unit, symbol)] = (there - addend) & 0xffffffff
        return found if ours == theirs else None
