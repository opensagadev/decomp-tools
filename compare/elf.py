"""Which functions of an i386 ELF library are byte for byte the original's.

    from compare import elf
    objects = [o for path in linked for o in elf.objects(path)]     # object files and libraries in link order
    rows = elf.compare(elf.Elf(original), objects)

    python3 compare/elf.py ORIGINAL LINKED ...      # lists the functions whose code is right but that use the wrong thing

A function is taken from its object file, before linking. Where the object leaves an address open (a relocation), the
original's bytes say which address stands there, and that has to be the place the object asks for: the function or
variable of that name, or for a string, a constant or a switch table without a name, the same content. All other bytes
have to be equal. So where the linker put the rest of the library does not matter, and a call or an access to the wrong
thing is a difference.

    rows = elf.compare_data(elf.Elf(original), objects)             # the same for the variables that have bytes in the file
    program = elf.program(elf.Elf(original))                        # what compare/share.py counts
"""
from bisect import bisect_right
from collections import defaultdict
from functools import cached_property
from pathlib import Path
import re
import struct
import sys
from typing import NamedTuple

from compare import share

R_32, R_PC32, R_GOT32, R_PLT32, R_GLOB_DAT, R_RELATIVE, R_GOTOFF, R_GOTPC = 1, 2, 3, 4, 6, 8, 9, 10
SHN_UNDEF, SHN_COMMON = 0, 0xfff2
CODE, DATA = (".text",), (".rodata", ".data", ".data.rel.ro.local", ".data.rel.ro")
OBJECT, FUNC, SECTION = 1, 2, 3
MERGE, STRINGS, EXEC = 0x10, 0x20, 4
NOBITS, REL = 8, 9


class Section(NamedTuple):
    name: str
    type: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    entry: int


class Symbol(NamedTuple):
    name: str
    value: int
    size: int
    type: int
    local: bool
    section: int


class Relocation(NamedTuple):
    offset: int
    type: int
    symbol: Symbol


class Elf:
    def __init__(self, path, data=None):
        self.path, self.data = Path(path), Path(path).read_bytes() if data is None else data
        if self.data[:6] != b"\x7fELF\x01\x01" or struct.unpack_from("<H", self.data, 18)[0] != 3:
            raise ValueError(f"{path}: not an i386 ELF file")
        start, = struct.unpack_from("<I", self.data, 32)
        size, count, names = struct.unpack_from("<HHH", self.data, 46)
        raw = [struct.unpack_from("<10I", self.data, start + i * size) for i in range(count)]
        self.sections = [Section(self.text(raw[names][4] + r[0]), r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[9])
                         for r in raw]

    def text(self, offset):
        return self.data[offset:self.data.index(b"\0", offset)].decode("utf-8", "replace")

    def named(self, name):
        return next((s for s in self.sections if s.name == name), None)

    def table(self, section):
        strings = self.sections[section.link].offset
        for at in range(section.offset, section.offset + section.size, 16):
            name, value, size, info, _, index = struct.unpack_from("<IIIBBH", self.data, at)
            yield Symbol(self.text(strings + name), value, size, info & 15, info >> 4 == 0, index)

    @cached_property
    def symbols(self):
        section = self.named(".symtab")
        return list(self.table(section)) if section else []

    @cached_property
    def relocations(self):
        """{section index: {offset: Relocation}}"""
        result = defaultdict(dict)
        for section in self.sections:
            if section.type == REL and section.info:
                symbols = self.symbols if self.sections[section.link].name == ".symtab" else self.dynamic
                for offset, info in struct.iter_unpack("<II", self.content(section)):
                    result[section.info][offset] = Relocation(offset, info & 0xff, symbols[info >> 8])
        return result

    @cached_property
    def dynamic(self):
        return list(self.table(self.named(".dynsym")))

    def content(self, section):
        return b"" if section.type == NOBITS else self.data[section.offset:section.offset + section.size]

    @cached_property
    def loaded(self):
        return sorted((s.address, s) for s in self.sections if s.flags & 2)

    def read(self, address, size):
        """`size` bytes at an address of a linked file, or None where the file has none."""
        i = bisect_right(self.loaded, address, key=lambda pair: pair[0]) - 1
        if i < 0:
            return None
        start, section = self.loaded[i]
        if section.type == NOBITS or address + size > start + section.size:
            return None
        at = section.offset + address - start
        return self.data[at:at + size]

    def word(self, address):
        data = self.read(address, 4)
        return None if data is None else struct.unpack("<I", data)[0]


def objects(path):
    """The object files of a static library, or the one object file."""
    data = Path(path).read_bytes()
    if data[:8] != b"!<arch>\n":
        return [Elf(path, data)]
    result, at, names = [], 8, b""
    while at + 60 <= len(data):
        name, size = data[at:at + 16].rstrip().decode(), int(data[at + 48:at + 58])
        content = data[at + 60:at + 60 + size]
        at += 60 + size + size % 2
        if name == "//":
            names = content
        elif name not in ("/", "/SYM64/"):
            if name[0] == "/":
                name = names[int(name[1:]):].split(b"/\n", 1)[0].decode()
            result.append(Elf(Path(path) / name.rstrip("/"), content))
    return result


def plain(name):
    """The name without the numbers GCC gives to clones and function statics, as they count per file, and without the
    mark of a static variable that only C++ makes (_ZL4mask)."""
    static = re.fullmatch(r"_ZL(\d+)(\w+)((?:\.\d+)*)", name)
    if static and int(static[1]) == len(static[2]):
        name = static[2] + static[3]
    return re.sub(r"(?<=[.])\d+", "#", name)


def anonymous(symbol):
    """Whether the symbol is only a place in a section, without a name in the source."""
    return symbol.type == SECTION or symbol.name.startswith(".L")


class Difference(NamedTuple):
    """`kind` as compare() lists them; for a right instruction with the wrong thing also what each side uses."""
    kind: str
    original: str = ""
    ours: str = ""

    def __str__(self):
        return f"{self.kind}: original {self.original}, ours {self.ours}" if self.original or self.ours else self.kind


def shown(data):
    """What is in `data`: its string when it starts with one, or else its bytes."""
    if not data:
        return "nothing"
    string = re.match(rb"([\t\n\r -~]*)\0", data)
    return repr(string[1].decode()) if string and (string[1] or len(data) == 1) else data[:16].hex(" ")


def shifted(name, offset):
    return f"{name}{offset:+}" if offset else name


class Original:
    """The linked original: what stands at an address."""

    def __init__(self, elf):
        self.elf = elf
        self.got = elf.named(".got.plt").address
        self.names = defaultdict(set)
        self.places = defaultdict(set)
        for s in elf.symbols:
            if s.name and s.section and s.type != SECTION:
                self.names[s.value].add(plain(s.name))
                self.places[plain(s.name)].add(s.value)
        self.slots, self.dynamic = {}, {}  # dynamic: the words that the loader fills in with the address of a name
        for offset, info in self.entries(".rel.dyn"):
            if info & 0xff == R_32:
                self.dynamic[offset] = plain(elf.dynamic[info >> 8].name)
            if info & 0xff == R_GLOB_DAT:
                self.slots[offset] = {plain(elf.dynamic[info >> 8].name)}
            elif info & 0xff == R_RELATIVE:
                self.slots[offset] = elf.word(offset)
        for i, (_, info) in enumerate(self.entries(".rel.plt")):
            self.names[elf.named(".plt").address + 16 * (i + 1)].add(plain(elf.dynamic[info >> 8].name))

        self.known = sorted((s.value, s.size, s.name) for s in elf.symbols
                            if s.name and s.section and not anonymous(s) and s.type in (0, OBJECT, FUNC))

    def at(self, address, size=None):
        """What to call the thing at `address`; a constant without a name has `size` bytes, or is a string (None)."""
        i = bisect_right(self.known, (address, 1 << 32, ""))
        covering = [k for k in self.known[max(i - 64, 0):i] if address < k[0] + max(k[1], 1)]
        if covering:
            value, _, name = max(covering, key=lambda k: (k[0], -k[1]))
            return shifted(name, address - value)
        if address in self.names:  # a call through the PLT
            return " or ".join(sorted(self.names[address]))
        data = self.elf.read(address, size) if size else b""
        while not size and data[-1:] != b"\0" and (more := self.elf.read(address + len(data), 1)):
            data += more
        return shown(data)

    def entries(self, name):
        section = self.elf.named(name)
        return struct.iter_unpack("<II", self.elf.content(section)) if section else ()

    def slot(self, address):
        """The names of what a GOT slot points to."""
        value = self.slots.get(address, set())
        return value if isinstance(value, set) else self.names.get(value, set())


class Jump(NamedTuple):
    offset: int
    names: set


class Function(NamedTuple):
    object: Elf
    symbol: Symbol


class Comparison:
    """The functions of the object files against those of the original."""

    def __init__(self, original, objects):
        self.original, self.elf = Original(original), original
        self.objects = objects
        self.functions, self.variables = defaultdict(list), defaultdict(list)
        self.proven = set()  # (address, end) of the strings, constants and tables without a name that are the original's
        self.labels, self.starts = {}, {}
        for obj in objects:
            labels = defaultdict(list)
            for s in obj.symbols:
                if s.section in (SHN_UNDEF, SHN_COMMON) or s.section >= len(obj.sections) or s.type == SECTION:
                    continue
                if s.type in (FUNC, OBJECT) and s.size:
                    known = (self.functions if s.type == FUNC else self.variables)[plain(s.name)]
                    if s.local or not any(not f.symbol.local for f in known):  # the linker keeps the first global one
                        known.append(Function(obj, s))
                if not s.name.startswith(".L"):
                    labels[s.section].append((s.value, s.size, plain(s.name)))
            self.labels[obj] = {k: sorted(v) for k, v in labels.items()}
            self.starts[obj] = {k: defaultdict(set) for k in labels}
            for index, found in labels.items():
                for value, _, name in found:
                    self.starts[obj][index][value].add(name)
        self.references = {}
        for obj in objects:
            found = defaultdict(set)
            for index, relocations in obj.relocations.items():
                data = obj.content(obj.sections[index])
                for r in relocations.values():
                    if r.symbol.section and r.symbol.section < len(obj.sections) and (
                            r.symbol.type == SECTION or r.symbol.name.startswith(".L")):
                        found[r.symbol.section].add(r.symbol.value + struct.unpack_from("<i", data, r.offset)[0])
            self.references[obj] = {k: sorted(v) for k, v in found.items()}

    def difference(self, target, function):
        """Why the function is not the original's `target` symbol, or None when it is."""
        obj, ours = function
        if ours.size != target.size:
            return Difference("size")
        section = obj.sections[ours.section]
        code = obj.data[section.offset + ours.value:section.offset + ours.value + ours.size]
        original = self.elf.read(target.value, target.size)
        relocations = obj.relocations.get(ours.section, {})
        at = 0
        fields = {o - ours.value: relocations[o] for o in relocations if ours.value <= o < ours.value + ours.size}
        fields |= self.jumps(function, code, fields)
        for place in sorted(fields):
            if place < at:
                return Difference("overlap")
            if code[at:place] != original[at:place]:
                return Difference("code")
            at = place + 4
            reason = self.field(fields[place], code, original, place, target.value, function)
            if reason:
                return reason
        return None if code[at:] == original[at:] else Difference("code")

    def jumps(self, function, code, relocations):
        """The calls and jumps to another function of the same section. The assembler fills them in itself, so they
        have no relocation, but the distance depends on the order of the functions."""
        obj, ours = function
        labels, result = self.starts[obj].get(ours.section, {}), {}
        for match in re.finditer(rb"(?=[\xe8\xe9]|\x0f[\x80-\x8f])", code):
            place = match.start() + (2 if code[match.start()] == 0x0f else 1)
            if place + 4 > len(code) or any(place - 4 < o < place + 4 for o in relocations):
                continue
            target = ours.value + place + 4 + struct.unpack_from("<i", code, place)[0]
            if target in labels and not ours.value <= target < ours.value + ours.size:
                result[place] = Jump(place, labels[target])
        return result

    def field(self, r, code, original, place, start, function):
        value, = struct.unpack_from("<I", original, place)
        if isinstance(r, Jump):
            address = (start + place + 4 + value) & 0xffffffff
            if r.names & self.original.names.get(address, set()):
                return None
            return Difference("call", self.original.at(address), " or ".join(sorted(r.names)))
        addend, = struct.unpack_from("<i", code, place)
        got = self.original.got
        if r.type == R_GOTPC:
            return None if value == (got + addend - start - place) & 0xffffffff else Difference("got")
        if r.type == R_GOT32:
            slot = (value - addend + got) & 0xffffffff
            names = self.original.slot(slot)
            return None if plain(r.symbol.name) in names else \
                Difference("slot", " or ".join(sorted(names)) or f"{slot:#x}", r.symbol.name)
        base = {R_PC32: start + place, R_PLT32: start + place, R_GOTOFF: got, R_32: 0}.get(r.type)
        if base is None:
            return Difference(f"relocation {r.type}")
        address = (value + base - addend) & 0xffffffff
        if r.type in (R_PC32, R_PLT32) and not anonymous(r.symbol):
            # The -4 in such a field is only the distance to the next instruction.
            return None if plain(r.symbol.name) in self.original.names.get(address, ()) else \
                Difference("symbol", self.original.at(address), r.symbol.name)
        return self.points(r.symbol, addend, address, function, start)

    def points(self, symbol, addend, address, function, start):
        """The object asks for symbol + addend, the original has address + addend."""
        obj = function.object
        if not anonymous(symbol):
            return None if plain(symbol.name) in self.original.names.get(address, ()) else \
                Difference("symbol", self.original.at((address + addend) & 0xffffffff), shifted(symbol.name, addend))
        offset, address = symbol.value + addend, (address + addend) & 0xffffffff
        labels = self.labels[obj].get(symbol.section, ())
        i = bisect_right(labels, offset, key=lambda label: label[0])
        covering = [l for l in labels[max(i - 8, 0):i] if l[0] <= offset < l[0] + max(l[1], 1)]
        nearby = covering or list(labels[max(i - 1, 0):i + 1])
        for value, _, name in nearby:
            if (address - offset + value) & 0xffffffff in self.original.places.get(name, ()):
                return None
        if covering:
            value, _, name = max(covering)
            return Difference("variable", self.original.at(address), shifted(name, offset - value))
        return self.same_content(obj, symbol.section, offset, address, function, start)

    def same_content(self, obj, index, offset, address, function, start):
        section = obj.sections[index]
        if section.type == NOBITS or not 0 <= offset < section.size:
            return Difference("place", self.original.at(address), f"{section.name}{offset:+}")
        data = obj.content(section)
        if section.flags & STRINGS:
            end = data.index(b"\0", offset) + 1
        elif section.flags & MERGE:
            end = offset + section.entry
        else:
            # Up to the next place that something refers to or that has a name.
            named = [label[0] for label in self.labels[obj].get(index, ())]
            end = min((known[i] for known in (self.references[obj].get(index, []), named)
                       if (i := bisect_right(known, offset)) < len(known)), default=section.size)
        original = self.elf.read(address, end - offset)
        different = Difference("content", self.original.at(address, None if section.flags & STRINGS else end - offset),
                               shown(data[offset:end]))
        relocations = obj.relocations.get(index, {})
        at = offset
        while at < end:
            r = relocations.get(at)
            if r is None:
                # Zeros after the last item only fill up to the next one.
                if original is None or data[at] != original[at - offset]:
                    if any(data[at:end]) or original is None:
                        return different
                    self.proven.add((address, address + at - offset))
                    return None
                at += 1
                continue
            addend, = struct.unpack_from("<i", data, at)
            if original is None:
                return different
            value, = struct.unpack_from("<I", original, at - offset)
            base = {R_GOTOFF: self.original.got, R_32: 0}.get(r.type)
            if base is None:
                return different
            ours = function.symbol
            into = r.symbol.value + addend - ours.value
            if r.symbol.section == ours.section and anonymous(r.symbol) and 0 <= into < ours.size:
                goes = (value + base - start) & 0xffffffff
                if goes != into:  # a switch table
                    return Difference("table", f"code at {goes:#x}", f"code at {into:#x}")
            else:
                reason = self.points(r.symbol, addend, (value + base - addend) & 0xffffffff, function, start)
                if reason:
                    return reason
            at += 4
        self.proven.add((address, address + end - offset))
        return None

    def value(self, target, variable):
        """(why the variable is not the original's `target` symbol, or None when it is; how many of its bytes are equal). A
        pointer counts as equal when it goes to the same thing."""
        obj, ours = variable
        section = obj.sections[ours.section]
        size = min(ours.size, target.size)
        data = bytes(size) if section.type == NOBITS else obj.content(section)[ours.value:ours.value + size]
        original, relocations = self.elf.read(target.value, target.size), obj.relocations.get(ours.section, {})
        reason, same, at = None if ours.size == target.size else Difference("size"), 0, 0
        while at < size:
            r = relocations.get(ours.value + at)
            if r is None or at + 4 > size:
                wrong, step = None if data[at] == original[at] else Difference("content", shown(original), shown(data)), 1
            else:
                wrong, step = self.pointer(r, data, original, at, target.value, variable), 4
            reason, same, at = reason or wrong, same + (0 if wrong else step), at + step
        return reason, same

    def pointer(self, r, data, original, at, start, variable):
        """Why the pointer at `at` of a variable goes to something else than the original's, or None."""
        (addend,), (value,) = struct.unpack_from("<i", data, at), struct.unpack_from("<I", original, at)
        if name := self.original.dynamic.get(start + at):
            return None if not anonymous(r.symbol) and plain(r.symbol.name) == name and value == addend & 0xffffffff else \
                Difference("symbol", shifted(name, value), shifted(r.symbol.name, addend))
        base = {R_GOTOFF: self.original.got, R_32: 0}.get(r.type)
        if base is None:
            return Difference(f"relocation {r.type}")
        return self.points(r.symbol, addend, (value + base - addend) & 0xffffffff, variable, start)


def compare(original, objects):
    """[(the original's function symbol, None when exact, else its Difference)]

    The kinds: "size" or "code" is the code itself. "call", "symbol", "slot", "variable", "content", "table" and
    "place" are a right instruction that uses the wrong thing. "missing": the objects have no such function. "taken":
    a static function of the same name in another file is the exact one.
    """
    comparison = Comparison(original, objects)
    return paired(original, FUNC, CODE, comparison.functions, comparison.difference)


def compare_data(original, objects):
    """([(the original's variable symbol, None when exact, else its Difference, percent of equal bytes)], [(address, size) of
    the strings, constants and tables without a name that the objects have too])"""
    comparison, same = Comparison(original, objects), {}

    def difference(target, variable):
        reason, equal = comparison.value(target, variable)
        same[target] = max(same.get(target, 0), 100 * equal / target.size)
        return reason
    rows = [(symbol, reason, 100.0 if reason is None else min(same.get(symbol, 0.0), 99.99))
            for symbol, reason in paired(original, OBJECT, DATA, comparison.variables, difference)]
    paired(original, FUNC, CODE, comparison.functions, comparison.difference)  # finds what the functions use
    return rows, literals(comparison)


def literals(comparison):
    """The pieces of .rodata without a name that are the original's: what a function or variable uses, and every other string
    or constant whose content one of the objects has."""
    original, strings, constants = comparison.elf, set(), defaultdict(set)
    for obj in comparison.objects:
        for section in obj.sections:
            if section.flags & MERGE and not section.flags & EXEC:
                data = obj.content(section)
                if section.flags & STRINGS:
                    strings.update(text + b"\0" for text in data.split(b"\0") if text)
                elif section.entry:
                    constants[section.entry].update(data[i:i + section.entry] for i in range(0, len(data), section.entry))
    pool = original.named(".rodata")
    index, low = original.sections.index(pool), pool.address
    known = [(s.value, s.value + s.size) for s in original.symbols if s.section == index and s.type == OBJECT and s.size]
    found = [(a, b) for a, b in comparison.proven if low <= a < b <= low + pool.size]
    for start, end in share.without([(low, low + pool.size)], [*known, *found]):
        data, at = original.read(start, end - start), 0
        while at < len(data):
            stop = data.find(b"\0", at) + 1
            size = stop - at if data[at] and stop and data[at:stop] in strings else next(
                (n for n in sorted(constants, reverse=True) if (start + at) % n == 0 and data[at:at + n] in constants[n]
                 and any(data[at:at + n])), 0)
            if size:
                found.append((start + at, start + at + size))
            at += size or 1
    return [(a, b - a) for a, b in share.without(share.merged(found), known)]


def program(original):
    """compare/share.py's description of the original. What the linker makes is not in it: the symbol tables, the global offset
    table, the unwind table that it merges, and the lists of functions to run at the start and the end."""
    ranges = {kind: [[f"{edge:#010x}" for edge in (s.address, s.address + s.size)] for s in map(original.named, names) if s]
              for kind, names in (("code", CODE), ("data", DATA))}
    return ranges | {"linker": []}


def paired(original, kind, sections, candidates, difference):
    """compare() for one kind of symbol. candidates: {plain name: [Function]} of ours; difference(symbol, Function)."""
    inside, groups, rows = [original.sections.index(s) for s in map(original.named, sections) if s], defaultdict(lambda: defaultdict(list)), {}
    # GCC makes many aliases: a constructor has two names at one address, and both get a row.
    for s in original.symbols:
        if s.type == kind and s.section in inside and s.size:
            groups[plain(s.name)][s.value].append(s)
    for name, places in groups.items():
        ours = candidates.get(name, [])
        reasons = {address: [difference(same[0], f) for f in ours] for address, same in places.items()}
        # Several files can have a static function of the same name: each of ours stands for one of the original's.
        taken = {}

        def assign(address, seen):
            for i, reason in enumerate(reasons[address]):
                if reason is None and i not in seen:
                    seen.add(i)
                    if i not in taken or assign(taken[i], seen):
                        taken[i] = address
                        return True
            return False

        for address, same in places.items():
            exact = assign(address, set())
            for s in same:
                rows[s] = None if exact else next(filter(None, reasons[address]), Difference("taken")) if ours else \
                    Difference("missing")
    return list(rows.items())


def main(argv):
    if len(argv) < 2 or argv[0].startswith("-"):
        raise SystemExit(__doc__)
    rows = compare(Elf(argv[0]), [o for path in argv[1:] for o in objects(path)])
    wrong = [(symbol, difference) for symbol, difference in rows if difference and difference.original]
    for symbol, difference in sorted(wrong):
        print(f"{symbol.value:#010x} {symbol.name}: {difference}")
    print(f"{sum(d is None for _, d in rows):,} of {len(rows):,} functions are exact; {len(wrong)} have the right "
          "code but use the wrong thing")


if __name__ == "__main__":
    main(sys.argv[1:])
