"""What a Mac build of the same engine says about a function that does not match.

    mac [--code] 0xADDRESS|NAME ...     its file, its calls, and where the two builds and ours differ; --code: its disassembly too
    mac                                 every function that does not match yet: where the Mac build sides with the original
    mac --with FILE ...                 the Mac program to read

GCC chooses other registers and another order, so only what both compilers take from the source is compared: how often a
function calls each function, uses each global and each float constant, and reads or writes each field. `>` marks what the
original and the Mac build have more or less often than ours: change the source there first. What only the Mac build has can be
a helper that VC8 inlined, or a later version of the source: the original decides.

The program is an i386 one that still has its symbols. It is yours to provide and is never committed: the first one in
build/reference/ or a folder of it is read. A function is found by its name, so it needs the original's name in our source.
"""
import bisect
import collections
import posixpath
import re
import struct
import sys

from capstone.x86 import X86_OP_MEM

import match
from . import identity
from vc8 import fingerprint, project
from vc8.diffclass import DISASSEMBLER

REFERENCE = match.ROOT / "build/reference"
MAGIC = struct.pack("<II", 0xfeedface, 7)   # a program for one processor, i386
SEGMENT, SYMTAB, DYSYMTAB = 1, 2, 11
CSTRINGS, FLOATS, DOUBLES, POINTERS, STUBS = 2, 3, 4, 6, 8     # the types of a section
STAB, KIND, DEFINED = 0xe0, 0x0e, 0x0e                                  # the bits of a symbol's type
SOURCE, FUNCTION = 0x64, 0x24                                           # debug symbols: a source file, a function of it
WIDEST_FIELD = 0x10000      # a larger offset from the register of position independent code is an address


def plain(symbol):
    """The name as the source has it, with its class and without its parameters: _NuVecAdd, __ZN5Class6MethodEv."""
    name = symbol.removeprefix("_")
    if not name.startswith("_Z"):
        return name.split("$")[0]
    rest, parts = re.sub(r"^_Z(N[VK]*)?", "", name), []
    while number := re.match(r"\d+", rest):
        start, length = number.end(), int(number[0])
        parts.append(rest[start:start + length])
        rest = rest[start + length:]
        if not name.startswith("_ZN"):
            break
    if name.startswith("_ZN") and parts and (special := re.match(r"[CD][0-3]", rest)):
        parts.append(("~" if special[0][0] == "D" else "") + parts[-1])
    return "::".join(parts) or name


class Program:
    """A Mac program: its sections, the name at each address, and the source file of each function."""

    def __init__(self, path):
        data = self.data = path.read_bytes()
        if data[:8] != MAGIC:
            raise ValueError(f"{path} is no i386 Mach-O program")
        self.sections, at, tables = [], 28, {}
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            command, size = struct.unpack_from("<II", data, at)
            if command == SEGMENT:
                for entry in range(struct.unpack_from("<I", data, at + 48)[0]):
                    section = at + 56 + entry * 68
                    address, length, offset, _, _, _, flags, first, step = struct.unpack_from("<9I", data, section + 32)
                    text = data[section:section + 7] == b"__text\0"
                    self.sections.append((address, length, offset, flags & 0xff, first, step, text))
            elif command in (SYMTAB, DYSYMTAB):
                tables[command] = struct.unpack_from("<18I" if command == DYSYMTAB else "<4I", data, at + 8)
            at += size
        symbols, count, strings, _ = tables[SYMTAB]
        self.names, self.files, starts, listed, folder, source = {}, {}, set(), [], "", ""
        for index in range(count):
            where, kind, section, _, value = struct.unpack_from("<IBBHI", data, symbols + 12 * index)
            name = data[strings + where:data.index(b"\0", strings + where)].decode("latin-1")
            listed.append(name)
            if kind == SOURCE:
                folder, source = (name, "") if name.endswith("/") else (folder, posixpath.normpath(posixpath.join(folder, name)))
            elif kind == FUNCTION and name:
                self.files[value] = source
            elif not kind & STAB and kind & KIND == DEFINED:
                self.names.setdefault(value, plain(name))
                if section == 1:
                    starts.add(value)
        self.starts = sorted(starts)
        self.functions = collections.defaultdict(list)
        for start in self.starts:
            self.functions[self.names[start]].append(start)
        for address, length, _, kind, first, step, _ in self.sections:  # what the linker fills in when the program starts
            if kind in (POINTERS, STUBS):
                step = step if kind == STUBS else 4
                for entry in range(length // step):
                    index = struct.unpack_from("<I", data, tables[DYSYMTAB][12] + 4 * (first + entry))[0]
                    if index < len(listed):
                        self.names.setdefault(address + entry * step, plain(listed[index]))

    def section(self, address):
        return next((s for s in self.sections if s[0] <= address < s[0] + s[1]), None)

    def read(self, address, size):
        section = self.section(address)
        if not section or not section[2]:
            return b""
        at = section[2] + address - section[0]
        return self.data[at:min(at + size, section[2] + section[1])]

    def code(self, start):
        after = bisect.bisect_right(self.starts, start)
        _, *rest = self.section(start)
        end = self.starts[after] if after < len(self.starts) else start + rest[0]
        return self.read(start, end - start).rstrip(b"\x90\0")

    def name(self, key):
        """name() of counted() for what features() found."""
        return self.names.get(key, hex(key)) if isinstance(key, int) else key[1]

    def features(self, start):
        """fingerprint.features() of the function; what it names is ("name", text) or ("const", bytes)."""
        code = self.code(start)
        base = None     # position independent code: `call` to the next instruction, which pops its own address
        for i in DISASSEMBLER.disasm(code, start):
            if i.mnemonic == "call" and i.op_str == hex(i.address + i.size):
                base = i.address + i.size
                break

        def refer(i, at, value, size):
            if value == base:
                return None
            if start <= value < start + len(code):
                return "local", value
            if base and value >= WIDEST_FIELD and any(op.type == X86_OP_MEM and op.mem.base for op in i.operands):
                value = value + base & 0xffffffff
            section = self.section(value)
            if not section:
                return None
            if section[3] == POINTERS and value not in self.names:     # to something of the program itself
                value, = struct.unpack("<I", self.read(value, 4))
                return "name", self.names.get(value, hex(value))
            if section[3] in (FLOATS, DOUBLES, CSTRINGS) or value not in self.names and size in (4, 8):
                return "const", self.read(value, size)
            return "name", self.names.get(value, hex(value)).lstrip("_")

        return fingerprint.features(code, start, refer)


def counted(features, name):
    """{(what, which): how often}. name(identity) is the text for what a call or an access names."""
    found = collections.Counter()
    for key, count in features["calls"].items():
        if isinstance(key, tuple) and key[0] == "indirect":
            found["calls", "a pointer"] += count
        else:
            found["calls", name(key[1] if isinstance(key, tuple) and key[0] == "through" else key)] += count
    for (key, size, *_), count in features["globals"].items():
        if isinstance(key, tuple) and key[0] == "const":
            if len(key[1]) == size and size in (4, 8):
                found["uses", f"{struct.unpack('<f' if size == 4 else '<d', key[1])[0]:.7g}"] += count
        elif not isinstance(key, int) or key >= WIDEST_FIELD:
            found["uses", name(key)] += count     # GCC often takes the address first, and then reads or writes through it
    for (offset, *_, access), count in ((k, n) for k, n in features["fields"].items() if k[0] != "lea"):
        found[access + "s", f"field {'-' if offset < 0 else '+'}0x{abs(offset):x}"] += count
    return found


def sides_with_original(mac, original, ours):
    return bool(mac) and original != ours and (mac - ours) * (original - ours) > 0


def rows(mac, original, ours):
    """[(marked, text)] of what differs; ours is None for a function that is not written."""
    out = []
    for key in sorted({*mac, *original, *(ours or ())}):
        counts = [side[key] for side in (mac, original, ours) if side is not None]
        if len(set(counts)) > 1:
            marked = ours is not None and sides_with_original(*counts)
            out.append((marked, f"{' '.join(key)}: " + ", ".join(
                f"{side} {n}" for side, n in zip(("Mac", "original", "ours"), counts))))
    return out


def program(path):
    if path:
        return Program(path)
    for found in sorted(p for p in (*REFERENCE.glob("*"), *REFERENCE.glob("*/*")) if p.is_file()):
        with found.open("rb") as file:
            if file.read(8) == MAGIC:
                return Program(found)
    sys.exit(f"no Mac program in {REFERENCE.relative_to(match.ROOT)}/; --with FILE names one")


def name_of(show):
    """name() of counted() for the original and ours: `int __cdecl Class::Method(int)` and `[_memset]` without what is around the name."""
    def name(key):
        text = re.sub(r" \(0x\w+\)$", "", show(key)).strip("[]")
        if prototype := re.search(r"([\w:~]+)\(", text):
            text = prototype[1]
        return text.lstrip("_")
    return name


def main(argv):
    path = None
    if "--with" in argv:
        at = argv.index("--with")
        if len(argv) < at + 2:
            sys.exit(__doc__)
        path = match.Path(argv[at + 1])
        argv = argv[:at] + argv[at + 2:]
    listing = "--code" in argv
    argv = [a for a in argv if a != "--code"]
    if any(a.startswith("-") for a in argv):
        sys.exit(__doc__)
    mac, game = program(path), project.game
    symbols, names = game.identities, match.load_names()
    found = [(f.address, f.name, f) for f in game.functions(argv)]
    written = {address for address, *_ in found}
    for word in argv:   # a function of the original that is not written yet
        wanted = {int(word, 16)} if re.fullmatch("0x[0-9a-fA-F]+", word) else {a for a, n in names.items() if n == word}
        if not wanted & written and not any(word in (f.name, f.symbol, f.name.split("::")[-1]) for *_, f in found):
            found += [(address, names[address], None) for address in wanted if address in names]
    if argv and not found:
        sys.exit("no function matches " + " ".join(argv))
    missing = 0
    for address, name, function in found:
        places = mac.functions.get(name, ())
        if len(places) != 1:
            missing += 1
            if argv:
                print(f"{address:08x}  {name}: {len(places)} functions of this name in the Mac build")
            continue
        theirs = mac.features(places[0])
        ours, show = None, name_of(symbols.show)
        try:
            if function:
                facts = game.facts(function, game.compiled(function))
                original, ours = facts.original, counted(facts.ours, show)
            else:
                original = identity.of_original(symbols, address, game.original.size(address))
        except (LookupError, SystemExit) as error:
            print(f"{address:08x}  {name}: {error}")
            continue
        theirs = counted(theirs, mac.name)
        different = rows(theirs, counted(original, show), ours)
        if not argv:
            different = [row for row in different if row[0]]
            if not different:
                continue
        print(f"{address:08x}  {name}   [{'/'.join(mac.files.get(places[0], 'file unknown').split('/')[-3:])}]")
        if argv:
            print("  the Mac build calls " + (", ".join(key[1] for key in theirs if key[0] == "calls") or "nothing"))
        for marked, text in different:
            print(f"  {'>' if marked else ' '} {text}")
        if listing:
            for i in DISASSEMBLER.disasm(mac.code(places[0]), places[0]):
                target = re.fullmatch("0x[0-9a-f]+", i.op_str)
                shown = mac.names.get(int(i.op_str, 16)) if target else None
                print(f"    {i.address:08x}  {i.mnemonic} {i.op_str}" + (f"  ; {shown}" if shown else ""))
    if missing and not argv:
        print(f"{missing} of {len(found)} have no function of their name in the Mac build")
    return 0
