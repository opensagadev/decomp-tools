"""What a link of an unfinished program lacks, and an object file that stands in for it (annotated/link.py)."""
from collections import defaultdict
import re
import struct

from . import coff

UNRESOLVED = re.compile(r"error LNK20(?:01|19): unresolved external symbol (.+?)(?: referenced in .*)?$", re.M)
DATA_NAME = re.compile(r"\?\?_[78]|\?[^?].*?@@[0-3]")  # a vtable, or a variable's C++ name
STDCALL = re.compile(r"(__imp_)?\?(\w+)@@YG")
MANGLED = re.compile(r'^".*" \((\S+)\)$')
REPORT = "__imp__OutputDebugStringA@4"
CODE, DATA, BSS = 0x60500020, 0x40300040, 0xC0500080  # section flags: aligned, and executable, constant, not initialized
PAGE = 0x1000


def unresolved(said):
    """The linker's names of everything it did not find."""
    return sorted({m[1] if (m := MANGLED.match(name)) else name for name in UNRESOLVED.findall(said)})


def called(parsed):
    """(the names the objects define for each other, the names something calls)."""
    defined, calls = set(), set()
    for item in parsed:
        defined.update(s.name for s in item.symbols if s.storage_class == coff.EXTERNAL and (s.section_idx > 0 or s.value))
        calls.update(r.symbol.name for section in item.sections for r in section.relocations if r.type == coff.REL32 and r.symbol)
    return defined, calls


def is_data(name, calls):
    """Whether a name without an address is a variable's. C names say it only by not being called."""
    if name.startswith("?"):
        return bool(DATA_NAME.match(name))
    return name not in calls and "@" not in name


def sort_out(missing, rows, defined, calls, data_starts, libraries=()):
    """({name: the name src/ or a library defines it under}, [functions], {variable: address or None}) of the missing
    names. An import that no library has is in none of them."""
    system = {m[1]: name for name in libraries if (m := re.match(r"((?:__imp_)?_\w+)@\d+$", name))}
    address = {name: at for at, name in rows}
    names = defaultdict(list)
    for at, name in rows:
        names[at].append(name)
    same, functions, variables = {}, [], {}
    for name in missing:
        at = address.get(coff.steady(name))
        ours = next((other for other in names.get(at, ()) if other in defined), None)
        if not ours and (m := STDCALL.match(name)):
            ours = system.get(f"{m[1] or ''}_{m[2]}")
        if ours:
            same[name] = ours
        elif name.startswith("__imp_"):
            continue
        elif is_data(name, calls) if at is None else at >= data_starts:
            variables[name] = at
        else:
            functions.append(name)
    return same, functions, variables


def stand_ins(same, functions, variables, room=0x10000):
    """An object file that defines the missing names. `room`: bytes after the last variable, whose size is unknown."""
    strings = bytearray(4)

    def name_field(name):
        raw = name.encode()
        if len(raw) <= 8:
            return raw.ljust(8, b"\0")
        at = len(strings)
        strings.extend(raw + b"\0")
        return struct.pack("<II", 0, at)

    symbols, count = bytearray(), 0

    def symbol(name, value, section, storage, aux=b""):
        nonlocal count
        symbols.extend(name_field(name) + struct.pack("<IhHBB", value, section, 0x20 if section == 1 else 0, storage, len(aux) // 18) + aux)
        count += 1 + len(aux) // 18
        return count - 1 - len(aux) // 18

    # .text: `push NAME; jmp stop` for each function, and stop: `call [OutputDebugStringA]; int 3`
    symbol("@feat.00", 1, -1, 3)  # it has no exception handlers; one object that doesn't say so costs the program its table of them
    names_at = symbol("$names", 0, 2, 3)
    report = symbol(REPORT, 0, 0, 2)
    code, texts, relocations = bytearray(b"\xff\x15\0\0\0\0\xcc" + b"\xcc" * 9), bytearray(), []
    relocations.append((2, report, coff.DIR32))
    for name in functions:
        at = len(code)
        symbol(name, at, 1, 2)
        code += b"\x68" + struct.pack("<I", len(texts)) + b"\xe9" + struct.pack("<i", -(at + 10)) + b"\xcc" * 6
        relocations.append((at + 1, names_at, coff.DIR32))
        texts += f"not written yet: {name}\n".encode() + b"\0"
    known = [at for at in variables.values() if at is not None]
    low = min(known, default=0) & ~15
    size = max(known) - low + room if known else 0
    for name, at in variables.items():
        symbol(name, size if at is None else at - low, 3, 2)
        size += PAGE if at is None else 0
    target = {ours: symbol(ours, 0, 0, 2) for ours in dict.fromkeys(same.values())}
    for name, ours in same.items():  # a weak external: `name` is `ours` unless somebody defines it
        symbol(name, 0, 0, 105, struct.pack("<II10x", target[ours], 3))

    # more relocations than the header's field can say: the first entry has the number
    many = len(relocations) >= 0xFFFF
    entries = ([(len(relocations) + 1, 0, 0)] if many else []) + relocations
    start = 20 + 3 * 40
    after = start + len(code) + len(texts)
    head = struct.pack("<HHIIIHH", 0x14C, 3, 0, after + 10 * len(entries), count, 0, 0)
    head += struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(code), start, after, 0, min(len(entries), 0xFFFF), 0,
                        CODE | (coff.NRELOC_OVFL if many else 0))
    head += struct.pack("<8sIIIIIIHHI", b".rdata", 0, 0, len(texts), start + len(code) if texts else 0, 0, 0, 0, 0, DATA)
    head += struct.pack("<8sIIIIIIHHI", b".bss", 0, 0, size, 0, 0, 0, 0, 0, BSS)
    struct.pack_into("<I", strings, 0, len(strings))
    return head + bytes(code + texts) + b"".join(struct.pack("<IIH", *entry) for entry in entries) + bytes(symbols) + bytes(strings)
