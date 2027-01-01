"""Read a COFF object's sections, relocations and symbols.

Stands in for lief.COFF, whose import alone took most of a tools/decomp-tools/decomp.py match run.
"""
import re
import struct
import zlib
from collections import defaultdict, namedtuple
from pathlib import Path

DIR32, REL32 = 0x06, 0x14  # IMAGE_REL_I386_*
SECREL = 0x0B              # IMAGE_REL_I386_SECREL
EXTERNAL = 2               # IMAGE_SYM_CLASS_EXTERNAL
STATIC = 3                 # IMAGE_SYM_CLASS_STATIC
BLOCK, FILE = 101, 103     # IMAGE_SYM_CLASS_FUNCTION (.bf, .lf and .ef), IMAGE_SYM_CLASS_FILE
FUNCTION = 0x20            # the type of a function
NRELOC_OVFL = 0x01000000

Symbol = namedtuple("Symbol", "name value section_idx type storage_class")
Reloc = namedtuple("Reloc", "address symbol type")
# selection: how the linker treats a second copy of a COMDAT section (1 refuses it, 2 takes any); 0 otherwise
Section = namedtuple("Section", "name content relocations flags selection")
# lines: {function symbol: (file as cl read it, line where its body starts)}, which only Visual C++ 2003 keeps among the symbols
Object = namedtuple("Object", "sections symbols lines", defaults=({},))


def steady(name):
    """A linker name without the hash of the source file's path, which VC8 puts into the name of an anonymous namespace:
    another checkout has another one."""
    return re.sub(r"\?A0x[0-9a-f]{8}", "?A0x", name)


def literal_names(symbols, contents):
    """{symbol: name} of the string literals that the compiler numbers through the file ($SG1234), as it does without
    /GF: `$SG` with a hash of what it holds, and which of the file's literals with that content it is. The number would
    be another one after any change further up in the file."""
    at, out, seen = defaultdict(set), {}, defaultdict(int)
    for s in symbols:
        if s.section_idx > 0:
            at[s.section_idx].add(s.value)
    for s in symbols:
        if s.section_idx > 0 and re.fullmatch(r"\$SG\d+", s.name):
            end = min((v for v in at[s.section_idx] if v > s.value), default=None)
            text = contents[s.section_idx - 1][s.value:end].rstrip(b"\0")
            out[s] = f"$SG{zlib.crc32(text):08x}.{seen[text]}"
            seen[text] += 1
    return out


def funclet_names(symbols):
    """{symbol: name} of the pieces of code that destroy a function's objects when an exception passes through it.
    Visual C++ 2003 numbers them through the file ($L1234); here they get the name that VC8 gives them,
    `__unwindfunclet$` with the function's name and which of its pieces it is. They stand in front of the function's
    `__ehhandler$`, in one section with it, which has other functions' too without /Gy."""
    out, waiting = {}, defaultdict(list)
    for s in sorted((s for s in symbols if s.type == FUNCTION and s.section_idx > 0), key=lambda s: s.value):
        if re.fullmatch(r"\$L\d+", s.name):
            waiting[s.section_idx].append(s)
        elif s.name.startswith("__ehhandler$"):
            function = s.name.removeprefix("__ehhandler$")
            for n, piece in enumerate(waiting.pop(s.section_idx, ())):
                out[piece] = f"__unwindfunclet${function}${n}"
    return out


def table_names(symbols, references):
    """{symbol: name} of the exception tables that Visual C++ 2003 numbers through the file ($T1234); here they get the names
    that VC8 gives them: `__ehfuncinfo$` with the function's name for what its `__ehhandler$` loads, `__unwindtable$` for the
    table in front of that in its section, and `__sehtable$` for what a function with __try pushes.
    references: {section: [(offset, symbol)]} of the relocations."""
    tables = {s for s in symbols if s.section_idx > 0 and re.fullmatch(r"\$T\d+", s.name)}
    if not tables:
        return {}
    starts, out = defaultdict(list), {}
    for s in symbols:
        if s.type == FUNCTION and s.section_idx > 0 and not s.name.startswith("$"):
            starts[s.section_idx].append((s.value, s.name))
    for section, found in starts.items():
        found.sort()
        for at, table in references(section):
            if table in tables and (owner := [name for value, name in found if value <= at]):
                function = owner[-1].removeprefix("__ehhandler$")
                out.setdefault(table, ("__ehfuncinfo$" if function != owner[-1] else "__sehtable$") + function)
    for s in tables - out.keys():
        for table in [t for t in out if t.section_idx == s.section_idx and out[t].startswith("__ehfuncinfo$")]:
            if s.value < table.value and not any(s.value < t.value < table.value for t in tables if t.section_idx == s.section_idx):
                out[s] = "__unwindtable$" + out[table].removeprefix("__ehfuncinfo$")
    return out


def parse(path):
    data = Path(path).read_bytes()
    _, nsecs, _, symoff, nsyms, optsize, _ = struct.unpack_from("<HHIIIHH", data)
    strtab = symoff + 18 * nsyms

    symbols, by_index, selection, i = [], {}, {}, 0
    lines, file, functions = {}, "", {}
    while i < nsyms:
        raw, value, section, type_, cls, aux = struct.unpack_from("<8sIhHBB", data, symoff + 18 * i)
        if raw[:4] == b"\0\0\0\0":
            start = strtab + int.from_bytes(raw[4:], "little")
            raw = data[start:data.index(b"\0", start)]
        sym = Symbol(raw.rstrip(b"\0").decode("utf-8", "replace"), value, section, type_, cls)
        symbols.append(sym)
        by_index[i] = sym
        if aux and cls == STATIC and not value and not type_:  # a section's own symbol
            selection.setdefault(section, data[symoff + 18 * (i + 1) + 14])
        extra = symoff + 18 * (i + 1)
        if type_ == FUNCTION and section > 0 and not sym.name.startswith("$"):  # $L123: a catch block
            functions[section] = sym
        elif cls == FILE:
            file = data[extra:extra + 18 * aux].rstrip(b"\0").decode("utf-8", "replace")
        elif cls == BLOCK and sym.name == ".bf" and aux and section in functions:
            lines[functions[section]] = file, struct.unpack_from("<H", data, extra + 4)[0]
        i += 1 + aux

    contents = []
    for k in range(nsecs):
        size, ptr = struct.unpack_from("<II", data, 20 + optsize + 40 * k + 16)
        contents.append(data[ptr:ptr + size] if ptr else bytes(size))
    def references(section):
        rptr, _, nrel = struct.unpack_from("<IIH", data, 20 + optsize + 40 * (section - 1) + 24)
        return [(at, by_index.get(s)) for at, s, _ in struct.iter_unpack("<IIH", data[rptr:rptr + 10 * nrel])]

    if names := literal_names(symbols, contents) | funclet_names(symbols) | table_names(symbols, references):
        named = {s: s._replace(name=name) for s, name in names.items()}
        symbols = [named.get(s, s) for s in symbols]
        by_index = {i: named.get(s, s) for i, s in by_index.items()}

    sections = []
    for k in range(nsecs):
        head = 20 + optsize + 40 * k
        _, _, rptr, _, nrel, _, flags = struct.unpack_from("<IIIIHHI", data, head + 16)
        if flags & NRELOC_OVFL and nrel == 0xffff:  # the first entry holds the real count
            nrel = struct.unpack_from("<I", data, rptr)[0] - 1
            rptr += 10
        relocs = [Reloc(at, by_index.get(s), t)
                  for at, s, t in struct.iter_unpack("<IIH", data[rptr:rptr + 10 * nrel])]
        sections.append(Section(data[head:head + 8].rstrip(b"\0").decode("utf-8", "replace"),
                                contents[k], relocs, flags, selection.get(k + 1, 0)))
    return Object(sections, symbols, lines)


# --- the CodeView debug info (/Z7) --------------------------------------------
# sizes of the built-in types, by the low byte of a type index below 0x1000
PRIMITIVE = {0x08: 4, 0x10: 1, 0x11: 2, 0x12: 4, 0x13: 8, 0x20: 1, 0x21: 2, 0x22: 4, 0x23: 8, 0x30: 1, 0x31: 2,
             0x32: 4, 0x40: 4, 0x41: 8, 0x42: 10, 0x68: 1, 0x69: 1, 0x70: 1, 0x71: 2, 0x72: 2, 0x73: 2, 0x74: 4,
             0x75: 4, 0x76: 8, 0x77: 8}
REAL32, REAL64 = 0x40, 0x41
DATA_RECORDS = (0x110C, 0x110D)  # S_LDATA32, S_GDATA32


def _number(rec, at):
    """A numeric leaf of a type record: (value, where the next field starts)."""
    n = struct.unpack_from("<H", rec, at)[0]
    if n < 0x8000:
        return n, at + 2
    fmt = {0x8000: "<b", 0x8001: "<h", 0x8002: "<H", 0x8003: "<i", 0x8004: "<I", 0x8009: "<q", 0x800A: "<Q"}[n]
    return struct.unpack_from(fmt, rec, at + 2)[0], at + 2 + struct.calcsize(fmt)


def _types(sections):
    """{type index: record from its leaf kind on} and {name: size} of the complete structs."""
    records, complete = {}, {}
    for s in sections:
        if s.name != ".debug$T":
            continue
        data, at, index = s.content, 4, 0x1000
        while at + 4 <= len(data):
            n = struct.unpack_from("<H", data, at)[0]
            rec = records[index] = data[at + 2:at + 2 + n]
            leaf = struct.unpack_from("<H", rec)[0]
            if leaf in (0x1504, 0x1505, 0x1506) and not struct.unpack_from("<H", rec, 4)[0] & 0x80:
                size, name = _number(rec, 10 if leaf == 0x1506 else 18)
                complete[rec[name:rec.index(b"\0", name)]] = size
            at, index = at + 2 + n, index + 1
    return records, complete


def _type(t, records, complete):
    """(size, the float kind it is made of or None) of type index t; None if unknown."""
    if t < 0x1000:
        if t & 0x700:  # a pointer to a built-in type
            return 4, None
        size = PRIMITIVE.get(t & 0xFF)
        return size and (size, t if t in (REAL32, REAL64) else None)
    rec = records.get(t)
    if rec is None:
        return None
    leaf = struct.unpack_from("<H", rec)[0]
    if leaf in (0x1001, 0x1205):  # const/volatile, bit field
        return _type(struct.unpack_from("<I", rec, 2)[0], records, complete)
    if leaf == 0x1002:            # pointer
        # cl leaves the size field 0 in some records: a plain 32-bit pointer
        return (struct.unpack_from("<I", rec, 6)[0] >> 13) & 0x3F or 4, None
    if leaf == 0x1503:            # array
        elem = _type(struct.unpack_from("<I", rec, 2)[0], records, complete)
        return _number(rec, 10)[0], elem and elem[1]
    if leaf == 0x1507:            # enum
        return _type(struct.unpack_from("<I", rec, 6)[0], records, complete)
    if leaf in (0x1504, 0x1505, 0x1506):
        size, name = _number(rec, 10 if leaf == 0x1506 else 18)
        if struct.unpack_from("<H", rec, 4)[0] & 0x80:  # forward reference
            size = complete.get(rec[name:rec.index(b"\0", name)])
        return size and (size, None)
    return None


def data_types(obj):
    """{symbol: (size, float kind or None)} of the variables the debug info describes."""
    records, complete = _types(obj.sections)
    out = {}
    for s in obj.sections:
        if s.name != ".debug$S":
            continue
        targets = {r.address: r.symbol for r in s.relocations if r.type == SECREL}
        data, at = s.content, 4
        while at + 8 <= len(data):
            kind, length = struct.unpack_from("<II", data, at)
            # Visual C++ 2003 leaves the length 0 when the symbol records fill the rest of the section
            at, end = at + 8, at + 8 + length if length or kind != 0xF1 else len(data)
            while kind == 0xF1 and at + 4 <= end:  # the symbol records
                n, record = struct.unpack_from("<HH", data, at)
                if record in DATA_RECORDS and at + 8 in targets:
                    found = _type(struct.unpack_from("<I", data, at + 4)[0], records, complete)
                    if found:
                        out[targets[at + 8]] = found
                at += 2 + n
            at = (end + 3) & ~3
    return out


def _debug_parts(obj):
    """[(section, subsection kind, start, end)] of the CodeView data that is not types."""
    for s in obj.sections:
        at = 4
        while s.name == ".debug$S" and at + 8 <= len(s.content):
            kind, length = struct.unpack_from("<II", s.content, at)
            if kind == 0xF1 and not length:  # Visual C++ 2003: symbol records up to the end of the section
                break
            yield s, kind, at + 8, at + 8 + length
            at = (at + 8 + length + 3) & ~3


def source_lines(obj):
    """{function symbol: (file as cl read it, line where its code starts)}."""
    if obj.lines:
        return dict(obj.lines)
    names, files, found = b"", {}, []
    parts = list(_debug_parts(obj))
    for s, kind, start, end in parts:
        if kind == 0xF3:  # the file names
            names = s.content[start:end]
    for s, kind, start, end in parts:
        if kind == 0xF4:  # the files, as offsets into those names
            at = start
            while at + 6 <= end:
                name, size = struct.unpack_from("<IB", s.content, at)
                files[at - start] = names[name:names.index(b"\0", name)].decode("utf-8", "replace")
                at = (at + 6 + size + 3) & ~3
        elif kind == 0xF2 and start + 24 <= end + 1:  # a function's lines
            target = next((r.symbol for r in s.relocations if r.type == SECREL and r.address == start), None)
            file, count = struct.unpack_from("<II", s.content, start + 12)
            if target is not None and count:
                found.append((target, file, struct.unpack_from("<I", s.content, start + 28)[0] & 0xffffff))
    return {target: (files.get(file, ""), line) for target, file, line in found}
