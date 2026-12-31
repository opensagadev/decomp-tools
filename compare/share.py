"""How much of an original program is matched: fuzzy and exact, over its code and its data.

    program = of_exe(pe, tables)               what the numbers are a share of; it never changes for one program
    share(program, functions, data, known)     the numbers
    progress(...)                              the same with the other numbers of matching.json

Every byte that .text, .rdata and .data have in the file counts once, whether the game's own code or a library's object
holds it. Not counted are

    - what no source file or library holds, because the linker makes it: the import tables, the debug record, the table of
      exception handlers and the like (`tables`), and what it leaves for things to grow into when it links incrementally:
      int3 bytes between functions, and zeros of about a fifth of what is before them in .rdata, in front of the debug
      record, and in .data, in front of the memory that starts as zero
    - the padding between two things: the bytes that bring the next one to its alignment (padding())
    - memory that starts as zero and has no bytes in the file, and the zeros that fill the last block of a section in it

A row is one of matching.json: `address`, `target_size`, `exact_match` and `objdiff_percent`. An exact row counts in full
for both numbers, a different one with its score for the fuzzy one, and what no row has for nothing.
"""
from collections import Counter
import re
import struct

CODE = 0x20  # IMAGE_SCN_CNT_CODE
ALIGNMENT = 16
ROOM = re.compile(rb"\xcc{17,}")  # 16 can stand inside a function, in front of its handler
DEBUG = 6  # IMAGE_DIRECTORY_ENTRY_DEBUG


def number(value):
    return int(value, 0) if isinstance(value, str) else int(value)


def merged(ranges):
    """The (start, end) ranges sorted, without overlaps."""
    out = []
    for start, end in sorted(ranges):
        if start >= end:
            continue
        if out and start <= out[-1][1]:
            out[-1] = out[-1][0], max(out[-1][1], end)
        else:
            out.append((start, end))
    return out


def without(ranges, holes):
    """What of the ranges is in no hole."""
    out, holes = [], merged(holes)
    for start, end in merged(ranges):
        for low, high in holes:
            if low < end and high > start:
                if low > start:
                    out.append((start, low))
                start = high
        if start < end:
            out.append((start, end))
    return out


def inside(ranges, others):
    """What of the ranges is in one of the others."""
    out, others, at = [], merged(others), 0
    for start, end in merged(ranges):
        while at < len(others) and others[at][1] <= start:
            at += 1
        for low, high in others[at:]:
            if low >= end:
                break
            out.append((max(low, start), min(high, end)))
    return out


def total(ranges):
    return sum(end - start for start, end in ranges)


def of_exe(pe, tables):
    """{"code": [[start, end]], "data": [...], "linker": [...]} as hex text, for matching.json."""
    parts, room, block = {"code": [], "data": []}, [], struct.unpack_from("<I", pe.optional, 36)[0]  # FileAlignment
    for section in pe.sections:
        if section["name"] in (".text", ".rdata", ".data"):
            start = pe.image_base + section["virtual_address"]
            kind = "code" if section["characteristics"] & CODE else "data"
            size = min(section["raw_size"], section["virtual_size"])
            last = pe.read_va(start, size)[(size - 1) // block * block:] if size else b""
            parts[kind].append((start, start + size - len(last) + len(last.rstrip(b"\0"))))
            if kind == "code":
                room += [(start + m.start(), start + m.end()) for m in ROOM.finditer(pe.read_va(start, size))]
    if room:
        room += data_room(pe)
    parts["linker"] = merged([*((address, address + size) for address, size in tables), *room])
    return {name: [[f"{edge:#010x}" for edge in pair] for pair in ranges] for name, ranges in parts.items()}


def data_room(pe):
    """[(start, end)] of the zeros that an incremental link leaves in .rdata, in front of the debug record, and at the end of
    what .data has in the file."""
    rva, size = pe.directories[DEBUG] if len(pe.directories) > DEBUG else (0, 0)
    record = struct.unpack("<I", pe.read_va(pe.image_base + rva + 20, 4))[0] if size else 0
    out = []
    for section in pe.sections:
        first, end = section["virtual_address"], 0
        if section["name"] == ".rdata" and first < record < first + section["raw_size"]:
            end = record
        elif section["name"] == ".data":
            end = first + min(section["raw_size"], section["virtual_size"])
        used = len(pe.read_va(pe.image_base + first, end - first).rstrip(b"\0")) if end else 0
        low = first + (used + ALIGNMENT) // ALIGNMENT * ALIGNMENT  # the last thing may end in a zero
        if end - low > used // 8:
            out.append((pe.image_base + low, pe.image_base + end))
    return out


def padding(ranges, code):
    """What lies between two known ranges and only aligns the second one: less than the alignment that its start has, 16 at
    most. In data the start of the second one can be aligned by chance, so there a gap of 4 bytes or more has to end at the
    next multiple of 8 or 16."""
    out, known = [], merged(ranges)
    for (_, end), (start, _) in zip(known, known[1:]):
        gap = start - end
        needed = ALIGNMENT if code else next((n for n in (4, 8, ALIGNMENT) if gap < n), ALIGNMENT)
        if gap < min(ALIGNMENT, start & -start) if code else gap < needed and start % needed == 0:
            out.append((end, start))
    return out


def progress(program, functions, data, known=(), libraries=(), executable=()):
    """`progress` of matching.json: share(), how many functions there are, and the whole exe match. libraries: the addresses of
    the functions that a library has; executable: executable() of compare/layout.py, empty when there is no linked program."""
    count = Counter((row["status"], number(row["address"]) in libraries) for row in functions)
    return {**share(program, functions, data, known), "functions": len(functions),
            **{f"{status}_functions": count[status, False] + count[status, True] for status in ("exact", "different", "unwritten")},
            "library_functions": count["exact", True] + count["different", True] + count["unwritten", True],
            "exact_library_functions": count["exact", True], **dict(executable)}


def share(program, functions, data, known=()):
    """The numbers of matching.json. known: (address, size) of more things whose place is known, such as `functions` without
    a row."""
    parts = {name: [tuple(map(number, pair)) for pair in ranges] for name, ranges in program.items()}
    rows = [(number(row["address"]), number(row["address"]) + (row["target_size"] or 0), row) for row in [*functions, *data]]
    places = merged([(start, end) for start, end, _ in rows] + [(a, a + (n or 0)) for a, n in known] + parts["linker"])
    exact = merged((start, end) for start, end, row in rows if row["exact_match"])
    out, sums = {}, [0, 0, 0.0]
    for kind in ("code", "data"):
        counted = without(parts[kind], parts["linker"])
        pads = inside(padding(places, kind == "code"), counted)
        counted = without(counted, pads)
        same = total(inside(exact, counted))
        near = float(same)
        for start, end, row in rows:
            if not row["exact_match"] and row.get("objdiff_percent"):
                near += total(inside(without([(start, end)], exact), counted)) * row["objdiff_percent"] / 100
        size = total(counted)
        out |= {f"{kind}_bytes": size, f"exact_{kind}_bytes": same, f"{kind}_padding_bytes": total(pads)}
        sums = [a + b for a, b in zip(sums, (size, same, near))]
    size, same, near = sums
    return {"total_bytes": size, "exact_match_bytes": same, "exact_match_percent": 100 * same / size if size else 0.0,
            "fuzzy_coverage_percent": 100 * min(near, size) / size if size else 0.0, **out}
