"""Where the original's source files start in its code.

The linker keeps the functions of an object together, so the code of a game is a sequence of source files. Two things in
the finished program tell them apart:

  marker   VC8 emits the copies of a header's static functions that it did not inline (an 18-byte fabs, a division, vector
           set and copy, an empty function) in front of a file's own code. A marker proves a start; none proves nothing.
  path     a `__FILE__` string that a function refers to names the file it is in.

`text_pieces`, `helper_patterns` and `marker_clusters`, in that order, find the first; `source_paths` the second.
"""
import bisect
import collections
import re

FABS = bytes.fromhex("8b44240425ffffff7f89442404d9442404c3")
# The by-value vector constructor (VuVecMake): a header static that VC8 emits in
# every compiland including the vector header, so at most once per compiland.
VUVECMAKE = bytes.fromhex("d9442404d918d9442408d95804d944240cd95808d9442410d9580cc3")
EMPTY = b"\xc3"
ALIGN = 16
MAX_HELPER = 192
FILE_PATH = re.compile(rb"(?:[a-z]:\\|\.\\)[\x20-\x7e]*?\.(?:c|cpp)\x00", re.I)


def split_gap(text, base, start, end):
    """Split unmapped bytes [start, end) into aligned function-sized pieces.

    A piece ends where an aligned address follows a return or padding byte;
    trailing int3/nop padding is dropped from the piece."""
    pieces, begin = [], start
    for va in range((start + ALIGN - 1) // ALIGN * ALIGN, end, ALIGN):
        if va <= begin:
            continue
        before = text[va - base - 1]
        if before in (0xcc, 0x90, 0xc3) or (va - base >= 3 and text[va - base - 3] == 0xc2):
            pieces.append((begin, va))
            begin = va
    if begin < end:
        pieces.append((begin, end))
    out = []
    for a, b in pieces:
        while b > a and text[b - base - 1] in (0xcc, 0x90):
            b -= 1
        if b > a:
            out.append((a, b))
    return out


def text_pieces(text, base, functions):
    """Mapped functions plus split unmapped gaps, in address order.

    `functions` is a list of (va, size, symbol); aliases at one address keep the
    first entry. Returns dicts with va, size, symbol (None for gap pieces)."""
    pieces, cursor = [], base
    for va, size, symbol in sorted(functions):
        if va < cursor:
            continue
        if va > cursor:
            pieces.extend({"va": a, "size": b - a, "symbol": None} for a, b in split_gap(text, base, cursor, va))
        pieces.append({"va": va, "size": size, "symbol": symbol})
        cursor = va + size
    end = base + len(text)
    if cursor < end:
        pieces.extend({"va": a, "size": b - a, "symbol": None} for a, b in split_gap(text, base, cursor, end))
    return pieces


CALL = re.compile(rb"\xe8[\x00-\xff]{4}", re.DOTALL)


def piece_bytes(text, base, piece):
    """Bytes of a piece with near-call displacements masked (copies call the
    same helper from different places)."""
    data = text[piece["va"] - base:piece["va"] - base + piece["size"]]
    return CALL.sub(b"\xe8\0\0\0\0", data)


def helper_patterns(text, base, pieces, window=8, minimum=4):
    """Byte strings of header-static helper copies.

    Learned from the neighbourhood of the fabs copies: any short piece that
    recurs at least `minimum` times within `window` pieces of a fabs copy."""
    counts = collections.Counter()
    for i, piece in enumerate(pieces):
        if piece_bytes(text, base, piece) != FABS:
            continue
        seen = set()
        for other in pieces[max(0, i - window):i + window + 1]:
            data = piece_bytes(text, base, other)
            if len(data) <= MAX_HELPER and data not in seen:
                seen.add(data)
                counts[data] += 1
    # Very short bodies (`xor eax, eax; ret`) are ordinary stubs, not helpers.
    patterns = {data for data, count in counts.items() if count >= minimum and len(data) >= 8}
    patterns.add(FABS)
    patterns.add(EMPTY)
    return patterns


def helper_label(data):
    if data == FABS:
        return "fabs"
    if data == EMPTY:
        return "ret"
    return str(len(data))


def marker_clusters(text, base, pieces, patterns):
    """Runs of consecutive helper copies that open a unit.

    A run counts when it contains the fabs copy, or when it starts with an empty
    static and contains another helper. Returns {start_va: label}."""
    clusters, run = {}, []

    def flush():
        labels = [helper_label(piece_bytes(text, base, p)) for p in run]
        if "fabs" in labels or (labels[0] == "ret" and any(label != "ret" for label in labels)):
            clusters[run[0]["va"]] = " ".join(labels)

    for piece in pieces:
        if piece_bytes(text, base, piece) in patterns:
            run.append(piece)
            continue
        if run:
            flush()
            run = []
    if run:
        flush()
    return clusters


def source_paths(pe, functions):
    """{function va: `__FILE__` paths (absolute or .\\ relative) that its code refers to}. `functions` is a sorted list of
    (va, size, symbol)."""
    text = next(s for s in pe.sections if s["name"] == ".text")
    data = pe.data[text["raw_offset"]:text["raw_offset"] + text["raw_size"]]
    base = pe.image_base + text["virtual_address"]
    starts = [va for va, _, _ in functions]
    out = collections.defaultdict(set)
    for section in pe.sections:
        raw = pe.data[section["raw_offset"]:section["raw_offset"] + section["raw_size"]]
        for m in FILE_PATH.finditer(raw):
            va = pe.image_base + section["virtual_address"] + m.start()
            path = m.group()[:-1].decode()
            for ref in re.finditer(re.escape(va.to_bytes(4, "little")), data):
                i = bisect.bisect_right(starts, base + ref.start()) - 1
                if i >= 0 and base + ref.start() < starts[i] + functions[i][1]:
                    out[starts[i]].add(path)
    return out
