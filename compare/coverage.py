"""How much of an original program a decompilation covers, counted in bytes.

Functions, data and externals are the rows of a matching.json: `address`, `target_size`, `exact_match` and, where the
function was compared, `objects` with one objdiff score per copy. `target` says where the original's code is (`text_va`,
`text_size`). Every byte counts at most once, whatever overlaps it.
"""
import math
import re

LIBRARIES = ("lib/", "src/lib/")  # a member of a static library, and a source that is not the game's own


def number(value):
    return int(value, 0) if isinstance(value, str) else int(value)


def covered_bytes(ranges):
    """Count aliased/overlapping intervals only once."""
    total, end = 0, 0
    for start, size in sorted(ranges):
        new_end = start + size
        total += max(0, new_end - max(start, end))
        end = max(end, new_end)
    return total


# Alignment fillers the linker or assembler puts between functions: int3, nop and
# the multi-byte no-op forms of the VC8 runtime's alignment directives.
PADDING_FILLERS = (b"\x8d\xa4\x24\x00\x00\x00\x00", b"\x8d\x9b\x00\x00\x00\x00",
                   b"\x8d\x64\x24\x00", b"\x8d\x49\x00", b"\x8d\x40\x00",
                   b"\x8b\xff", b"\x8b\xc0", b"\x90", b"\xcc")
PADDING_ALIGNMENT = 16


def pads_to(address, gap):
    """True when `gap` filler bytes can align the extent starting at `address`.

    Functions start on 16-byte boundaries; runtime assembler sections and import
    thunks on smaller ones (the start's own alignment, at most 16)."""
    return 0 < gap < min(PADDING_ALIGNMENT, address & -address if address else PADDING_ALIGNMENT)


def is_padding(data):
    """True when `data` is a sequence of whole alignment fillers."""
    offset = 0
    while offset < len(data):
        for filler in PADDING_FILLERS:
            if data.startswith(filler, offset):
                offset += len(filler)
                break
        else:
            return False
    return bool(data)


def padding_runs(functions, target, read, externals=(), data=()):
    """Alignment padding between two mapped extents of the original .text.

    A run qualifies when it is shorter than the alignment, ends on an aligned
    address where the next mapped extent starts, and holds only fillers. It is
    exact when every extent ending where it starts is exact: the compiler and
    linker emit this fill deterministically after it. Extents are functions,
    import thunks and the data stored in .text (the DirectInput tables). Padding after
    import glue is classified but never exact; such a run carries "glue".
    """
    start, total = number(target["text_va"]), number(target["text_size"])
    extents = []
    for row in [*functions, *data]:
        if row.get("target_size") and start <= number(row["address"]) < start + total:
            extents.append((number(row["address"]), row["target_size"], bool(row["exact_match"]), False))
    for row in externals:
        if row["kind"] == "import thunk":
            extents.append((number(row["address"]), row["size"], False, True))
    runs, end, before = [], None, []
    for address, size, exact, glue in sorted(extents):
        gap = address - end if end is not None else 0
        if pads_to(address, gap) \
                and start <= end and address <= start + total and is_padding(read(end, gap)):
            run = {"address": end, "size": gap, "exact": bool(before) and all(e for e, _ in before)}
            if before and all(g for _, g in before):
                run["glue"] = True
            runs.append(run)
        if end is None or address + size > end:
            end, before = address + size, [(exact, glue)]
        elif address + size == end:
            before.append((exact, glue))
    return runs


DATA_PADDING_ALIGNMENT = 4


def data_padding_runs(ranges, sections, image_base, read, alignments=None):
    """Zero fill that the compiler or the linker leaves between two known data extents.

    A run qualifies when it lies in .rdata/.data storage, directly follows a known extent, holds only zero
    bytes, and is shorter than an alignment that explains it: the next known extent starts on a multiple of
    it, and it is four bytes (string literals and other odd-sized items before a four-byte aligned item) or
    at most the alignment of the section that defines that extent (`alignments`, by address).
    """
    alignments = alignments or {}
    merged = []
    for start, size in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], start + size)
        else:
            merged.append([start, start + size])
    storage = []
    for section in sections:
        flags = section["characteristics"]
        if section["name"] in (".rsrc", ".reloc") or flags & 0x20 or not flags & 0x40:
            continue
        start = image_base + section["virtual_address"]
        storage.append((start, start + section["virtual_size"]))
    runs = []
    for (_, end), (start, _) in zip(merged, merged[1:]):
        gap = start - end
        alignment = max(DATA_PADDING_ALIGNMENT, alignments.get(start, 0))
        while alignment > gap and start % alignment:
            alignment //= 2
        if 0 < gap < alignment and alignment >= DATA_PADDING_ALIGNMENT \
                and any(lower <= end and start <= upper for lower, upper in storage) \
                and not any(read(end, gap)):
            runs.append({"address": end, "size": gap})
    return runs


def code_name_progress(records, target, address_name):
    """Mapped .text split into identified names and those that only repeat the address, which the compiled pattern
    `address_name` matches."""
    lower = number(target["text_va"])
    upper = lower + number(target["text_size"])

    def clipped(rows):
        return [(max(lower, r["address"]), min(upper, r["address"] + r["size"]) - max(lower, r["address"]))
                for r in rows if r["address"] is not None and r["size"]
                and r["address"] < upper and r["address"] + r["size"] > lower]
    rows = [r for r in records if r["address"] is not None and r["size"]]
    every = covered_bytes(clipped(rows))
    address = covered_bytes(clipped([r for r in rows if address_name.fullmatch(r["symbol"])]))
    total = upper - lower
    return {"mapping_code_named_bytes": every - address,
            "mapping_code_named_percent": 100 * (every - address) / total,
            "mapping_code_address_named_bytes": address,
            "mapping_code_address_named_percent": 100 * address / total,
            "mapping_code_address_named_functions": sum(bool(address_name.fullmatch(r["symbol"])) for r in rows
                                                        if lower <= r["address"] < upper)}


def reproduced_data(storage, classes, meanings):
    """Bytes of each storage kind in each class.

    `meanings` is ((class, what it means), ...), strongest first: a byte counts in the first class whose ranges hold
    it. "exact", "library", "linker" and "padding" have to be among them, and the last one takes what no range holds.
    `storage` is {kind: [(start, end)]}; `classes` is {class: [(start, size)]}.
    `reproduced_<kind>_bytes` is exact plus library plus linker: bytes that an object or archive
    member we link, or the linker itself, places exactly.
    """
    def merge(ranges):
        out = []
        for start, end in sorted(ranges):
            if end <= start:
                continue
            if out and start <= out[-1][1]:
                out[-1][1] = max(out[-1][1], end)
            else:
                out.append([start, end])
        return out

    def inside(ranges, lower, upper):
        return sum(max(0, min(upper, b) - max(lower, a)) for a, b in ranges)
    result = {}
    for kind, regions in storage.items():
        total = sum(b - a for a, b in regions)
        seen, counts = [], {}
        for name, _ in meanings[:-1]:
            ranges = merge([(a, a + n) for a, n in classes.get(name, ())] + [tuple(r) for r in seen])
            counts[name] = sum(inside(ranges, a, b) - inside(seen, a, b) for a, b in regions)
            seen = ranges
        counts[meanings[-1][0]] = total - sum(counts.values())
        for name, count in counts.items():
            result[f"reproduced_{kind}_{name}_bytes"] = count
        # Gaps between known symbols are not scored: neither reproduced nor part of the total.
        scored = total - counts["padding"]
        reproduced = counts["exact"] + counts["library"] + counts["linker"]
        result[f"reproduced_{kind}_bytes"] = reproduced
        result[f"reproduced_{kind}_total_bytes"] = scored
        result[f"reproduced_{kind}_gap_bytes"] = counts["padding"]
        result[f"reproduced_{kind}_percent"] = 100 * reproduced / scored if scored else 0.0
    result["reproduced_classes"] = dict(meanings)
    return result


def data_storage(sections, image_base):
    """{"file_backed_data": [(start, end)], "zero_fill_data": [...]} of the data sections."""
    storage = {"file_backed_data": [], "zero_fill_data": []}
    for section in sections:
        flags = section["characteristics"]
        if section["name"] in (".rsrc", ".reloc") or flags & 0x20 or not flags & 0xc0 or not section["virtual_size"]:
            continue
        start = image_base + section["virtual_address"]
        boundary = start + min(section["raw_size"], section["virtual_size"])
        storage["file_backed_data"].append((start, boundary))
        storage["zero_fill_data"].append((boundary, start + section["virtual_size"]))
    return storage


def text_coverage(functions, target, externals=(), padding=(), data=()):
    """Describe original text categories without changing exact-match credit.

    `data` rows inside .text (the DirectInput object-format tables the SDK's
    dilib objects place in their code section) are classified as text data:
    neither unclassified nor function credit.
    """
    start, total = number(target["text_va"]), number(target["text_size"])
    end = start + total

    def ranges(rows):
        result = []
        for row in rows:
            size = row.get("target_size", row.get("size"))
            if not size:
                continue
            address = number(row["address"])
            if size < 0 or not start <= address < address + size <= end:
                raise ValueError("Text coverage extent outside original .text")
            result.append((address, size))
        return result

    mapped_ranges = ranges(functions)
    exact_ranges = ranges(row for row in functions if row["exact_match"])
    glue_ranges = ranges(row for row in externals if row["kind"] == "import thunk")
    mapped, exact = covered_bytes(mapped_ranges), covered_bytes(exact_ranges)
    glue = covered_bytes(glue_ranges)
    if covered_bytes(mapped_ranges + glue_ranges) != mapped + glue:
        raise ValueError("Reconstruction and excluded import glue overlap")
    in_text = [row for row in data if row.get("target_size")
               and start <= number(row["address"]) < end]
    data_ranges = ranges(in_text)
    text_data = covered_bytes(data_ranges)
    exact_text_data = covered_bytes(ranges(row for row in in_text if row["exact_match"]))
    if covered_bytes(mapped_ranges + glue_ranges + data_ranges) != mapped + glue + text_data:
        raise ValueError("Text data overlaps functions or import glue")
    reconstruction_total = total - glue
    padding_bytes = sum(run["size"] for run in padding)
    exact_padding = sum(run["size"] for run in padding if run["exact"])
    return {
        "original_text_bytes": total,
        "mapped_reconstruction_bytes": mapped,
        "exact_reconstruction_bytes": exact,
        "mapped_not_exact_bytes": mapped - exact,
        "excluded_import_glue_bytes": glue,
        "text_data_bytes": text_data,
        "exact_text_data_bytes": exact_text_data,
        "unclassified_text_bytes": total - mapped - glue - text_data,
        "strict_original_text_denominator_bytes": total,
        "strict_original_text_exact_percent": 100 * exact / total if total else 0.0,
        "reconstruction_scope_denominator_bytes": reconstruction_total,
        "reconstruction_scope_exact_percent": 100 * exact / reconstruction_total if reconstruction_total else 0.0,
        "mapped_scope_denominator_bytes": mapped,
        "mapped_scope_exact_percent": 100 * exact / mapped if mapped else 0.0,
        "qualification": "Unclassified text includes undiscovered code and unproven padding; "
                         "these percentages compare relocated objects, not the linked image.",
        "alignment_padding_bytes": padding_bytes,
        "exact_alignment_padding_bytes": exact_padding,
        "unclassified_non_padding_text_bytes": total - mapped - glue - text_data - padding_bytes,
        "exact_with_padding_bytes": exact + exact_padding,
        "exact_with_padding_percent": 100 * (exact + exact_padding) / total if total else 0.0,
        "padding_qualification": f"Padding is int3/nop alignment fill shorter than {PADDING_ALIGNMENT} bytes "
                                 "between mapped extents, shorter than the alignment of the extent start it "
                                 "ends on; it is exact "
                                 "only after an exact function.",
    }


def function_counts(functions):
    """Functions counted once per address, split into game code and linked library code.

    A map row is not a function: an alias shares its address with the function it names, and a row
    without a size (an alias such as a `??_E` destructor, or a label inside runtime assembler) has no
    extent of its own. An address counts once, when a row with a size sits on it, and it is exact when one
    of its rows is. Library code is what the units under LIBRARIES provide (the compiler's runtime, the SDK
    objects, Ogg/Vorbis): linked or built from its own source, not decompiled.
    """
    addresses = {}
    for row in functions:
        entry = addresses.setdefault(number(row["address"]), {"sized": False, "exact": False, "library": False,
                                                              "compiled": False})
        entry["sized"] |= bool(row["target_size"])
        entry["exact"] |= bool(row["exact_match"])
        entry["compiled"] |= bool(row.get("units"))
        entry["library"] |= any(unit.startswith(LIBRARIES) for unit in row.get("units") or ())
    sized = [entry for entry in addresses.values() if entry["sized"]]
    game = [entry for entry in sized if not entry["library"]]
    library = [entry for entry in sized if entry["library"]]
    return {"functions": len(sized), "exact_functions": sum(entry["exact"] for entry in sized),
            "game_functions": len(game), "exact_game_functions": sum(entry["exact"] for entry in game),
            "differing_game_functions": sum(entry["compiled"] and not entry["exact"] for entry in game),
            "unwritten_game_functions": sum(not entry["compiled"] for entry in game),
            "library_functions": len(library), "exact_library_functions": sum(entry["exact"] for entry in library)}


def progress(functions, target, padding=(), data=(), externals=()):
    """Exact and fuzzy code progress over the original .text.

    fuzzy_coverage_percent = sum(objdiff fuzzy% x size of each original function) / fuzzy_denominator_bytes,
    fuzzy_denominator_bytes = .text - identified alignment padding - identified data stored in .text -
    import thunks. Unported and unidentified code stay in the denominator at 0%, as in objdiff's whole-binary
    fuzzy_match_percent, where padding and data belong to no function symbol. matching_percent and
    matching_with_padding_percent count byte-identical functions (and the alignment padding after them)
    over all of .text. exact_match_percent is the number the README shows: it also credits the exact data
    stored in .text and leaves the import thunks and the padding after them out of the total (the linker
    writes them from the import libraries, no object of ours holds them), so that it reads 100 when
    nothing differs.
    """
    total = number(target["text_size"])
    start = number(target["text_va"])
    for row in functions:
        address = number(row["address"])
        if not start <= address < start + total or address + (row["target_size"] or 0) > start + total:
            raise ValueError(f"Function outside original .text: {row['name']}")
    mapped = covered_bytes((number(r["address"]), r["target_size"])
                           for r in functions if r["target_size"])
    matched = covered_bytes((number(r["address"]), r["target_size"])
                            for r in functions if r["exact_match"])
    # Credit each original byte at most once. With overlapping aliases, use the
    # least similar comparison; an extra definition cannot inflate coverage.
    endpoints = []
    for index, row in enumerate(functions):
        if not row.get("objects") or not row["target_size"]:
            continue
        scores = [obj["objdiff_percent"] for obj in row["objects"]]
        if any(type(score) not in (int, float) or not math.isfinite(score)
               or not 0 <= score <= 100 for score in scores):
            raise ValueError(f"Invalid objdiff score for {row['name']}")
        address = number(row["address"])
        score = scores[0]  # the copy the linker keeps
        endpoints.extend(((address, 1, index, score),
                          (address + row["target_size"], -1, index, score)))
    active = {}
    fuzzy_bytes = 0.0
    previous = None
    for address, action, index, score in sorted(endpoints):
        if previous is not None and active:
            fuzzy_bytes += (address - previous) * min(active.values()) / 100
        if action < 0:
            del active[index]
        else:
            active[index] = score
        previous = address
    matched_padding = sum(run["size"] for run in padding if run["exact"])
    padding_bytes = sum(run["size"] for run in padding)
    in_text = [row for row in data
               if row.get("target_size") and start <= number(row["address"]) < start + total]
    text_data = covered_bytes((number(row["address"]), row["target_size"]) for row in in_text)
    matched_text_data = covered_bytes((number(row["address"]), row["target_size"]) for row in in_text
                                      if row.get("exact_match"))
    thunks = covered_bytes((number(row["address"]), row["size"]) for row in externals
                           if row["kind"] == "import thunk" and row.get("size"))
    glue = thunks + sum(run["size"] for run in padding if run.get("glue"))
    denominator = total - padding_bytes - text_data - thunks
    exact_bytes = matched + matched_padding + matched_text_data
    return {"text_bytes": total, "mapped_code_bytes": mapped,
            "matched_code_bytes": matched, "matching_percent": 100 * matched / total,
            "padding_bytes": padding_bytes,
            "matched_padding_bytes": matched_padding,
            "matched_code_with_padding_bytes": matched + matched_padding,
            "matching_with_padding_percent": 100 * (matched + matched_padding) / total,
            "import_thunk_bytes": glue, "matched_text_data_bytes": matched_text_data,
            "exact_match_bytes": exact_bytes, "exact_match_total_bytes": total - glue,
            "exact_match_percent": 100 * exact_bytes / (total - glue) if total > glue else 0.0,
            "fuzzy_text_data_bytes": text_data,
            "fuzzy_denominator_bytes": denominator,
            "fuzzy_coverage_percent": 100 * fuzzy_bytes / denominator if denominator else 0.0,
            "mapped_functions": len(functions),
            "matched_functions": sum(r["exact_match"] for r in functions),
            **function_counts(functions)}


def objdiff_percent(measures):
    # Protobuf JSON omits scalar fields at their default value, including 0%.
    value = measures.get("fuzzy_match_percent", 0.0)
    if (type(value) not in (int, float) or not 0 <= value <= 100
            or not math.isfinite(value)):
        raise ValueError("objdiff fuzzy_match_percent must be a finite percentage")
    return float(value)


def objdiff_progress(report, functions):
    # Native objdiff weights every comparison object by its original code size.
    # Copies and aliases are repeated here; exact coverage uses the union above.
    compared = sum(row["target_size"] * len(row["objects"])
                   for row in functions if row["objects"])
    if report is None and compared == 0:
        return {"objdiff_fuzzy_percent": 0.0, "objdiff_total_code": 0}
    measures = report.get("measures") if isinstance(report, dict) else None
    if not isinstance(measures, dict):
        raise ValueError("objdiff report must contain measures")
    total = measures.get("total_code", 0)
    # Protobuf uint64 values are serialized as decimal strings by the pinned CLI.
    if isinstance(total, str) and re.fullmatch(r"0|[1-9][0-9]*", total):
        total = int(total)
    if type(total) is not int or total < 0:
        raise ValueError("objdiff total_code must be a nonnegative integer")
    if total != compared:
        raise ValueError(f"objdiff total_code {total} differs from compared original extents {compared}")
    return {"objdiff_fuzzy_percent": objdiff_percent(measures), "objdiff_total_code": total}
