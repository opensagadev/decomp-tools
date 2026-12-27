"""How much of a linked program stands where the original has it: `layout_match` by function, `executable_match` by byte."""
import collections
import re
import struct
from pathlib import Path

# A symbol of the linker's map: section:offset, name, address, flags (f: a function), object.
MAP_SYMBOL = re.compile(r"\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s+(?:[fi]\s+)*(\S+)\s*", re.I)


def layout_match(functions, linker_map):
    """How many functions of the original are followed by the same function at the same distance in our
    executable, as (kept, total). A function between them that the original does not have, a missing one
    and another order all break the pair, and every function in place means that all of them stand at the
    original's addresses, apart from the start.

    `functions` are rows of matching.json, `linker_map` is the text of the /MAP file. Two objects can hold a
    static function of one name, so a name counts only in the objects of the row's units.
    """
    placed = collections.defaultdict(set)
    for line in linker_map.splitlines():
        match = MAP_SYMBOL.fullmatch(line)
        if match:
            owner = match[3].rpartition(":")[2].rpartition(".")[0].lower()
            placed[match[1]].add((int(match[2], 16), owner))
    ours = collections.defaultdict(set)
    for row in functions:
        if not row["target_size"]:
            continue
        address = int(row["address"], 16)
        name = row["symbol"].rpartition(":")[2]
        if name.startswith("$$"):  # A label inside an object, which the map leaves out; the next function shows its place.
            continue
        owners = {Path(unit).stem.rpartition(":")[2].lower() for unit in row.get("units") or ()}
        same = {place for place, owner in placed[name] if owner in owners}
        ours[address] |= same or ({place for place, _ in placed[name]} if len(placed[name]) == 1 else set())
    order = sorted(ours)
    kept = sum(any(place + after - address in ours[after] for place in ours[address])
               for address, after in zip(order, order[1:]))
    return kept, len(order) - 1


def executable_match(original, linked):
    """How many bytes of two executables are the same at the same place in the file, as (same, total). The larger
    file gives the total, so a byte that only one of them has counts as different.

    The time of the build and the checksum, which depends on it, are left out: they change with every link.
    """
    header = struct.unpack_from("<I", linked, 0x3c)[0]
    built = linked[header + 8:header + 12]
    left_out = {header + 0x58, *(place for place in range(0, len(linked) - 3, 4) if linked[place:place + 4] == built)}
    places = {place + index for place in left_out for index in range(4)}
    same = sum(map(int.__eq__, original, linked))
    same -= sum(original[place] == linked[place] for place in places if place < len(original))
    return same, max(len(original), len(linked)) - len(places)
