"""How much of a linked program is the original's, byte by byte."""
import struct


def build_marks(data):
    """[(place in the file, size, what it is)] of the four fields that say when and by whom a program was linked. They differ
    from one link to the next, also of the same objects. An ELF library has none."""
    if data[:4] == b"\x7fELF":
        return []
    header = struct.unpack_from("<I", data, 0x3c)[0]
    marks = [(header + 8, 4, "TimeDateStamp of the PE header"), (header + 0x58, 4, "CheckSum of the PE header")]
    count, optional = struct.unpack_from("<H", data, header + 6)[0], struct.unpack_from("<H", data, header + 20)[0]
    sections = [struct.unpack_from("<4I", data, header + 24 + optional + 40 * n + 8) for n in range(count)]
    debug, size = struct.unpack_from("<II", data, header + 24 + 96 + 6 * 8)
    for virtual_size, address, raw_size, raw in sections if size else ():
        if address <= debug < address + min(virtual_size, raw_size):
            for entry in range(raw + debug - address, raw + debug - address + size, 28):
                marks.append((entry + 4, 4, "TimeDateStamp of the debug directory"))
                kind, length, _, place = struct.unpack_from("<4I", data, entry + 12)
                if kind == 2 and data[place:place + 4] == b"RSDS" and length >= 24:
                    marks.append((place + 4, 20, "GUID and age of the PDB"))
    return marks


def executable_match(original, linked):
    """How many bytes of two executables are the same at the same place in the file, as (same, total). The larger file gives
    the total, so a byte that only one of them has counts as different. The build_marks() of the original are left out."""
    places = {at for place, size, _ in build_marks(original) for at in range(place, place + size)}
    same = sum(map(int.__eq__, original, linked)) - sum(original[at] == linked[at] for at in places if at < len(linked))
    return same, max(len(original), len(linked)) - len(places)


def executable(original, linked):
    """executable_match() as the numbers of matching.json."""
    same, size = executable_match(original, linked)
    return {"executable_bytes": size, "executable_matched_bytes": same, "executable_match_percent": 100 * same / size}
