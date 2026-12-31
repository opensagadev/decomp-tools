"""The resources of a program: reads them, and writes them as the original's build did after the link.

Those builds put their resources in with Windows' UpdateResource, so they stand in its order (sorted, code page 1252, its
own padding) and not in the linker's; the manifest is among them, and every named resource and icon stands a second time as
language neutral, equal to the American English one. `finish` does that to a linked program and sets the checksum.
"""
import struct

from compare.binary import PE

ICON, GROUP_ICON, MANIFEST = 3, 14, 24
NEUTRAL, AMERICAN = 0x400, 0x409
CODE_PAGE = 1252
PADDING = b"PADDINGXXPADDING"
LANGUAGES = {0x406: "danish", 0x407: "german", 0x409: "english", 0x40a: "spanish", 0x40c: "french", 0x410: "italian"}


def read(pe):
    """{(type, name, language): bytes} of an executable; a type or name is a number or a string."""
    root, size = pe.directories[2]
    if not size:
        return {}
    base, found = pe.image_base + root, {}

    def walk(offset, path):
        named, numbered = struct.unpack("<HH", pe.read_va(base + offset + 12, 4))
        for index in range(named + numbered):
            key, target = struct.unpack("<II", pe.read_va(base + offset + 16 + 8 * index, 8))
            if key >> 31:
                text = base + (key & 0x7fffffff)
                key = pe.read_va(text + 2, 2 * struct.unpack("<H", pe.read_va(text, 2))[0]).decode("utf-16-le")
            if target >> 31:
                walk(target & 0x7fffffff, (*path, key))
            else:
                rva, length = struct.unpack("<II", pe.read_va(base + target, 8))
                found[(*path, key)] = pe.read_va(pe.image_base + rva, length)

    walk(0, ())
    return found


def _order(key):
    return isinstance(key, int), key


def write(resources, rva):
    """The bytes of a resource section at `rva`: tables level by level, data entries, names (a type, then the
    names in it), then the data."""
    levels = [[()], [], []]
    for depth in (1, 2):
        levels[depth] = sorted({key[:depth] for key in resources}, key=lambda key: [_order(part) for part in key])
    leaves = sorted(resources, key=lambda key: [_order(part) for part in key])
    children = {}
    for parents, nodes in zip(levels, (levels[1], levels[2], leaves)):
        for parent in parents:
            children[parent] = [node for node in nodes if node[:-1] == parent]
    offset, place = 0, {}
    for node in (node for level in levels for node in level):
        place[node] = offset
        offset += 16 + 8 * len(children[node])
    for leaf in leaves:
        place[leaf] = offset
        offset += 16
    names, text = {}, b""
    for name in dict.fromkeys(part for leaf in leaves for part in leaf[:2] if isinstance(part, str)):
        names[name] = offset + len(text)
        text += struct.pack("<H", len(name)) + name.encode("utf-16-le")
    offset += len(text)
    out = bytearray()
    for node in (node for level in levels for node in level):
        below = children[node]
        named = sum(isinstance(child[-1], str) for child in below)
        out += struct.pack("<IIHHHH", 0, 0, 4, 0, named, len(below) - named)
        for child in below:
            key = child[-1]
            out += struct.pack("<II", key if isinstance(key, int) else 0x80000000 | names[key],
                               place[child] if len(child) == 3 else 0x80000000 | place[child])
    data = bytearray()
    start = offset + -offset % 4
    for leaf in leaves:
        data += PADDING[:-len(data) % 4]
        out += struct.pack("<IIII", rva + start + len(data), len(resources[leaf]), CODE_PAGE, 0)
        data += resources[leaf]
    data += PADDING[:-len(data) % 4]
    return bytes(out + text + bytes(start - offset) + data)


def with_neutral_copies(resources, language=AMERICAN):
    """Add the language-neutral copy of every named resource and of the icon. language: that of the computer the original was
    built on, whose resources Windows takes first; what has none in it is copied from the American English one."""
    result = dict(resources)
    for kind, name, _ in resources:
        if (kind == GROUP_ICON or isinstance(kind, str)) and (kind, name, AMERICAN) in resources:
            result[kind, name, NEUTRAL] = resources.get((kind, name, language), resources[kind, name, AMERICAN])
    first = min((key for key in resources if key[0] == ICON), default=None)
    if first:
        result[(*first[:2], NEUTRAL)] = resources[first]
    return result


def checksum(data, field):
    """The PE checksum of an image whose checksum field stands at offset `field`."""
    padded = bytes(data[:field]) + bytes(4) + bytes(data[field + 4:]) + bytes(len(data) % 2)
    total = sum(struct.unpack(f"<{len(padded) // 2}H", padded))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total + len(data)


def finish(path, manifest, language=AMERICAN):
    """language: with_neutral_copies()"""
    pe = PE(path)
    header = pe.pe_offset + 24 + len(pe.optional)
    index = next((i for i, section in enumerate(pe.sections) if section["name"] == ".rsrc"), None)
    data = bytearray(pe.data)
    if index is not None:
        if index != len(pe.sections) - 1:
            raise ValueError("The resource section must be the last one")
        resources = with_neutral_copies(read(pe), language)
        resources[MANIFEST, 1, AMERICAN] = manifest.read_bytes().rstrip(b"\n").replace(b"\n", b"\r\n")
        alignment, file_alignment = struct.unpack_from("<II", pe.optional, 32)
        entry = header + 40 * index
        rva, raw_size, raw_offset = struct.unpack_from("<III", data, entry + 12)
        body = write(resources, rva)
        fill = -len(body) % file_alignment
        stored = body + (PADDING * (fill // len(PADDING) + 1))[:fill]
        data[raw_offset:raw_offset + raw_size] = stored
        struct.pack_into("<I", data, entry + 8, len(body))
        struct.pack_into("<I", data, entry + 16, len(stored))
        optional = pe.pe_offset + 24
        struct.pack_into("<I", data, optional + 8, len(stored) + sum(
            section["raw_size"] for section in pe.sections[:-1] if section["characteristics"] & 0x40))
        struct.pack_into("<I", data, optional + 56, rva + len(body) + -(rva + len(body)) % alignment)
        struct.pack_into("<I", data, optional + 96 + 8 * 2 + 4, len(body))
    field = pe.pe_offset + 24 + 64
    struct.pack_into("<I", data, field, checksum(data, field))
    path.write_bytes(data)


def icon_file(resources, group, language=AMERICAN):
    """The .ico file of an icon group: its entries with a file offset in place of the icon's number, then the images."""
    entries = resources[GROUP_ICON, group, language]
    count, = struct.unpack_from("<H", entries, 4)
    head, images = bytearray(entries[:6]), b""
    for index in range(count):
        entry = entries[6 + 14 * index:20 + 14 * index]
        image = resources[ICON, struct.unpack_from("<H", entry, 12)[0], language]
        head += entry[:12] + struct.pack("<I", 6 + 16 * count + len(images))
        images += image
    return bytes(head) + images


def extract(pe, folder, icon):
    """Take the files that a .rc of a game in the Games Explorer names out of the original: the icon with number 101, as `icon`, and
    the box picture and the descriptions. They are not ours to publish, so they come from the owner's own exe. Returns
    read(pe), for what else the game has."""
    found = read(pe)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / icon).write_bytes(icon_file(found, 101))
    (folder / "thumbnail.png").write_bytes(found["DATA", "__GDF_THUMBNAIL", AMERICAN])
    for language, name in LANGUAGES.items():
        (folder / f"gdf_{name}.xml").write_bytes(found["DATA", "__GDF_XML", language])
    return found
