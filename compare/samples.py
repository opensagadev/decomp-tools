"""Small synthetic objects and executables for the tests, also for those of a game's own tools."""
import struct

BASE = 0x401000


def pe_bytes(code):
    result = bytearray(0x200 + len(code))
    result[:2] = b"MZ"
    struct.pack_into("<I", result, 0x3c, 0x80)
    result[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", result, 0x84, 0x14c, 1, 0, 0, 0, 224, 0x102)
    opt = 0x98
    struct.pack_into("<HBB", result, opt, 0x10b, 8, 0)
    struct.pack_into("<I", result, opt + 16, 0x1000)
    struct.pack_into("<I", result, opt + 28, 0x400000)
    struct.pack_into("<I", result, opt + 60, 0x200)
    struct.pack_into("<I", result, opt + 92, 16)
    struct.pack_into("<8sIIIIIIHHI", result, opt + 224,
                     b".text", len(code), 0x1000, len(code), 0x200, 0, 0, 0, 0, 0x60000020)
    result[0x200:] = code
    return result


def coff_bytes(code, relocations=(), total_size=0, extra_function=False):
    """A single section with _f defined, _g undefined and optional _other."""
    rawptr = 60
    relptr = rawptr + len(code)
    symptr = relptr + len(relocations) * 10
    aux_count = bool(total_size)
    nsyms = 2 + aux_count + extra_function
    result = bytearray(struct.pack("<HHIIIHH", 0x14c, 1, 0, symptr, nsyms, 0, 0))
    result += struct.pack("<8sIIIIIIHHI", b".text", 0, 0, len(code), rawptr,
                          relptr, 0, len(relocations), 0, 0x60501020)
    result += code
    for addr, name, typ in relocations:
        result += struct.pack("<IIH", addr, 0 if name == "_f" else 1 + aux_count, typ)
    result += struct.pack("<8sIhHBB", b"_f", 0, 1, 0x20, 2, aux_count)
    if aux_count:
        result += struct.pack("<IIIIH", 0, total_size, 0, 0, 0)
    result += struct.pack("<8sIhHBB", b"_g", 0, 0, 0x20, 2, 0)
    if extra_function:
        result += struct.pack("<8sIhHBB", b"_other", 1, 1, 0x20, 2, 0)
    result += struct.pack("<I", 4)
    return result


def pe_import_bytes():
    """Synthetic named + ordinal imports and their six-byte x86 jump thunks."""
    raw = bytearray(0x500)
    raw[:6] = b"\xff\x25" + struct.pack("<I", BASE + 0x140)
    raw[6:12] = b"\xff\x25" + struct.pack("<I", BASE + 0x144)
    raw[12:19] = b"\x90\xff\x25" + struct.pack("<I", BASE + 0x140)  # Tail jump inside a function
    struct.pack_into("<III", raw, 0x100, 0x1340, 0x8000000b, 0)
    struct.pack_into("<III", raw, 0x140, 0x1340, 0x8000000b, 0)
    struct.pack_into("<5I", raw, 0x200, 0x1100, 0, 0, 0x1300, 0x1140)
    raw[0x300:0x30b] = b"SYSTEM.dll\0"
    raw[0x340:0x34a] = b"\0\0ApiName\0"
    result = pe_bytes(raw)
    struct.pack_into("<II", result, 0x98 + 96 + 8, 0x1200, 40)
    struct.pack_into("<I", result, 0x98 + 56, 0x2000)
    return result


def image(data, virtual_size=None):
    result = bytearray(0x200 + len(data))
    result[:2] = b"MZ"
    struct.pack_into("<I", result, 0x3c, 0x80)
    result[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", result, 0x84, 0x14c, 1, 0, 0, 0, 224, 0x102)
    struct.pack_into("<H", result, 0x98, 0x10b)
    struct.pack_into("<I", result, 0x98 + 28, 0x400000)
    struct.pack_into("<I", result, 0x98 + 60, 0x200)
    struct.pack_into("<8sIIIIIIHHI", result, 0x98 + 224,
                     b".data", len(data) if virtual_size is None else virtual_size,
                     0x1000, len(data), 0x200 if data else 0, 0, 0, 0, 0, 0xc0000040)
    result[0x200:] = data
    return result


def object_data(data=b"", bss_size=None, next_symbol=None, relocations=(), code=False):
    section_name = b".bss" if bss_size is not None else b".data"
    size = len(data) if bss_size is None else bss_size
    raw = data if bss_size is None else b""
    relocation_offset = 60 + len(raw)
    symbol_offset = relocation_offset + len(relocations) * 10
    result = bytearray(struct.pack("<HHIIIHH", 0x14c, 1, 0, symbol_offset,
                                   4 + (next_symbol is not None), 0, 0))
    flags = 0xc0000080 if bss_size is not None else 0xc0000040
    if code:
        flags = 0x60000020
    result += struct.pack("<8sIIIIIIHHI", section_name, 0, 0, size,
                          0 if bss_size is not None else 60, relocation_offset,
                          0, len(relocations), 0, flags)
    result += raw
    for offset, target, kind in relocations:
        result += struct.pack("<IIH", offset, target, kind)
    result += struct.pack("<8sIhHBB", section_name, 0, 1, 0, 3, 1)
    result += bytes(18)  # Section definition must never count as a data symbol.
    result += struct.pack("<8sIhHBB", b"_data", 0, 1, 0, 3, 0)
    result += struct.pack("<8sIhHBB", b"_ref", 0, 0, 0, 2, 0)
    if next_symbol is not None:
        result += struct.pack("<8sIhHBB", b"_next", next_symbol, 1, 0, 2, 0)
    result += struct.pack("<I", 4)
    return result


def object_common(size=4, name="_data", typ=0):
    """A common allocation and an ordinary declaration, without data sections."""
    result = bytearray(struct.pack("<HHIIIHH", 0x14c, 0, 0, 20, 2, 0, 0))
    result += struct.pack("<8sIhHBB", name.encode(), size, 0, typ, 2, 0)
    result += struct.pack("<8sIhHBB", b"_ref", 0, 0, 0, 2, 0)
    result += struct.pack("<I", 4)
    return result


def object_code_labels(label_value=7, label_type=0, storage=6, second_section=3,
                       label_name=b"$LN20", relocation_type=6):
    """Two independent functions with duplicate labels referenced from data."""
    rawptr = 140
    relptr = rawptr + 40
    symptr = relptr + 20
    result = bytearray(struct.pack("<HHIIIHH", 0x14c, 3, 0, symptr, 7, 0, 0))
    for name, size, pointer, flags, count in (
            (b".data", 8, rawptr, 0xc0000040, 2),
            (b".text$f", 16, rawptr + 8, 0x60000020, 0),
            (b".text$g", 16, rawptr + 24, 0x60000020, 0)):
        result += struct.pack("<8sIIIIIIHHI", name, 0, 0, size, pointer,
                              relptr if count else 0, 0, count, 0, flags)
    result += struct.pack("<II", 3, 0xfffffffd) + b"\x90" * 32
    result += struct.pack("<IIH", 0, 3, relocation_type)
    result += struct.pack("<IIH", 4, 6, relocation_type)
    result += struct.pack("<8sIhHBB", b"_data", 0, 1, 0, 3, 0)
    for name, section in ((b"_f", 2), (b"_g", second_section)):
        result += struct.pack("<8sIhHBB", name, 2, section, 0x20, 2, 1)
        result += struct.pack("<IIIIH", 0, 12, 0, 0, 0)
        result += struct.pack("<8sIhHBB", label_name, label_value, section,
                              label_type, storage, 0)
    result += struct.pack("<I", 4)
    return result
