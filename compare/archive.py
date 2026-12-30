"""The object files of a Microsoft static library (.lib), ready for binary.COFF's comparisons."""
from pathlib import Path
import struct

EH_FUNCLET_PREFIXES = ("__catch$", "__unwindfunclet$", "__ehhandler$", "__tryend$")
SIGNATURE = b"VC20XC00"


def archive_members(path):
    """Yield (index, member name, bytes) for each object in an MS COFF archive."""
    data = Path(path).read_bytes()
    if data[:8] != b"!<arch>\n":
        raise ValueError(f"{path}: not an archive")
    offset, longnames, index = 8, b"", 0
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        name = header[:16].decode("latin-1").strip()
        size = int(header[48:58].strip(b" \0"))
        body = data[offset + 60:offset + 60 + size]
        if name == "//":
            longnames = body
        elif name != "/":
            if name.startswith("/") and name[1:].isdigit():
                start = int(name[1:])
                end = longnames.find(b"\0", start)
                name = longnames[start:end if end >= 0 else None].decode("latin-1")
            else:
                name = name.rstrip("/")
            yield index, name, body
            index += 1
        offset += 60 + size + (size & 1)


def localize_statics(obj, archive, index):
    """Give file-local symbols of a runtime member names that are unique across archives.

    String literals, static data, section symbols and static functions reuse the
    same names in many members; the prefix lets each be bound to its own address.
    """
    prefix = f"{Path(archive).stem}#{index:05d}:"
    for symbol in obj.symbols:
        if symbol["storage_class"] == 3 and symbol["name"] and not symbol["name"].startswith(prefix):
            symbol["local_name"] = symbol["name"]
            symbol["name"] = prefix + symbol["name"]
    return obj


def assembler_extents(obj, prefix=""):
    """Give procedures in sections without a compiler TotalSize their COFF extent.

    MASM emits no function TotalSize, and one section holds several procedures
    (memcpy's helpers, `_CIsin`/`_sin`, `_ftol2`/`_ftol2_sse`). Each function-typed
    or public label extends to the next such label or the section end, which is
    exactly how the linker lays the section out. A sole procedure keeps its
    section-end extent, public labels inside it included. Code before the first
    label is MASM's segment-start symbol `$$000000`'s, up to that label. Any
    compiler TotalSize disables this.

    The compiler emits no TotalSize around C++ EH funclets either. A `.text$x`
    section of unwind funclets followed by the `__ehhandler$` gets the same
    label-to-label extents; Visual C++ 2003 calls such a funclet `$L` and a number. A function whose own section also holds its
    `__catch$` blocks (`std::string::_Copy`, `CallUnexpected`, nothrow `new`)
    extends over the whole section, as the linker places it; the catch labels
    stay interior entry points without an extent of their own.

    exsup3.obj has the eight letters VC20XC00 in front of its first function, which debuggers look for. In Visual C++ 2003
    no symbol names them, so they get the name that MASM's segment start has in 2005.
    """
    for index, section in enumerate(obj.sections, 1):
        if not section["characteristics"] & 0x20 or not section["raw_size"] or not section["raw_offset"]:
            continue
        labels = [s for s in obj.symbols
                  if s["section"] == index and s["name"] and s["storage_class"] in (2, 3)
                  and (s["type"] & 0x20 or s["storage_class"] == 2)]
        named = any(s["section"] == index and s.get("local_name", s["name"]) == "$$000000" for s in obj.symbols)
        if labels and prefix and not named and obj.data[section["raw_offset"]:][:min(s["value"] for s in labels)] == SIGNATURE:
            obj.symbols.append({**labels[0], "name": prefix + "$$000000", "local_name": "$$000000", "value": 0, "type": 0x20,
                                "storage_class": 3, "aux": [struct.pack("<IIIIH", 0, len(SIGNATURE), 0, 0, 0)]})
        if not labels or any(s["aux"] for s in labels):
            continue
        names = (*EH_FUNCLET_PREFIXES, "$L") if section["name"] == ".text$x" else EH_FUNCLET_PREFIXES
        funclets = [s for s in labels if s.get("local_name", s["name"]).startswith(names)]
        parents = [s for s in labels if s not in funclets]
        if funclets and parents:
            interior = all(s.get("local_name", s["name"]).startswith(("__catch$", "__tryend$")) for s in funclets)
            if interior and len(parents) == 1 and parents[0]["type"] & 0x20 and parents[0]["value"] == 0 \
                    and all(s["value"] > 0 for s in funclets):
                parents[0]["aux"] = [struct.pack("<IIIIH", 0, section["raw_size"], 0, 0, 0)]
                parents[0]["procedure_extent"] = True
            continue
        procedures = [s for s in labels if s["type"] & 0x20]
        first = min(s["value"] for s in labels)
        lead = [s for s in obj.symbols if s["section"] == index and s["storage_class"] == 3
                and s.get("local_name") == "$$000000" and s["value"] == 0]
        if first > 0 and lead:
            # Code before the first procedure (strchr.asm's `found_bx` exit, 87tran.asm's
            # code before `_fFEXP`) belongs to no label but MASM's segment-start symbol.
            lead[0]["type"] |= 0x20
            lead[0]["aux"] = [struct.pack("<IIIIH", 0, first, 0, 0, 0)]
            lead[0]["procedure_extent"] = True
            if len(procedures) == 1:
                procedures[0]["aux"] = [struct.pack("<IIIIH", 0, section["raw_size"] - procedures[0]["value"], 0, 0, 0)]
                procedures[0]["procedure_extent"] = True
        if len(procedures) == 1:
            continue  # a sole procedure already extends to the section end, public labels included
        starts = sorted({s["value"] for s in labels})
        for symbol in labels:
            position = starts.index(symbol["value"])
            end = starts[position + 1] if position + 1 < len(starts) else section["raw_size"]
            symbol["type"] |= 0x20
            symbol["aux"] = [struct.pack("<IIIIH", 0, end - symbol["value"], 0, 0, 0)]
            symbol["procedure_extent"] = True
    return obj


def prepare_member(obj, archive, index):
    """Localized statics and assembler procedure extents of one archive member."""
    return assembler_extents(localize_statics(obj, archive, index), f"{Path(archive).stem}#{index:05d}:")
