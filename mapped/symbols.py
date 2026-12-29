"""The symbol map of a game: one row per function and variable, `address,symbol,size,ctype`, sorted by address.

A name is the linker's. `UNIT:NAME` is the copy of a file-local name that the source file UNIT has. A fifth column, `unit`,
is there in a game that keeps no addresses in its source: the file a name with external linkage is defined in. For a
library's function or variable it is the archive and the object in it: `libcmt.lib:freea.obj` (library_of).
"""
import bisect
from collections import defaultdict
import csv
import os
from pathlib import Path
import re

from compare.archive import archive_members
from compare.coverage import covered_bytes, number
from vc8.coff import steady

FIELDS = ("address", "symbol", "size", "ctype")
WITH_UNIT = (*FIELDS, "unit")


def source_name(symbol):
    """The name a function's linker name has in the source, without its class."""
    symbol = symbol.rpartition(":")[2]
    return symbol[1:].split("@")[0] if symbol.startswith("?") else symbol.lstrip("_").split("@")[0]


def load(path, units=False):
    """The rows of a symbol map, checked; units: it may have the fifth column. An address of None is a function that the original only has inlined."""
    path = Path(path)
    with path.open(newline="") as stream:
        reader = csv.DictReader((line for line in stream
                                 if line.strip() and not line.lstrip().startswith(("#", "//"))),
                                skipinitialspace=True)
        reader.fieldnames = [name.strip() for name in (reader.fieldnames or [])]
        if tuple(reader.fieldnames) not in ((FIELDS, WITH_UNIT) if units else (FIELDS,)):
            raise ValueError(f"{path}: required columns: {', '.join(FIELDS)}")
        records, keys = [], set()
        for line, row in enumerate(reader, 2):
            if None in row or any(v is None for v in row.values()):
                raise ValueError(f"{path}:{line}: incorrect column count")
            row = {k: v.strip() for k, v in row.items()}
            if row["address"] == "inlined" and row["size"]:
                raise ValueError(f"{path}:{line}: inlined symbols must have a blank size")
            try:
                address = None if row["address"] == "inlined" else int(row["address"], 16)
                size = (int(row["size"], 16 if row["size"].lower().startswith("0x") else 10)
                        if row["size"] else None)
            except ValueError as error:
                raise ValueError(f"{path}:{line}: invalid address or size") from error
            if address is not None and (not 0 < address <= 0xffffffff or (size is not None and
                    (size <= 0 or address + size > 0x100000000))):
                raise ValueError(f"{path}:{line}: invalid 32-bit extent")
            if not row["symbol"]:
                raise ValueError(f"{path}:{line}: a linker name is required")
            key = (address, row["symbol"])
            if key in keys:
                raise ValueError(f"{path}:{line}: duplicate symbol entry")
            keys.add(key)
            records.append(dict(row, address=address, size=size))
    if not records:
        raise ValueError(f"{path}: empty symbol map")
    if records != sorted(records, key=lambda r: (r["address"] is None, r["address"] or 0,
                                                r["symbol"] if r["address"] is None else "")):
        raise ValueError(f"{path}: keep symbols sorted by original address, "
                         "followed by inlined symbols sorted by linker name")
    return records


def bindings_for(records):
    """Leave names with multiple original addresses unresolved; never guess."""
    choices = {}
    for record in records:
        if record["address"] is None:
            continue
        choices.setdefault(record["symbol"], set()).add(record["address"])
    return {symbol: next(iter(addresses)) for symbol, addresses in choices.items()
            if len(addresses) == 1}


def unit_statics(records):
    """{unit: {local name}} of the file-local names that the map gives per unit.

    A header's static function or data is compiled into every unit that includes it, under one local name. A row named
    `game/menu.cpp:?VecSet@@YAXPAUVec@@MMMM@Z` binds that unit's copy to its own address.
    """
    names = {}
    for record in records:
        unit, separator, local = record["symbol"].partition(":")
        if separator and unit.endswith((".c", ".cpp")) and "#" not in unit:
            names.setdefault("src/" + unit, set()).add(local)
    return names


def localize(obj, unit, statics):
    """Qualify the file-local symbols of one compiled unit that the map names per unit (`unit_statics`)."""
    unit = Path(unit).as_posix()
    if not unit.startswith("src/"):
        unit = "src/" + unit
    wanted = statics.get(unit)
    if wanted:
        prefix = unit[len("src/"):] + ":"
        for symbol in obj.symbols:
            if symbol["storage_class"] == 3 and symbol["name"] in wanted:
                symbol["local_name"] = symbol["name"]
                symbol["name"] = prefix + symbol["name"]
    return obj


class DefinitionIndex:
    """Index one fixed set of loaded objects for a single analysis.

    Definitions retain their original dictionaries. Rebuild the index after any
    object or symbol mutation, or when starting a new compile/map analysis.
    Ambiguous definitions remain errors only when their exact name is queried.
    """

    def __init__(self, objects):
        self.entries = {}
        for unit, obj in sorted(objects.items()):
            local = {}
            for definition in obj.defined_symbols():
                local.setdefault(definition['name'], []).append(definition)
            for name, definitions in local.items():
                self.entries.setdefault(name, []).append((unit, obj, tuple(definitions)))

    def add_library(self, unit, obj, names):
        """Index only the accepted functions of a runtime archive member."""
        wanted = set(names)
        for definition in obj.defined_symbols():
            if definition["name"] in wanted:
                self.entries.setdefault(definition["name"], []).append((unit, obj, (definition,)))

    def definitions_for(self, symbol):
        found = []
        for unit, obj, definitions in self.entries.get(symbol, ()):
            if len(definitions) > 1:
                raise ValueError(f"Ambiguous linker name {symbol!r} in {unit}")
            found.append((unit, obj))
        return found

    def kinds_for(self, symbol):
        # Use exactly the same duplicate validation before code/data grouping.
        self.definitions_for(symbol)
        return {bool(definition['type'] & 0x20)
                for _, _, definitions in self.entries.get(symbol, ())
                for definition in definitions}


def definitions_for(objects, symbol):
    """Find every defining object; one object's duplicate definitions are ambiguous."""
    found = []
    for unit, obj in sorted(objects.items()):
        definitions = [s for s in obj.defined_symbols() if s["name"] == symbol]
        if len(definitions) > 1:
            raise ValueError(f"Ambiguous linker name {symbol!r} in {unit}")
        if definitions:
            found.append((unit, obj))
    return found


def external_symbols(pe, records, objects, definition_index=None):
    """Identify mapped IAT slots/import thunks from retail metadata, excluding code reconstruction.

    The CSV names remain reconstruction aliases; PE import identities are retained
    separately. External declarations may produce references, never definitions.
    """
    imports = {item["address"]: item for item in pe.imports()}
    result = {}
    for record in records:
        va, name = record["address"], record["symbol"]
        if va is None:
            continue
        slot = va if va in imports else pe.import_thunk(va)
        if slot not in imports:
            continue
        kind, size = ("import slot", 4) if va in imports else ("import thunk", 6)
        if record["size"] != size:
            raise ValueError(f"External {kind} {name!r} at {va:#x} must have size {size}")
        definitions = (definition_index.definitions_for(name) if definition_index is not None
                       else definitions_for(objects, name))
        if definitions:
            units = ", ".join(unit for unit, _ in definitions)
            raise ValueError(f"External {kind} {name!r} has a compiled definition in {units}; "
                             "keep external symbols declaration-only")
        imported = imports[slot]
        result[(va, name)] = {"symbol": name, "address": f"0x{va:08x}", "size": size,
                              "kind": kind, "dll": imported["dll"],
                              "import_name": imported["name"], "ordinal": imported["ordinal"],
                              "iat_address": f"0x{slot:08x}"}
    return result


LITERAL_NAME = re.compile(r"\?\?_C@_([01])(?:([0-9])|([A-P]+)@)([A-P]{0,8})@")


def _from_letters(text):
    value = 0
    for char in text:
        value = value * 16 + ord(char) - 65
    return value


def parse_literal_name(symbol):
    """(wide, byte length, CRC) that an MSVC ??_C@ string literal name encodes, or None."""
    match = LITERAL_NAME.match(symbol)
    if not match:
        return None
    length = int(match.group(2)) + 1 if match.group(2) else _from_letters(match.group(3))
    return bool(int(match.group(1))), length, _from_letters(match.group(4))


def derived_size(symbol):
    """The byte size a compiler-generated constant name proves (??_C@, __real@, __xmm@), or None."""
    literal = parse_literal_name(symbol)
    if literal:
        return literal[1]
    match = re.fullmatch(r"__real@([0-9a-f]{8}|[0-9a-f]{16})|__xmm@([0-9a-f]{32})", symbol)
    return len(match.group(1) or match.group(2)) // 2 if match else None


def address_namer(records):
    """name(address): the first symbol at the address, `symbol+0xN` inside a sized one, else the address."""
    exact, starts, spans = {}, [], []
    for record in records:
        address = record["address"]
        if address is None:
            continue
        name = source_name(record["symbol"].lstrip("@")) or record["symbol"]
        if address not in exact:
            exact[address] = name
            if record["size"]:
                starts.append(address)
                spans.append((address, record["size"], name))

    def name(address):
        if address in exact:
            return exact[address]
        index = bisect.bisect_right(starts, address) - 1
        if index >= 0 and address < spans[index][0] + spans[index][1]:
            return f"{spans[index][2]}+0x{address - spans[index][0]:x}"
        return f"0x{address:08x}"
    return name


def map_errors(records, target):
    """Validate known original extents using the committed PE boundaries."""
    image_start = number(target["image_base"])
    image_end = image_start + number(target["image_size"])
    text_start = number(target["text_va"])
    text_end = text_start + number(target["text_size"])
    if not 0 < image_start < image_end <= 0x100000000:
        raise ValueError("Configured target image has an invalid 32-bit extent")
    if not image_start <= text_start < text_end <= image_end:
        raise ValueError("Configured .text extent is outside the target image")
    errors = []
    for row in records:
        address, size = row["address"], row["size"]
        if address is None:
            if size is not None:
                errors.append(f"{row['symbol']!r}: inlined symbols must have a blank size")
            continue
        end = address + (size or 1)
        context = f"{row['symbol']!r} at {address:#010x}"
        if not image_start <= address < end <= image_end:
            errors.append(f"{context}: mapped extent is outside the original image")
        if ((address < text_start < end) or (address < text_end < end)):
            errors.append(f"{context}: mapped extent crosses an original .text boundary")
        proven = derived_size(row["symbol"])
        if size is not None and proven is not None and size != proven:
            errors.append(f"{context}: size {size} contradicts the {proven} bytes its constant name encodes")
    return errors


def mapping_progress(records, target, member_ranges=()):
    """Coverage of the full preferred image VA range, including unimplemented symbols."""
    errors = map_errors(records, target)
    if errors:
        raise ValueError("Invalid mapping coverage: " + "; ".join(errors))
    member_ranges = list(member_ranges)
    image, text = number(target["image_base"]), number(target["text_va"])
    for start, size in member_ranges:
        if (type(start) is not int or type(size) is not int or size <= 0
                or not image <= start < start + size <= image + number(target["image_size"])
                or start < text + number(target["text_size"]) and start + size > text):
            raise ValueError("Invalid named-member coverage range")
    total = number(target["image_size"])
    mapped = covered_bytes([*( (row["address"], row["size"]) for row in records
                               if row["address"] is not None and row["size"]),
                            *member_ranges])
    return {"image_bytes": total, "mapped_bytes": mapped, "mapping_percent": 100 * mapped / total}


def section_mapping_progress(records, target, sections, member_ranges=(), padding_ranges=()):
    """Known symbol bytes against code/data section storage, not unknown symbol sizes.

    `padding_ranges` are proven alignment fill between known extents (see
    compare/coverage.py). They are never symbol bytes; they are reported separately
    as `mapping_<kind>_with_padding_*` so the badges can count every byte whose
    nature is known while `mapping_<kind>_*` stays the symbol-only number.

    Split data into file-backed storage and zero-fill (including BSS merged into
    .data). Raw file-alignment tails beyond VirtualSize are not image storage.
    Resource/relocation metadata, headers and inter-section gaps are excluded.
    Retain the original virtual-storage totals for report compatibility only.
    """
    records, member_ranges = list(records), list(member_ranges)
    mapping_progress(records, target, member_ranges)
    image = number(target["image_base"])
    image_end = image + number(target["image_size"])
    ranges = [(r["address"], r["size"]) for r in records
              if r["address"] is not None and r["size"]]
    ranges.extend(member_ranges)
    selected, occupied = [], []
    storage_totals = {kind: 0 for kind in ("file_backed_data", "zero_fill_data")}
    storage_mapped = dict(storage_totals)
    storage_padded = dict(storage_totals)
    padding_ranges = list(padding_ranges)

    def known(lower, upper, extra=()):
        return covered_bytes((max(lower, a), min(upper, a + n) - max(lower, a))
                             for a, n in [*ranges, *extra] if a < upper and a + n > lower)
    for section in sections:
        flags = section["characteristics"]
        size, rva, raw = section["virtual_size"], section["virtual_address"], section["raw_size"]
        if any(type(v) is not int or v < 0 for v in (flags, size, rva, raw)):
            raise ValueError("Invalid original section coverage extent")
        if not size:
            continue
        start, end = image + rva, image + rva + size
        if not image <= start < end <= image_end:
            raise ValueError("Original section coverage is outside the image")
        if any(start < b and end > a for a, b in occupied):
            raise ValueError("Original section coverage ranges overlap")
        occupied.append((start, end))
        if section["name"] in (".rsrc", ".reloc"):
            continue
        kind = "code" if flags & 0x20 else "data" if flags & 0xc0 else None
        if kind is None:
            continue
        clipped = [(max(start, a), min(end, a + n) - max(start, a))
                   for a, n in ranges if a < end and a + n > start]
        entry = dict(name=section["name"], kind=kind, address=hex(start),
                     size=size, mapped_bytes=covered_bytes(clipped))
        if padding_ranges:
            entry["padding_bytes"] = known(start, end, padding_ranges) - entry["mapped_bytes"]
        if kind == "data":
            boundary = start + min(raw, size)
            for storage, lower, upper in (("file_backed_data", start, boundary),
                                          ("zero_fill_data", boundary, end)):
                count = covered_bytes((max(lower, a), min(upper, a + n) - max(lower, a))
                                      for a, n in ranges if a < upper and a + n > lower)
                storage_totals[storage] += upper - lower
                storage_mapped[storage] += count
                storage_padded[storage] += known(lower, upper, padding_ranges) if padding_ranges else count
                entry[f"{storage}_bytes"] = upper - lower
                entry[f"mapped_{storage}_bytes"] = count
        selected.append(entry)
    totals = {kind: sum(s["size"] for s in selected if s["kind"] == kind)
              for kind in ("code", "data")}
    mapped = {kind: sum(s["mapped_bytes"] for s in selected if s["kind"] == kind)
              for kind in ("code", "data")}
    code_sections = [s for s in selected if s["kind"] == "code"]
    if (len(code_sections) != 1 or
            number(code_sections[0]["address"]) != number(target["text_va"]) or
            totals["code"] != number(target["text_size"]) or not totals["data"]):
        raise ValueError("Section coverage requires the configured .text and data storage")
    result = dict(mapping_denominator="code_and_data_section_virtual_sizes",
                  mapping_sections=selected,
                  mapping_known_size_symbols=sum(r["address"] is not None and bool(r["size"]) for r in records),
                  mapping_unknown_size_symbols=sum(r["address"] is not None and r["size"] is None for r in records))
    totals["code_data"] = totals["code"] + totals["data"]
    mapped["code_data"] = mapped["code"] + mapped["data"]
    for kind in ("code", "data", "code_data"):
        result[f"mapping_{kind}_bytes"] = mapped[kind]
        result[f"mapping_{kind}_total_bytes"] = totals[kind]
        result[f"mapping_{kind}_percent"] = 100 * mapped[kind] / totals[kind]
    for kind in storage_totals:
        result[f"mapping_{kind}_bytes"] = storage_mapped[kind]
        result[f"mapping_{kind}_total_bytes"] = storage_totals[kind]
        result[f"mapping_{kind}_percent"] = (100 * storage_mapped[kind] / storage_totals[kind]
                                             if storage_totals[kind] else 0.0)
    if padding_ranges:
        padded = {"code": sum(s["mapped_bytes"] + s["padding_bytes"] for s in code_sections), **storage_padded}
        totals.update(storage_totals)
        for kind, count in padded.items():
            result[f"mapping_{kind}_with_padding_bytes"] = count
            result[f"mapping_{kind}_with_padding_percent"] = 100 * count / totals[kind] if totals[kind] else 0.0
    return result


class Map:
    """The rows of a symbol file by name. A unit is a source file's path under src/."""

    def __init__(self, rows):
        self.rows = rows
        self.at, self.copies = defaultdict(set), defaultdict(set)
        self.unit = {row["symbol"]: row["unit"] for row in rows if row.get("unit") and not library_of(row)}
        self.sized = {(row["address"], row["symbol"]) for row in rows if row["size"]}
        for row in rows:
            unit, _, name = row["symbol"].rpartition(":")
            self.at[row["symbol"]].add(row["address"])
            if unit:
                self.copies[name].add(row["address"])

    def addresses(self, unit, name, static):
        """The addresses of a name as `unit` uses it."""
        name = steady(name)
        return self.at.get(f"{unit}:{name}" if static else name, set())

    def candidates(self, unit, name, static, function):
        """The addresses that `unit` may mean by a name. A call to a file-local function may go to any copy of it: a file
        of ours can hold the code of several original ones, each with its own."""
        copies = self.copies.get(steady(name), set()) if function else set()
        return copies if static and copies else self.addresses(unit, name, static) or copies

    def code(self, unit, name, static):
        """The addresses where the original has the function that `unit` defines by this name. A row without a size is
        no such place: the file only calls the function there, by a declaration or a body of its own."""
        return {a for a in self.addresses(unit, name, static) if (a, f"{unit}:{steady(name)}" if static else steady(name)) in self.sized}

    def owners(self, units):
        """{external function: the unit it counts for}, from units: {unit: [(name, static)]} of the functions each defines.
        A header's function is compiled into every unit that uses it, and the linker keeps one. The unit it came from is
        the one its row names, or else the one that has the code beside it."""
        where, alone = defaultdict(set), []
        for unit, functions in units.items():
            for name, static in functions:
                if static:
                    alone += ((address, unit) for address in self.code(unit, name, True))
                elif self.code(unit, name, False):
                    where[name].add(unit)
        alone = sorted(alone + [(a, next(iter(u))) for name, u in where.items() if len(u) == 1 for a in self.at[steady(name)]])
        out = {}
        for name, candidates in where.items():
            if len(candidates) == 1:
                out[name] = next(iter(candidates))
                continue
            if (unit := self.unit.get(steady(name))) in candidates:
                out[name] = unit
                continue
            address = min(self.at[steady(name)])
            near = [(abs(a - address), unit) for a, unit in _around(alone, address, candidates)]
            out[name] = min(near)[1] if near else min(candidates)
        return out


def _around(placed, address, units):
    """The nearest entry of placed, [(address, unit)] sorted, on each side of address that is one of units."""
    at = bisect.bisect_left(placed, (address, ""))
    for side in (reversed(placed[:at]), placed[at:]):
        if (found := next((p for p in side if p[1] in units), None)) is not None:
            yield found


def problems(rows):
    """What keeps the rows from being one layout: [(kind, text)]."""
    names, places, out = defaultdict(set), defaultdict(set), []
    for row in rows:
        names[row["address"]].add(row["symbol"])
        places[row["symbol"]].add(row["address"])
    out += [("two names", f"{address:#010x} is {' and '.join(sorted(found))}")
            for address, found in sorted(names.items()) if len(found) > 1]
    out += [("two addresses", f"{name} is at {' and '.join(f'{a:#010x}' for a in sorted(found))}")
            for name, found in sorted(places.items()) if len(found) > 1]
    sizes = defaultdict(int)
    for row in rows:
        sizes[row["address"]] = max(sizes[row["address"]], row["size"] or 0)
    order = sorted(sizes)
    for i, address in enumerate(order):
        inside = order[i + 1:bisect.bisect_left(order, address + sizes[address])]
        if inside:
            more = f" and {len(inside) - 1} more" if len(inside) > 1 else ""
            out.append(("overlap", f"{address:#010x} {min(names[address])} has {sizes[address]} bytes, so it runs into "
                                   f"{inside[0]:#010x} {min(names[inside[0]])}{more}"))
    return out


def library_of(row):
    """(archive, object) of a library's function or variable, or None."""
    archive, separator, member = (row.get("unit") or "").rpartition(":")
    return (archive, member) if separator else None


def member_name(path):
    """How a row calls an object of an archive, whose own name for it is a path on the machine that built it."""
    return path.replace("\\", "/").rpartition("/")[2]


def library_entries(rows, archive_path):
    """[{"archive", "index", "member", "symbols"}] of the archive members that rows name; archive_path(archive): its file."""
    wanted = defaultdict(lambda: defaultdict(list))
    for row in rows:
        if place := library_of(row):
            wanted[place[0]][place[1]].append(row["symbol"])
    out = []
    for archive, members in sorted(wanted.items()):
        for index, path, body in archive_members(archive_path(archive)):
            names = members.get(member_name(path), ())
            # an archive can have several objects of one name; `ARCHIVE#INDEX:NAME` is file-local in one of them
            if here := [name for name in names if (name.startswith(f"{Path(archive).stem}#{index:05d}:") if "#" in name
                                                   else name.encode() in body)]:
                out.append({"archive": archive, "index": index, "member": path, "symbols": here})
                members[member_name(path)] = [name for name in names if name not in here]
        if missing := [(member, names) for member, names in members.items() if names]:
            raise ValueError(f"{archive} has no object {missing[0][0]} with {missing[0][1][0]}, which the symbol file names")
    return out


def unit_of(row):
    """The source file of a row, or "": then no file of ours defines it."""
    unit = row["symbol"].rpartition(":")[0]
    if "#" in unit or library_of(row):  # `libcmt#00150:NAME` is the file-local NAME of an archive's object
        return ""
    return unit or row.get("unit") or ""


def differences(rows, wanted):
    """[(address, symbol, what is wrong)] in rows, where wanted is what they should be."""
    have, want = ({(r["address"], r["symbol"]): (r["size"], unit_of(r)) for r in some} for some in (rows, wanted))
    moved = defaultdict(set)
    for address, symbol in have:
        moved[symbol].add(address)
    out = []
    for key in sorted(have.keys() | want.keys(), key=lambda key: (key[0] or 0, key[1])):  # an inlined one has no address
        address, symbol = key
        if key not in have:
            old = ", ".join("inlined" if a is None else f"{a:#010x}" for a in sorted(moved[symbol], key=lambda a: a or 0))
            out.append((*key, f"the file has it at {old}" if old else "the file has no row for it"))
        elif key not in want:
            out.append((*key, "src/ does not give this name to this address"))
        elif have[key][0] != want[key][0]:
            out.append((*key, f"has {want[key][0] or 'no known'} bytes, the file says {have[key][0] or 'none'}"))
        elif have[key][1] != want[key][1]:
            out.append((*key, f"is defined in {want[key][1] or 'no file'}, the file says {have[key][1] or 'none'}"))
    return out


def write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(f"{path.name}.{os.getpid()}")
    with part.open("w", newline="") as stream:
        out = csv.writer(stream, lineterminator="\n")
        fields = WITH_UNIT if any("unit" in r for r in rows) else FIELDS
        out.writerow(fields)
        out.writerows(("inlined" if r["address"] is None else f"{r['address']:#010x}", r["symbol"], r["size"] or "", *(r.get(f) or "" for f in fields[3:])) for r in rows)
    os.replace(part, path)
