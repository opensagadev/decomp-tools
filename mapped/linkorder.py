"""Print the object files in the original's link order.

The original's linker placed each compiland's code in command-line order, and it
keeps the first copy of a COMDAT (an inline function, a template, a vtable) in
that order too. So the link follows config/units.csv: an object goes where the
compiland that holds most of its mapped code starts (`our_files`). The table has
no row for vendored sources: they go where matching.json places their
first function. A unit that holds only data goes behind the unit that owns the data in front of most of its
own (`data_neighbours`). Any other object keeps its given order after the others.

    python3 tools/decomp-tools/decomp.py linkorder build/obj/a.obj build/obj/b.obj ...

An original can be linked from the game's own objects and a static library per module (`libraries` of the game),
searched in that order. `--program` prints the objects that are linked themselves, `--library NAME` the members of
one library, and `--libraries` the library names. The linker takes a member when something first needs it, so inside
a library its order comes from the references in the code, not from this list.
"""
import argparse
import collections
import csv
import functools
import json
from pathlib import Path

from compare.coverage import LIBRARIES
from vc8 import project

from .symbols import unit_of


@functools.cache
def source_keys(units=None, report=None):
    """The original's address for each unit, by the path of its object without the suffix; sorts in link order."""
    game = project.game
    units = units or game.root / "config/units.csv"
    best = {}
    with open(units, newline="") as handle:
        for row in csv.DictReader(handle):
            start = int(row["start"], 16)
            for entry in row["our_files"].split():
                path, _, size = entry.rpartition(":")
                size = int(size)
                stem = str(Path(path).with_suffix(""))
                if stem not in best or size > best[stem][1] or (size == best[stem][1] and start < best[stem][0]):
                    best[stem] = (start, size)
    keys = {stem: start for stem, (start, _) in best.items()}
    vendored = tuple(folder + "/" for folder in game.vendored)
    report = json.loads(Path(report or game.root / "matching.json").read_text()) if report or not game.symbols_have_units else mapped_rows()
    for row in report["functions"]:
        for unit in row.get("units") or ():
            if unit.startswith(vendored):
                stem = stem_of(game.object_path(unit))
                start = int(row["address"], 16)
                keys[stem] = min(start, keys.get(stem, start))
    for row in report["data"]:
        for unit in row.get("units") or ():
            if unit.startswith(vendored) and game.vendored_library:  # A table without code of its own: any place in the library does.
                keys.setdefault(stem_of(game.object_path(unit)), game.libraries[game.vendored_library])
    return keys | {stem: keys[before] + 1 for stem, before in data_neighbours(report["data"], keys).items()}


def mapped_rows():
    """What source_keys() reads of matching.json, from a symbol map that has the unit of each row."""
    low, high = project.game.text_range()
    out = {"functions": [], "data": []}
    for row in project.game.inventory():
        if row["address"] and (unit := unit_of(row)):
            kind = "functions" if low <= row["address"] < high else "data"
            out[kind].append({"address": f"{row['address']:#010x}", "units": [f"src/{unit}"]})
    return out


def data_neighbours(data, keys):
    """The unit to link each data-only unit behind: the one that owns the data in front of more than half of
    its symbols in the original. `data` are matching.json rows, `keys` holds the units with code."""
    before = collections.defaultdict(collections.Counter)
    last = None
    for row in sorted((row for row in data if row.get("address") and len(row.get("units") or ()) == 1),
                      key=lambda row: int(row["address"], 16)):
        unit = row["units"][0]
        if unit.startswith(LIBRARIES):
            continue
        stem = str(Path(unit).with_suffix("")).removeprefix("src/")
        if stem in keys:
            last = stem
        elif last:
            before[stem][last] += 1
    votes = {stem: (*counts.most_common(1)[0], counts.total()) for stem, counts in before.items()}
    return {stem: unit for stem, (unit, count, total) in votes.items() if 2 * count > total}


def stem_of(obj):
    parts = Path(obj).with_suffix("").parts
    return "/".join(parts[parts.index("obj") + 1:]) if "obj" in parts else str(Path(obj).with_suffix(""))


def ordered(objects, keys):
    def key(item):
        index, obj = item
        stem = stem_of(obj)
        return (0, keys[stem], index) if stem in keys else (1, 0, index)
    return [obj for _, obj in sorted(enumerate(objects), key=key)]


def library_of(address):
    """The static library whose code covers an address of the original, or None for the game's own objects."""
    return next((name for name, start in reversed(project.game.libraries.items()) if start <= address), None)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    part = parser.add_mutually_exclusive_group()
    part.add_argument("--program", action="store_true", help="Only the objects that are linked themselves")
    part.add_argument("--library", choices=project.game.libraries, help="Only the members of this static library")
    part.add_argument("--libraries", action="store_true", help="Print the library names in link order")
    parser.add_argument("objects", nargs="*")
    args = parser.parse_args(argv)
    if args.libraries:
        print(" ".join(project.game.libraries))
        return
    keys = source_keys()
    objects = ordered(args.objects, keys)
    if args.program or args.library:
        objects = [obj for obj in objects if library_of(keys.get(stem_of(obj), 0)) == args.library]
    print(" ".join(objects))
