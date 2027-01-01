"""Print the object files in the original's link order.

The original's linker placed each compiland's code in command-line order, and it
keeps the first copy of a COMDAT (an inline function, a template, a vtable) in
that order too. So the link follows config/units.csv: an object goes where the
compiland that holds most of its mapped code starts (`our_files`). The table has
no row for vendored sources: they go where matching.json places their
first function. A unit that holds only data goes behind the unit that owns the data in front of most of its
own (`data_neighbours`). Any other object keeps its given order after the others.

    python3 tools/decomp-tools/decomp.py linkorder

An original can be linked from the game's own objects and a static library per module (`libraries` of the game),
searched in that order. This prints the source files of each part; annotated/link.py links them so. The linker takes a
member of a library when something first needs it, so inside a library its order comes from the references in the code, not
from this list.
"""
import argparse
import collections
import csv
import functools
import json
from pathlib import Path

from compare.coverage import LIBRARIES
import source.project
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
                stem = stem_of(unit)
                start = int(row["address"], 16)
                keys[stem] = min(start, keys.get(stem, start))
    code = min((keys[stem_of(unit)] for row in report["functions"] for unit in row.get("units") or () if unit.startswith(vendored)),
               default=None) if vendored else None
    for row in report["data"]:
        for unit in row.get("units") or ():
            if vendored and code and unit.startswith(vendored):  # A table without code of its own: any place in its library does.
                keys.setdefault(stem_of(unit), code)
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


def stem_of(unit):
    """A source file below src/ without its suffix."""
    return str(Path(unit).with_suffix("")).removeprefix("src/")


def ordered(units, keys):
    def key(item):
        index, unit = item
        stem = stem_of(unit)
        return (0, keys[stem], index) if stem in keys else (1, 0, index)
    return [unit for _, unit in sorted(enumerate(units), key=key)]


def library_of(unit, keys):
    """The static library that holds a source file, or None for the game's own objects: the one whose code covers its address."""
    game, stem = project.game, stem_of(unit)
    return game.library_of_unit.get(stem) or next(
        (name for name, start in reversed(game.libraries.items()) if start <= keys.get(stem, 0)), None)


def parts(units):
    """{static library, None for the objects that are linked themselves: its source files in link order}."""
    keys, out = source_keys(), {}
    for unit in ordered(units, keys):
        out.setdefault(library_of(unit, keys), []).append(unit)
    return out


def main(argv=None):
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args(argv)
    game = project.game
    found = parts([unit for unit in source.project.units() if not unit.startswith(game.not_linked)]
                  + [path.relative_to(game.root).as_posix() for path in game.vendored_units()])
    for name in (None, *game.libraries):
        print(f"{name or 'the program'}:", *found.get(name, ()), sep="\n    ")
