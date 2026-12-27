"""Where each original source file starts in the code, and which of our files hold its functions.

    units                 every start found, with the file named there and ours
    units 0xADDR ...      only the original files these addresses are in
    units --across        our files that hold functions from both sides of a start: more than one original file, or too
                          much in one place

Reads the exe (compare/units.py says what gives a start away). Not every file has a sign, so what stands between two starts
is one original file or several. A path after `=` is a `__FILE__` string that the code there refers to.
"""
import argparse
import bisect
from collections import Counter

import progress
from compare import units
from compare.binary import PE


def functions():
    """[(address, size, name)] of the game's functions, sorted."""
    rows = (line.split("\t") for line in progress.FUNCS.read_text().splitlines() if not line.startswith("#"))
    return sorted((int(address, 16), int(size), name) for address, size, name, *_ in rows)


def starts(pe, known):
    """[(address, marker)] of the game's code, sorted; each range of it starts with one that has no marker."""
    section = next(s for s in pe.sections if s["name"] == ".text")
    base = pe.image_base + section["virtual_address"]
    text = pe.data[section["raw_offset"]:section["raw_offset"] + section["raw_size"]]
    pieces = units.text_pieces(text, base, known)
    found = units.marker_clusters(text, base, pieces, units.helper_patterns(text, base, pieces))
    found = {address: marker for address, marker in found.items() if any(a <= address < b for a, b in progress.GAME)}
    return sorted(({a: "" for a, _ in progress.GAME} | found).items())


def ours():
    """{address: our file} of every annotated function."""
    return {int(address, 16): name for name, text in progress.sources() for _, address in progress.ANNOT.findall(text)}


def shown(path):
    return path.replace(progress.BUILT_AT, "").replace("\\", "/").removeprefix("./")


def main(argv):
    parser = argparse.ArgumentParser(prog="units", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("addresses", nargs="*", type=lambda text: int(text, 16))
    parser.add_argument("--across", action="store_true")
    args = parser.parse_args(argv)
    pe, known = PE(progress.EXE), functions()
    found = starts(pe, known)
    at = [address for address, _ in found]

    def place(address):
        return max(bisect.bisect_right(at, address) - 1, 0)

    files, paths = [Counter() for _ in found], [set() for _ in found]
    for address, name in ours().items():
        files[place(address)][name] += 1
    for address, names in units.source_paths(pe, known).items():
        paths[place(address)] |= set(map(shown, names))
    if args.across:
        spans = {}
        for index, held in enumerate(files):
            for name, count in held.items():
                spans.setdefault(name, []).append((found[index][0], count))
        spans = {name: places for name, places in spans.items() if len(places) > 1}
        for name, places in sorted(spans.items(), key=lambda item: -len(item[1])):
            print(f"{name}: " + ", ".join(f"{count} from {address:08x}" for address, count in places))
        print(f"\n{len(spans)} of our files hold functions of more than one original file")
        return 0
    chosen = sorted({place(address) for address in args.addresses}) if args.addresses else range(len(found))
    for index in chosen:
        address, marker = found[index]
        print(f"{address:08x}  {marker or '-':<28}" + "".join(f" = {path}" for path in sorted(paths[index])))
        for name, count in files[index].most_common():
            print(f"            {count:4} in {name}")
    if not args.addresses:
        print(f"\n{sum(bool(marker) for _, marker in found)} starts of original files found, "
              f"{sum(map(bool, paths))} of the parts name a file")
    return 0

