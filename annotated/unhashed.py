"""matching.json for a game that is still judged by a manifest.tsv (annotated/hashes.py) and has no retail-hashes.csv.

`results` calls this for such a game. In build/numbers it makes the symbol file with the libraries' rows and the hashes of the
original, as `libmatch --write`, `symbols` and `retail` write them, and counts by those. So the numbers mean the same as in every
other game. It needs the original. The game's own check stays what it is: nothing here says which functions it accepts.
"""
import importlib
import re
import shutil
import subprocess
import sys

FOLDER = "build/numbers"


def main(argv):
    import progress
    from annotated import symbols
    if any(not re.fullmatch(r"0x[0-9a-fA-F]+", arg) for arg in argv):
        sys.exit("results: in a game without retail-hashes.csv it only takes addresses")
    if not progress.EXE.is_file():
        sys.exit(f"results: without retail-hashes.csv it needs the original, {progress.EXE}")
    (progress.ROOT / FOLDER).mkdir(parents=True, exist_ok=True)
    shutil.copyfile(symbols.kept_file(), progress.ROOT / FOLDER / "symbols.csv")
    for tool, arguments in (("libmatch", ["--write"]), ("symbols", []), ("retail", []), ("results", argv)):  # each reads the files anew
        code = (f"import sys\nsys.path[:0] = {sys.path!r}\nfrom annotated import unhashed\n"
                f"unhashed.inside({tool!r}, {arguments!r})\n")
        if done := subprocess.run([sys.executable, "-c", code], cwd=progress.ROOT).returncode:
            return done
    return 0


def inside(tool, argv):
    """Run one of the tools as in a game that has the files in build/numbers."""
    import progress
    progress.SYMBOL_FILE = progress.ROOT / FOLDER / "symbols.csv"
    import match
    match.COMPLETE = False  # a library's function between the game's own is no gap here
    import manifest
    manifest.HASHES = progress.ROOT / FOLDER / "retail-hashes.csv"
    if tool == "results":
        progress.MANIFEST = manifest.HASHES
    import decomp  # noqa: F401  (tells the shared tools which game this is)
    if tool == "results":
        from annotated import results
        # the rows of the libraries are new each time: one that does not fit counts as different instead of stopping it all
        results.main(argv, allowed=("LIBRARY",))
    elif tool == "symbols":
        from annotated import symbols
        second = {}
        rows, *_ = symbols.updated(symbols.load(progress.SYMBOL_FILE, units=True), second=second)
        # a second name of an address is no reason to call a function different whose bytes and addresses are right
        rows += [symbols.row_of(address, name, 0, "") for name, address in second.items()]
        symbols.write(progress.SYMBOL_FILE, sorted(rows, key=lambda row: (row["address"] or 0, row["symbol"])))
    else:
        importlib.import_module(f"annotated.{tool}").main(argv)
