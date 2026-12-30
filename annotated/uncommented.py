"""matching.json for a game whose addresses are still in comments above its functions.

`results` calls this for a game without a symbol file (annotated/symbols.py). In build/numbers it makes a copy of the repository
as it would be with one: the same source without the address comments, with the symbol file, the libraries' rows and the hashes
of the original that `symbols`, `libmatch --write` and `retail` write. There it runs the same `results` as in every other game,
and brings matching.json, README.md and the badges back. So the numbers mean the same everywhere. It needs the original.
"""
import hashlib
import importlib
import os
import re
import subprocess
import sys
from pathlib import Path

LINKED = (".git", "orig", "toolchain", "ghidra", "game")  # as they are, by a link
SYMBOLS, HASHES = "build/config/symbols.csv", "build/config/retail-hashes.csv"
RESULTS = ("matching.json", "README.md", "docs/badges")


def mark(module):
    return re.compile(rf"^[ \t]*// (?:FUNCTION|STUB|SYNTHETIC|GLOBAL): {module} 0x[0-9a-fA-F]+[^\n]*\n"
                      rf"|[ \t]*// (?:FUNCTION|STUB|SYNTHETIC|GLOBAL): {module} 0x[0-9a-fA-F]+[^\n]*", re.M)


def put(path, content):
    """Writes only what changed, so that nothing else is compiled again."""
    if not path.is_file() or path.read_bytes() != content:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def mirror(root, tree, source, comments):
    """Makes tree a copy of the repository at root, with the files under `source` freed of the address comments."""
    wanted = set()
    for top in sorted(root.iterdir()):
        if top.name in LINKED:
            place = tree / top.name
            if not place.exists():
                place.parent.mkdir(parents=True, exist_ok=True)
                place.unlink(missing_ok=True)
                place.symlink_to(top.resolve())
        elif top.name != "build" and not top.is_symlink():
            for file in [top] if top.is_file() else sorted(top.rglob("*")):
                if file.is_file() and not {".git", "__pycache__"} & set(file.parts):
                    place = tree / file.relative_to(root)
                    wanted.add(place)
                    content = file.read_bytes()
                    if file.is_relative_to(source):  # latin-1 keeps every byte
                        content = comments.sub("", content.decode("latin-1")).encode("latin-1")
                    put(place, content)
    for folder, folders, files in os.walk(tree):
        folders[:] = [name for name in folders if name not in (*LINKED, "build", "__pycache__")]
        for name in files:
            if Path(folder, name) not in wanted and name not in LINKED:
                Path(folder, name).unlink()


def pins(root, comments):
    """{digest of a pinned asm function: its digest without the address comment}"""
    from annotated.verifying import pinned_asm
    out = {}
    for path in sorted(root.rglob("*.c*")):
        for block in pinned_asm(path.read_text(errors="replace")):
            out[hashlib.sha256(block.encode()).hexdigest()] = hashlib.sha256(comments.sub("", block).encode()).hexdigest()
    return out


def main(argv):
    import match
    import progress
    from annotated import symbols
    from vc8 import project
    if any(not re.fullmatch(r"0x[0-9a-fA-F]+", arg) for arg in argv):
        sys.exit("results: in a game without a symbol file it only takes addresses")
    if not progress.EXE.is_file():
        sys.exit(f"results: without a symbol file it needs the original, {progress.EXE}")
    root, tree = progress.ROOT, match.BUILD / "numbers"
    comments = mark(match.MODULE)
    symbols.main([])
    mirror(root, tree, match.SRC, comments)
    program = project.game.executable
    put(tree / SYMBOLS, (match.BUILD / "symbols.csv").read_bytes())
    asm = pins(match.SRC, comments)
    for tool, arguments in (("libmatch", ["--write"]), ("symbols", []), ("retail", []), ("results", argv)):  # each reads the files anew
        code = ("import sys\n"
                f"sys.path[:0] = {[str(tree / 'tools'), str(tree / 'tools/decomp-tools')]!r}\n"
                "from annotated import uncommented\n"
                f"uncommented.inside({asm!r}, {str(program) if program else None!r}, {tool!r}, {arguments!r})\n")
        if done := subprocess.run([sys.executable, "-c", code], cwd=tree).returncode:
            return done
    for name in RESULTS:
        for file in [tree / name] if (tree / name).is_file() else sorted((tree / name).glob("*")):
            put(root / file.relative_to(tree), file.read_bytes())
    return 0


def inside(asm, program, tool, argv):
    """In the copy: run one of the tools as in a game with a symbol file."""
    import progress
    progress.SYMBOL_FILE = progress.ROOT / SYMBOLS
    import match
    match.COMPLETE = False  # a library's function between the game's own is no gap here
    import manifest
    manifest.HASHES = progress.ROOT / HASHES
    manifest.ASM = {address: asm.get(digest, digest) for address, digest in manifest.ASM.items()}
    import decomp  # noqa: F401  (tells the shared tools which game this is)
    from vc8 import project
    if program:
        project.game.executable = Path(program)
    if tool == "results":
        from annotated import results
        # the rows of the libraries are new each time: one that does not fit counts as different instead of stopping it all
        results.main(argv, allowed=("LIBRARY",))
    elif tool == "symbols":
        merged()
    else:
        importlib.import_module(f"annotated.{tool}").main(argv)


def merged():
    """Give more names an address, by what refers to them, and keep every name that the comments give one: also a second name
    of an address, which a symbol file that is written by hand would not have."""
    import progress
    from annotated import symbols
    comments = symbols.load(progress.SYMBOL_FILE, units=True)
    symbols.main([])
    rows = symbols.load(progress.SYMBOL_FILE, units=True)
    known = {row["symbol"] for row in rows}
    rows += [row for row in comments if row["symbol"] not in known]
    symbols.write(progress.SYMBOL_FILE, sorted(rows, key=lambda row: (row["address"] or 0, row["symbol"])))
