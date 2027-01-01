"""Progress: how much is matched, and the todo list, all from tracked files.

    tools/decomp-tools/decomp.py progress            print the summary. Reads tracked files only, so
                                 it prints the same with or without the exe
    tools/decomp-tools/decomp.py progress --todo     write build/todo.md: every named function that
                                 is not matched yet (make todo)
    tools/decomp-tools/decomp.py progress --refresh  (make refresh) first re-measure sizes.tsv
                                 against the exe, with its compiler. The only thing
                                 that writes it
    tools/decomp-tools/decomp.py progress --functions DUMP   (make refresh) rewrite functions.tsv
                                 from ghidra's dump (make ghidra-import, make
                                 fid): its rows in GAME

Inputs (all tracked, so this works on a fresh clone, without the exe):
  config/functions.tsv      every function found in game code (make init), or
                            by ghidra (make ghidra-import)
  config/sizes.tsv          sizes of written functions where that list has none
                            or not the real one
  config/retail-hashes.csv  the least length each function can have
  config/symbols.csv        the address of every function and variable in src/
  matching.json             which functions are written but not exact, and
                            how close they are (tools/decomp-tools/decomp.py results)
  config/confirmed.txt      names checked by hand
  config/sagapc-names.csv   may be missing: names saga-pc's byte matches give the
                            rest (tools/decomp-tools/decomp.py sagapc_match --names).
                            Read only if git has it: CI would get other names
  NAME_LISTS                may be missing in tools/settings.py: other lists of names, found
                            in another build of the game
  docs/mapping/linkmap.md   source files the exe names
  build/reference/          may be missing: saga and saga-pc (make reference);
                            marks todo items that have a body there

Library functions, those with a name in functions.tsv, are excluded from the denominator.
"""
import csv
import os
from pathlib import Path
import subprocess

import settings

ROOT = Path(settings.__file__).resolve().parents[1]
TOOLCHAIN = "build/tools"  # from make setup
COMPILER = settings.COMPILER
os.environ["PATH"] = f"{ROOT / TOOLCHAIN / 'bin'}{os.pathsep}{os.environ['PATH']}"  # wibo
MODULE = settings.NAME
GAME = settings.CODE
FUNCS = ROOT / "config/functions.tsv"
LINKMAP = ROOT / "docs/mapping/linkmap.md"
EXE = Path(os.environ.get("EXE", ROOT / "res/orig" / settings.EXE))
SIZES = ROOT / "config/sizes.tsv"
MANIFEST = ROOT / "config/retail-hashes.csv"
SYMBOL_FILE = ROOT / "config/symbols.csv"
SYMBOLS_BY_HAND = getattr(settings, "SYMBOLS_BY_HAND", False)
LIBRARY = frozenset(settings.LIBRARY_FUNCTIONS)

METHOD = {}                   # addr -> where its name is from: confirmed, saga-pc, saga-pc-guess
NAME_LISTS = getattr(settings, "NAME_LISTS", {})
WEAK = ("saga-pc-guess", *(how for ways in NAME_LISTS.values() for how, (_, sure) in ways.items() if not sure))
SAGAPC_NAMES = ROOT / "config/sagapc-names.csv"

# Only tools/decomp-tools reads these: its annotated/__init__.py says what they are.
THUNKS = settings.THUNKS
DATA_LO = settings.DATA
BUILT_AT = settings.BUILT_AT
SYMBOLS = ROOT / "config"
REFERENCE = ROOT / "build/reference"  # make reference: saga-pc and saga
NOTES = ROOT / "docs/functions"
COMPILER_NOTES = "tools/decomp-tools/notes/spots"
UNPROVEN = getattr(settings, "UNPROVEN", "")
GAME_FOLDER = settings.GAME_FOLDER
HEADER = getattr(settings, "HEADER", "common.h")  # what a new source file includes
AFTERWARDS = ""
BESIDE_BADGES = (f"[![build](https://img.shields.io/github/actions/workflow/status/{settings.REPOSITORY}/build.yml"
                 "?branch=main&style=for-the-badge&label=build)]"
                 f"(https://github.com/{settings.REPOSITORY}/actions/workflows/build.yml)") if settings.REPOSITORY else ""
FOUND_BY = {"confirmed": "checked by hand", "saga-pc": "from saga-pc's byte match", "saga-pc-guess": "from saga-pc's byte match",
            **{how: where for ways in NAME_LISTS.values() for how, (where, _) in ways.items()}}


def confirmed_names():
    """{addr: name} of config/confirmed.txt: names checked by hand."""
    path = ROOT / "config/confirmed.txt"
    lines = path.read_text().splitlines() if path.exists() else ()
    rows = (line.split()[:2] for line in lines if line.strip() and not line.startswith("#"))
    return {int(a, 16): name for a, name in rows}


def tracked(path):
    """Whether git has the file, committed or added."""
    return bool(subprocess.run(["git", "-C", ROOT, "ls-files", "--", path], capture_output=True).stdout)


def read_names():
    """{addr: name}, the names checked by hand before those of NAME_LISTS, and these before saga-pc's. Fills METHOD."""
    names = confirmed_names()
    METHOD.update(dict.fromkeys(names, "confirmed"))
    for path in (*(ROOT / name for name in NAME_LISTS), SAGAPC_NAMES):
        if path.exists() and tracked(path):
            for r in csv.DictReader(l for l in open(path) if not l.startswith("#")):
                a = int(r["pc_addr"], 16)
                name = r.get("demangled") or r["name"]
                # one that was checked by hand can have its parameters there
                if a not in names or r["method"] == "confirmed" and name.lstrip("_").startswith(names[a].lstrip("_")):
                    names[a], METHOD[a] = name, r["method"]
    return names


from annotated.counting import *  # noqa: E402,F403
from annotated.counting import UNKNOWN, start, write_todo  # noqa: E402


def write_todo_list(funcs, state, names, by):
    path = ROOT / "build/todo.md"
    write_todo(path, [
        "# todo",
        "",
        "Generated by `make todo` from `src/`. Only functions whose name is known",
        f"and inexact ones are listed; the other {by[UNKNOWN][0]:,} are in",
        "`config/functions.tsv`.",
        "",
        "Smallest first inside each group. **saga-pc** = opensagadev/saga-pc (TCS PC,",
        "same compiler and flags) has it in `build/reference/saga-pc/`; *exact* there means",
        "VC8 source for the same engine, so try it first. **saga** = opensagadev/saga",
        "(TCS Android) has a body under `build/reference/saga/src/` (a starting point, not VC8).",
        "**stub** = written but not byte-identical yet. **hint** = the name is",
        "saga-pc's own guess: check the code agrees; fix it in `config/confirmed.txt`",
        "or `config/rejected.txt`.",
    ], funcs, state, names)
    print(f"todo: {path.relative_to(ROOT)}")


def main(argv):
    funcs, _, names, state, _, by, _ = start(argv, lambda funcs, lib, by: [])
    if "--todo" in argv:
        write_todo_list(funcs, state, names, by)
