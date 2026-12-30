"""Link src/ into an executable, with a gap for everything src/ does not have yet.

    link [-o EXE]        default: build/NAME.exe, with its .map beside it

Compiles what changed, links it with the libraries of the toolchain, and links again with build/gaps.obj, which stands in
for what is still missing:

    - a function or variable that src/ defines under another name is that one. The symbol file knows both names.
    - a Windows function that src/ declares with a C++ name is the one of the system's library.
    - a function nobody wrote stops the program there, and its name goes to OutputDebugString.
    - a variable nobody defined has its place in one zeroed block with the layout of the original's data, so two names of
      one address are one variable, and neighbours stay neighbours. Its first value is missing. One without an address
      in the symbol file gets a page of its own.

A function that two files define is counted: the linker takes the first. The program is not the original's: nothing in it
is at its address. It shows whether src/ fits together, and a complete link grows from it.
"""
import argparse
import csv
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import match
import progress
from annotated import linkstat, matching
from vc8 import coff, gaps, project

TWICE = re.compile(r"warning LNK4006: ", re.M)
SYSTEM = ("kernel32", "user32", "gdi32", "advapi32", "shell32", "ole32", "oleaut32", "uuid", "libcpmt", "libcmt", "winmm")
FLAGS = ("/nologo", "/machine:x86", "/incremental:no", "/manifest:no", "/force")


def windows(path):
    return "Z:" + str(path).replace("/", "\\")


def import_library(definition):
    """The import library of a DLL that comes without one, from its .def file."""
    made = match.BUILD / f"{definition.stem}.lib"
    tool = next(filter(None, map(shutil.which, ("llvm-dlltool", "llvm-dlltool-18"))), None)
    if not tool:
        matching.die("link: llvm-dlltool is missing (apt install llvm)")
    subprocess.run([tool, "-m", "i386", "-d", definition, "-l", made], check=True)
    return made


def in_order(units, listed):
    """The source files in the order that their first functions have in the original; those without one come last."""
    first = {}
    for row in listed:
        if row.get("unit") and (at := int(row["address"], 16)) < progress.DATA_LO:
            first[row["unit"]] = min(at, first.get(row["unit"], at))
    return sorted(units, key=lambda unit: (first.get(unit.relative_to(match.SRC).as_posix(), progress.DATA_LO), unit))


def run(objects, out):
    """Link; what link.exe said. /force makes it write a program despite the gaps."""
    work = match.BUILD / "tmp"
    work.mkdir(parents=True, exist_ok=True)
    # Before the Windows SDK: the one of Visual C++ 2003 has older DirectX libraries, without the mark that /safeseh needs.
    folders = (match.VC8 / "lib", match.DXSDK / "Lib/x86", match.WINSDK6 / "Lib")
    folds = ("/opt:ref", "/opt:icf") if project.game.link_folds else ("/opt:noref", "/opt:noicf")
    arguments = [*FLAGS, *folds, f"/subsystem:{project.game.link_subsystem}", f"/out:{windows(out)}", f"/map:{windows(out.with_suffix('.map'))}",
                 *(f"/libpath:{windows(folder)}" for folder in folders), *map(windows, objects),
                 *(f"{name}.lib" for name in (*SYSTEM, *project.game.link_libraries))]
    response = work / f"link-{os.getpid()}.rsp"
    # Longer than a command line may be. Visual C++ 2003 does not read UTF-16, and a line has a limit too.
    response.write_text("\n".join(subprocess.list2cmdline([word]) for word in arguments), encoding="latin-1")
    try:
        done = subprocess.run(["wibo", str(match.VC8 / "bin/link.exe"), f"@{windows(response)}"], capture_output=True, text=True,
                              errors="replace", env={**os.environ, "TMPDIR": str(work)})
    finally:
        response.unlink()
    said = done.stdout + done.stderr
    if not out.is_file() or re.search(r"fatal error|error LNK1", said):
        matching.die(f"link: {said[-3000:]}")
    return said


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-o", dest="out", type=Path, default=match.BUILD / progress.EXE.name)
    out = parser.parse_args(argv).out.resolve()
    if not getattr(progress, "SYMBOL_FILE", None):
        matching.die("link: this game has no symbol file")
    with open(progress.SYMBOL_FILE) as file:
        listed = list(csv.DictReader(file))
    units = in_order((p for p in match.SRC.rglob("*") if p.suffix in (".c", ".cpp")), listed)
    matching.compile_all(units)
    objects = [matching.compile_tu(unit) for unit in units]
    imports = [import_library(match.ROOT / definition) for definition in project.game.link_imports]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.unlink(missing_ok=True)
    missing = gaps.unresolved(said := run([*objects, *imports], out))
    rows = [(int(row["address"], 16), row["symbol"]) for row in listed]
    same, functions, variables = gaps.sort_out(missing, rows, *gaps.called(map(coff.parse, objects)), progress.DATA_LO,
                                          linkstat.library_symbols() if missing else ())
    if missing:
        stand_in = match.BUILD / "gaps.obj"
        stand_in.write_bytes(gaps.stand_ins(same, functions, variables))
        said = run([*objects, stand_in, *imports], out)
        if left := gaps.unresolved(said):
            out.unlink()  # /force wrote it anyway
            matching.die(f"link: {len(left)} names are still missing with gaps.obj: {' '.join(left[:10])}")
    named = {name for _, name in rows}
    print(f"link: {out.relative_to(match.ROOT) if out.is_relative_to(match.ROOT) else out}, {out.stat().st_size:,} bytes "
          f"from {len(units)} files")
    print(f"link: gaps: {len(functions)} functions and {len(variables)} variables that src/ lacks, "
          f"{len({coff.steady(name) for name in (*functions, *variables)} - named)} of them without an address; {len(same)} other names of what src/ or a library has; "
          f"{len(TWICE.findall(said))} functions defined in two files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
