"""Link src/ into the program.

    link [-o EXE]         default: build/NAME.exe, with its .map beside it
    link --build Debug    another build: BUILDS of tools/settings.py names it
    link --report         also list what is missing and what several objects define, in build/link.txt, and say how many
                          C and C++ files the original was linked from

Compiles what changed and links it with the libraries of the toolchain and the import libraries of IMPORTS, in the order that
the original has the code in. tools/settings.py says the rest. Each entry of LINK may be left out:

    LINK = {
        "complete": True,            # src/ lacks nothing: a name that is missing or defined twice is an error
        "libraries": ["kernel32"],   # in the original's order, without .lib: of the system and the SDKs, the name of a .def file
                                     # of IMPORTS, one of STATIC_LIBRARIES, or a file
                                     # below build/tools ("nvapi/x86/nvapi")
        "flags": ["/DEBUG"],         # more options of link.exe
        "resources": "src/resources/game.rc",     # the .manifest of the same name goes in after the link
        "extracted": {"game.spa": ("RT_RCDATA", "SPAFILE", 0x809)},   # what that file names of the original, beside the
                                     # icon and the files for the Games Explorer, which compare/resources.py extracts
        "language": 0x809,           # of the computer that built the original, if not American English
        "before": "joined:join",     # a function in tools/joined.py that gets [(name, object)] and returns what to link instead
        "stand_in": True,            # it reads the original: without one, link with what `selfcheck --stand-in` makes
    }
    BUILDS = {"Debug": {"exe": "Game_debug.exe", "cflags": ["/DGAME_DEBUG"], "sources": ["debug/log.c"], "flags": ["/DEBUG"]}}

STATIC_LIBRARIES = {"engine": 0x4eeda0} names the static libraries that the game's own code was linked from, and where each
starts in the original; what lies before the first is linked as objects. LIBRARY_OF_UNIT = {"engine/late": "engine"} names that of
a source file whose address does not tell.

An entry of BUILDS has what it changes in LINK, and the name of its program, more compiler options and more source files, which
are linked last, in that order. NOT_BUILT names the folders of src/ with such files. Its objects are in build/Debug/.

Two things need Wine, because wibo can't run them: the resource compiler, and /DEBUG, whose PDB a server process writes.
Without Wine the program has neither. The icon and the like come from the original, so without it there are no resources.

Without "complete" the program is linked again with build/gaps.obj, which stands in for what is still missing:

    - a function or variable that src/ defines under another name is that one. The symbol file knows both names.
    - a Windows function that src/ declares with a C++ name is the one of the system's library.
    - a function nobody wrote stops the program there, and its name goes to OutputDebugString.
    - a variable nobody defined has its place in one zeroed block with the layout of the original's data, so two names of
      one address are one variable, and neighbours stay neighbours. Its first value is missing. One without an address
      in the symbol file gets a page of its own.

A function that two files define is counted: the linker takes the first. It shows whether src/ fits together.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import importlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import match
import progress
import settings
from annotated import linkstat, matching
from compare import resources
from compare.binary import PE
from mapped import linkorder
from vc8 import coff, gaps, project, wine

TWICE = re.compile(r"warning LNK4006: ", re.M)
# LNK4044: an option that link.exe does not know. That of Visual C++ 2003 has no /manifest
FAILED = re.compile(r"fatal error|error LNK1|warning LNK4044: (?!unrecognized option '/manifest)")
LIBRARIES = ("kernel32", "user32", "gdi32", "advapi32", "shell32", "ole32", "oleaut32", "uuid", "libcpmt", "libcmt", "winmm",
             "d3dx9", "d3d9", "dxguid", "DxErr9", "dsound", "dinput8", "XInput")
FLAGS = ("/nologo", "/machine:x86", "/incremental:no", "/manifest:no")
TOOLCHAIN = match.VC8.parent  # another checkout's, where $VC8 says so


def choices(build=None):
    """LINK of tools/settings.py, with what one of BUILDS changes."""
    return {**getattr(settings, "LINK", {}), **(settings.BUILDS[build] if build else {})}


def windows(path):
    return "Z:" + str(path).replace("/", "\\")


def tool(arguments, runner="wibo", environment=None):
    """Run link.exe; what it says, and its exit code. The arguments go through a file: a command line may not be as long."""
    work = match.ROOT / "build/tmp"
    work.mkdir(parents=True, exist_ok=True)
    # What it says goes to a file too: the PDB server lives on, and would keep a pipe open.
    with tempfile.NamedTemporaryFile("w", dir=work, suffix=".rsp", encoding="latin-1") as response, tempfile.TemporaryFile() as said:
        # Visual C++ 2003 does not read UTF-16, and a line has a limit too.
        response.write("\n".join(subprocess.list2cmdline([word]) for word in arguments if word != "/lib"))
        response.flush()
        mode = ["/lib"] if "/lib" in arguments else []
        # wibo keeps its temporary files there; Wine has folders of its own and can crash with TMPDIR set
        environment = environment or {**os.environ, "TMPDIR": str(work)}
        done = subprocess.run([runner, str(match.VC8 / "bin/link.exe"), *mode, f"@{windows(response.name)}"], stdin=subprocess.DEVNULL,
                              stdout=said, stderr=subprocess.STDOUT, env=environment)
        said.seek(0)
        return said.read().decode("latin-1").replace("\r", ""), done.returncode


def import_library(definition):
    """The import library of a DLL that comes without one, from its .def file."""
    made = match.BUILD / f"{definition.stem}.lib"
    llvm = next(filter(None, map(shutil.which, ("llvm-dlltool", "llvm-dlltool-18"))), None)
    if not llvm:
        matching.die("link: llvm-dlltool is missing (apt install llvm)")
    subprocess.run([llvm, "-m", "i386", "-d", definition, "-l", made], check=True)
    return made


def static_library(name, objects):
    made = match.BUILD / f"{name}.lib"
    made.unlink(missing_ok=True)
    said, code = tool(["/lib", "/nologo", f"/out:{windows(made)}", *map(windows, objects)])
    if code or not made.is_file():
        matching.die(f"link: no library {name}: {said[-3000:]}")
    return made


def in_order(units, listed):
    """The source files in the order that their first functions have in the original; those without one come last."""
    first = {}
    for row in listed:
        if row.get("unit") and (at := int(row["address"], 16)) < progress.DATA_LO:
            first[row["unit"]] = min(at, first.get(row["unit"], at))
    return sorted(units, key=lambda unit: (first.get(unit.relative_to(match.SRC).as_posix(), progress.DATA_LO), unit))


def program_and_libraries(units, listed):
    """([source files to link themselves], {static library of the game: its source files}), each in the original's order."""
    if not project.game.libraries:
        return in_order(units, listed), {}
    parts = linkorder.parts([unit.relative_to(match.ROOT).as_posix() for unit in units])
    parts = {name: [match.ROOT / unit for unit in some] for name, some in parts.items()}
    return parts.pop(None, []), parts


def compiled_resources(chosen):
    """The object of the game's .rc file; None where it has none, or the original or Wine is missing."""
    source = chosen.get("resources")
    if not source or "DERIVED" in os.environ:  # the stand-in has none
        return None
    if not progress.EXE.is_file() or not wine.installed():
        print(f"link: no {'Wine' if progress.EXE.is_file() else progress.EXE.name}, so the program gets no resources (icon, version)", file=sys.stderr)
        return None
    source, folder = match.ROOT / source, match.BUILD / "resources"
    found = resources.extract(PE(progress.EXE), folder, f"{source.stem}.ico")
    for name, key in chosen.get("extracted", {}).items():
        (folder / name).write_bytes(found[key])
    made, out = folder / f"{source.stem}.res", folder / f"{source.stem}.obj"
    include = [f"/i{windows(path)}" for path in (folder, match.VC8 / "include", match.WINSDK6 / "Include")]
    for command in (["rc.exe", *include, f"/fo{windows(made)}", windows(source)],
                    ["cvtres.exe", "/nologo", "/readonly", "/machine:x86", f"/out:{windows(out)}", windows(made)]):
        done = wine.run([match.VC8 / "bin" / command[0], *command[1:]], TOOLCHAIN)
        if done.returncode:
            matching.die(f"link: {command[0]} fails on {source.name}:\n{done.stdout}{done.stderr}")
    return out


def run(objects, out, libraries=(), flags=(), subsystem="windows"):
    """Link; what link.exe said, and whether it has made the program. libraries: names, or paths of .lib files."""
    # Before the Windows SDK: the one of Visual C++ 2003 has older DirectX libraries, without the mark that /safeseh needs.
    folders = [match.VC8 / "lib", match.DXSDK / "Lib/x86", match.WINSDK6 / "Lib"]
    if "msvc8-runtime" in settings.LIBRARIES:  # a later libcmt.lib and libcpmt.lib than the compiler has
        folders.insert(0, TOOLCHAIN / "msvc8-runtime/lib")
    folds = ("/opt:ref", "/opt:icf") if getattr(settings, "FOLDS", False) else ("/opt:noref", "/opt:noicf")
    if not any(flag.lower().startswith("/subsystem:") for flag in flags):
        flags = [f"/subsystem:{subsystem}", *flags]
    runner = ()
    if "/DEBUG" in flags:
        if wine.installed():
            runner = wine.runner(TOOLCHAIN)
        else:
            flags = without_pdb(flags)
    for old in (out, out.with_suffix(".pdb")):
        old.unlink(missing_ok=True)
    said, _ = tool([*FLAGS, *folds, *flags, f"/out:{windows(out)}", f"/map:{windows(out.with_suffix('.map'))}",
                    *(f"/libpath:{windows(folder)}" for folder in folders), *map(windows, objects),
                    *(windows(library) if isinstance(library, Path) else f"{library}.lib" for library in libraries)], *runner)
    if "LNK1101" in said and runner:
        print("link: this Wine cannot write a PDB (docs/setup.md)", file=sys.stderr)
        return run(objects, out, libraries, without_pdb(flags))
    return said, out.is_file() and not FAILED.search(said)


def without_pdb(flags):
    return [flag for flag in flags if flag != "/DEBUG" and not flag.startswith("/PDB")]


def linked(objects, out, libraries, chosen):
    """run() with the game's options. /force makes it write a program despite the gaps."""
    force = () if chosen.get("complete") else ("/force",)
    said, made = run(objects, out, libraries, [*force, *chosen.get("flags", ())], settings.SUBSYSTEM)
    if not made and force:
        matching.die(f"link: {said[-3000:]}")
    return said, made


def with_stand_in(arguments):
    """Link again in a process that reads the stand-in of `selfcheck` as the original: modules keep what they have read of it."""
    print(f"link: no {progress.EXE.name}, so a stand-in made of src/ is used: the program is not for playing", file=sys.stderr)
    command, folder = [sys.executable, str(match.ROOT / "tools/decomp-tools/decomp.py")], match.BUILD / "selfcheck/standin"
    return subprocess.run([*command, "selfcheck", "--stand-in"], cwd=match.ROOT).returncode or subprocess.run(
        [*command, "link", *arguments], cwd=match.ROOT, env={**os.environ, "DERIVED": str(folder), "EXE": str(folder / progress.EXE.name)}).returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-o", dest="out", type=Path)
    parser.add_argument("--build", choices=getattr(settings, "BUILDS", {}))
    parser.add_argument("--report", action="store_true")
    args = parser.parse_args(argv)
    chosen = choices(args.build)
    if chosen.get("stand_in") and not progress.EXE.is_file():
        return with_stand_in(sys.argv[1:] if argv is None else argv)
    if not getattr(progress, "SYMBOL_FILE", None):
        matching.die("link: this game has no symbol file")
    out = (args.out or match.ROOT / "build" / chosen.get("exe", progress.EXE.name)).resolve()
    if args.build:
        matching.use_build(args.build, chosen.get("cflags", ()))
    with open(progress.SYMBOL_FILE) as file:
        listed = list(csv.DictReader(file))
    added = [match.SRC / name for name in chosen.get("sources", ())]
    units = matching.sources()
    matching.compile_all([*units, *added])
    objects = {unit: matching.compile_tu(unit) for unit in [*units, *added]}
    direct, parts = program_and_libraries(units, listed)
    built = [(unit.relative_to(match.SRC).as_posix(), objects[unit]) for unit in [*direct, *added]]
    if hook := chosen.get("before"):
        module, _, name = hook.partition(":")
        built = getattr(importlib.import_module(module), name)(built)
    files = [path for _, path in built]
    if resource := compiled_resources(chosen):
        files.append(resource)

    made = {(path := match.ROOT / definition).stem: import_library(path) for definition in settings.IMPORTS}
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        made |= zip(parts, pool.map(lambda name: static_library(name, [objects[unit] for unit in parts[name]]), parts))
    names = chosen.get("libraries", LIBRARIES)
    files += [path for name, path in made.items() if name not in names]
    libraries = [made.get(name) or (TOOLCHAIN / f"{name}.lib" if "/" in name else name) for name in names]

    out.parent.mkdir(parents=True, exist_ok=True)
    said, good = linked(files, out, libraries, chosen)
    parsed = [(name, coff.parse(path)) for name, path in [*built, *((unit.relative_to(match.SRC).as_posix(), objects[unit])
                                                                 for some in parts.values() for unit in some)]] \
        if args.report or not good or not chosen.get("complete") else ()
    if args.report or not good:
        from annotated import linkreport
        linkreport.write(parsed, said, match.BUILD / "link.txt")
    if not good:
        out.unlink(missing_ok=True)
        return 1
    shown = out.relative_to(match.ROOT) if out.is_relative_to(match.ROOT) else out
    if chosen.get("complete"):
        gapped = ""
    else:
        rows = [(int(row["address"], 16), row["symbol"]) for row in listed]
        missing = gaps.unresolved(said)
        same, functions, variables = gaps.sort_out(missing, rows, *gaps.called(item for _, item in parsed), progress.DATA_LO,
                                              linkstat.library_symbols() if missing else ())
        if missing:
            stand_in = match.BUILD / "gaps.obj"
            stand_in.write_bytes(gaps.stand_ins(same, functions, variables))
            said, _ = linked([*files, stand_in], out, libraries, chosen)
            if left := gaps.unresolved(said):
                out.unlink()  # /force wrote it anyway
                matching.die(f"link: {len(left)} names are still missing with gaps.obj: {' '.join(left[:10])}")
        named = {name for _, name in rows}
        gapped = (f"link: gaps: {len(functions)} functions and {len(variables)} variables that src/ lacks, "
                  f"{len({coff.steady(name) for name in (*functions, *variables)} - named)} of them without an address; {len(same)} other names of what src/ or a library has; "
                  f"{len(TWICE.findall(said))} functions defined in two files\n")
    if resource:
        resources.finish(out, (match.ROOT / chosen["resources"]).with_suffix(".manifest"), chosen.get("language", resources.AMERICAN))
    if args.report:
        linkreport.languages(progress.EXE, out)
    print(f"link: {shown}, {out.stat().st_size:,} bytes from {len(objects)} files\n{gapped}", end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
