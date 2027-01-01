"""clang-tidy over the game's own source, with the flags the other tools here parse it with.

    python3 tools/decomp-tools/decomp.py tidy                    # every unit in src/
    python3 tools/decomp-tools/decomp.py tidy src/menu.cpp src/ai   # these units or folders

`.clang-tidy` of the repository says which checks run. Put a check in it once the source has no finding of it. Then
every finding is new, and the tool fails on any. It also fails on a NOLINT that names a check which is not on: it excuses
nothing.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatch
import os
import re
import subprocess
import sys

from vc8 import setup

from . import lintcache, project, unitcache

GAME = project.current
ROOT = GAME.root
# Every unit that includes a header reports its findings again: one is known by its first line.
FINDING = re.compile(r"^\S.*:\d+:\d+: (?:warning|error|fatal error): ")
PARTS = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"[^"\n]+\.c(?:pp)?"', re.M)  # a unit with others in it is always run
NOLINT = re.compile(r"\bNOLINT(?:NEXTLINE|BEGIN|END)?\(([^)]*)\)")
QUIET = re.compile(r"^\d+ warnings?(?: and \d+ errors?)? generated\.$|^\d+ errors? generated\.$|^Suppressed |^Use -header-filter"
                   r"|^Error while processing|^Found compiler error|^\d+ warnings? treated as errors?$")


def command(tool, unit):
    return [tool, "--quiet", f"--config-file={ROOT / '.clang-tidy'}", unit, "--",
            *GAME.analysis_flags(), *GAME.analysis_language(unit)]


def passes(tool):
    """What a unit without findings depends on besides its own text. All headers count for every unit."""
    version = subprocess.run([tool, "--version"], capture_output=True, text=True).stdout
    headers = project.source_files(ROOT, (".h", ".inc"))
    return lintcache.text_digest(version, (ROOT / ".clang-tidy").read_text(), setup.PINS.read_text(),
                                 [(p.relative_to(ROOT).as_posix(), p.read_text("latin-1")) for p in headers])


def enabled(tool):
    """The names of the checks that .clang-tidy turns on, without the compiler's warnings."""
    listed = subprocess.run([tool, "--list-checks", f"--config-file={ROOT / '.clang-tidy'}"], capture_output=True, text=True)
    return {line.strip() for line in listed.stdout.splitlines() if line.startswith("    ")}


def idle(name, text, checks):
    """A finding for each check that a NOLINT in the file names and that is not on."""
    return [f"{name}:{number}:{match.start() + 1}: error: {check} is not on, so nothing needs this [NOLINT]"
            for number, line in enumerate(text.splitlines(), 1) for match in NOLINT.finditer(line)
            for check in (word.strip() for word in match[1].split(","))
            if not check.startswith("clang-diagnostic-") and not any(fnmatch(known, check) for known in checks)]


def findings(output):
    """The findings in clang-tidy's output, each with the source lines and notes below it."""
    out = []
    for line in output.splitlines():
        if FINDING.match(line):
            out.append([line])
        elif out and not QUIET.match(line):
            out[-1].append(line)
    return ["\n".join(lines) for lines in out]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="*", help="units or folders (default: all of src/)")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    args = parser.parse_args(argv)
    if not (ROOT / ".clang-tidy").is_file():
        raise SystemExit("tidy: this repository has no .clang-tidy")
    units = project.units()
    if args.paths:
        wanted = [os.path.relpath(path, ROOT) for path in args.paths]
        units = [unit for unit in units if any(unit == path or unit.startswith(path + "/") for path in wanted)]
        if not units:
            raise SystemExit("tidy: no unit there")
    tool = GAME.clang_tidy()

    unchanged = passes(tool)

    def run(unit):
        line, text = command(tool, unit), (ROOT / unit).read_text("latin-1")
        note = unitcache.cache_root() / "tidy" / (lintcache.text_digest(unchanged, line, text) + ".json")
        alone = not PARTS.search(text)
        if alone and note.is_file():
            note.touch()  # unitcache.evict() keeps what was used last
            return subprocess.CompletedProcess(line, 0, "", "")
        done = subprocess.run(line, cwd=ROOT, capture_output=True, text=True)
        if alone and done.returncode == 0 and not findings(done.stdout):
            note.parent.mkdir(parents=True, exist_ok=True)
            note.write_text("{}")
        return done

    seen, failed = set(), []
    with ThreadPoolExecutor(max(1, args.jobs)) as executor:
        for unit, result in zip(units, executor.map(run, units)):
            found = findings(result.stdout)
            if result.returncode:
                failed.append(unit)
                if not found:
                    print(result.stdout + result.stderr, file=sys.stderr)
            for text in found:
                first = text.split("\n", 1)[0]
                if first not in seen:
                    seen.add(first)
                    print(text)
    checks = enabled(tool)
    for path in [] if args.paths else project.source_files(ROOT, (".c", ".cpp", ".h", ".inc")):
        for text in idle(path.relative_to(ROOT).as_posix(), path.read_text(encoding="latin-1"), checks):
            seen.add(text)
            print(text)
    print(f"tidy: {len(units)} units, {len(seen)} findings" + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed or seen else 0
