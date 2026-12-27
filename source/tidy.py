"""clang-tidy over the game's own source, with the flags the other tools here parse it with.

    python3 tools/decomp.py tidy                    # every unit in src/
    python3 tools/decomp.py tidy src/menu.cpp src/ai   # these units or folders

`.clang-tidy` of the repository says which checks run. Put a check in it once the source has no finding of it. Then
every finding is new, and the tool fails on any.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
import re
import subprocess
import sys

from . import project

GAME = project.current
ROOT = GAME.root
# Every unit that includes a header reports its findings again: one is known by its first line.
FINDING = re.compile(r"^\S.*:\d+:\d+: (?:warning|error|fatal error): ")
QUIET = re.compile(r"^\d+ warnings?(?: and \d+ errors?)? generated\.$|^\d+ errors? generated\.$|^Suppressed |^Use -header-filter"
                   r"|^Error while processing|^Found compiler error|^\d+ warnings? treated as errors?$")


def command(tool, unit):
    return [tool, "--quiet", f"--config-file={ROOT / '.clang-tidy'}", unit, "--",
            *GAME.analysis_flags(), *GAME.analysis_language(unit)]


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

    def run(unit):
        return subprocess.run(command(tool, unit), cwd=ROOT, capture_output=True, text=True)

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
    print(f"tidy: {len(units)} units, {len(seen)} findings" + (f"; failed: {', '.join(failed)}" if failed else ""))
    return 1 if failed or seen else 0
