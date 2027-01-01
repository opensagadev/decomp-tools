"""Reject branch hints and optimization attributes in the source: code layout comes from the source's structure.

    python3 tools/decomp-tools/decomp.py hints
"""
import argparse
import re
import sys

from . import project

GAME = project.current
ROOT = GAME.root
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".h", ".hh", ".hpp", ".inc"}
ATTRIBUTE_BODY = r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*"
PATTERNS = (
    ("__builtin_expect", re.compile(r"\b__builtin_expect\b")),
    ("#pragma GCC optimize", re.compile(r"#\s*pragma\s+GCC\s+optimize\b")),
    ("optimize attribute", re.compile(r"\b(?:__)?optimize(?:__)?\s*\(")),
    (
        "hot/cold attribute",
        re.compile(ATTRIBUTE_BODY + r"\b(?:__)?(?:hot|cold)(?:__)?\b"),
    ),
)


def main(argv=None):
    argparse.ArgumentParser(description=__doc__.split("\n\n")[0]).parse_args(argv)
    errors = []
    for path in sorted((ROOT / "src").rglob("*")):
        if not path.is_file() or path.suffix not in SOURCE_SUFFIXES:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            name = next((name for name, pattern in PATTERNS if pattern.search(line)), None)
            if name:
                errors.append(f"{path.relative_to(ROOT)}:{number}: {name}")
    for error in errors:
        print(f"hints: {error}", file=sys.stderr)
    if errors:
        print("hints: code layout must come from source structure, not branch hints or optimization attributes",
              file=sys.stderr)
        return 1
    print("hints: no branch hints or optimization attributes in src")
    return 0
