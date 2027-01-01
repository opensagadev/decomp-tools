"""Warn when a function in src/ is named differently from confirmed.txt.

confirmed.txt is the hand-checked truth for names; a // FUNCTION: or // STUB: whose definition uses another name is
probably stale (written before the name was settled). Prints one line per mismatch; exit 0 either way (the pre-commit
hook shows this as a warning, not a failure).
"""
import re
import sys

import progress
from annotated import symbols

ROOT = progress.ROOT
# the function after an annotation, past comments and any data declarations between them
DECL = re.compile(r"//\s*(?:FUNCTION|STUB):\s*" + progress.MODULE + r"\s+0x([0-9a-fA-F]+)\n(?:\s*//.*\n|\s*[^{}();/]*;[ \t]*(?://.*)?\n)*\s*([^{;]*?)\s*(?:\{|;)", re.M)
DECLSPEC = re.compile(r"__declspec\((?:[^()]|\([^()]*\))*\)")
# as in tools/decomp-tools/decomp.py match: operators, destructors, template members
IDENT = re.compile(r"((?:[A-Za-z_~][\w~]*(?:<[^()]*>)?::)*"
                   r"(?:operator\s*(?:\(\)|[^\s(]+)|[A-Za-z_~][\w~]*)(?:<[^()]*>)?)\s*\(")


def main(argv):
    if argv:
        sys.exit(__doc__)
    confirmed, file = {}, progress.SYMBOLS / "confirmed.txt"
    for line in open(file) if file.is_file() else ():  # a game whose names all come from its symbol file has none
        if line.strip() and not line.startswith("#"):
            a, name = line.split()[:2]
            confirmed[int(a, 16)] = name
    if symbols.kept_file():
        for _, a, path, got in progress.marks():
            want = confirmed.get(a)
            if want and got and got.split("::")[-1] != want.split("::")[-1]:
                print(f"name: {a:08x} is {got} in {path}, but confirmed.txt says {want}")
    for f in sorted(list(ROOT.glob("src/**/*.c")) + list(ROOT.glob("src/**/*.cpp")) + list(ROOT.glob("src/**/*.h"))):
        for m in DECL.finditer(f.read_text(errors="ignore")):
            a = int(m.group(1), 16)
            want = confirmed.get(a)
            if not want:
                continue
            got = IDENT.search(DECLSPEC.sub("", m.group(2)))
            got = re.sub(r"\s+|<[^()]*>", "", got.group(1)) if got else m.group(2)
            if got.split("::")[-1] != want.split("::")[-1]:
                print(f"name: {a:08x} is {got} in {f.relative_to(ROOT)}, but confirmed.txt says {want}")
