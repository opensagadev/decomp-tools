"""Print saga-pc's and saga's body for a function, to port into src/ by hand.

    saga NAME [NAME ...]     e.g. saga NuVecCross GizForceSFX_Configure
    saga 0xADDR              looks the name up

Reads the checkouts of saga-pc (TCS PC, our compiler) and saga (TCS Android; both opensagadev, GPL-3.0) that
reference.py finds. Copy what you need into the right src/ file and adapt it for VC8; say where it came from in the
commit message. Do not symlink their files: our copy has to diverge.
"""
import re
import sys

import progress
from annotated import reference

ROOT = progress.ROOT
SAGA = reference.SAGA / "src"
SAGA_PC = reference.SAGA_PC / "src"


def body_at(text, start):
    """From the opening brace at/after start, return the text through its match."""
    i = text.index("{", start)
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[start:j + 1]
    return text[start:]


def find_in(root, name):
    short = name.split("::")[-1]
    pat = re.compile(r"^[^\n;{}]*?\b" + re.escape(name) + r"\s*\([^;{]*\)\s*(?:const\s*)?\{", re.M)
    hits = []
    if not root.is_dir():
        return hits
    for f in sorted(list(root.rglob("*.c")) + list(root.rglob("*.cpp"))):
        t = f.read_text(errors="ignore")
        if short not in t:
            continue
        for m in pat.finditer(t):
            prefix = m.group(0)[: m.group(0).rfind(name)]
            if not prefix.strip() or re.search(r"[=(]|\breturn\b|\belse\b", prefix):
                continue  # a call or expression, not a definition
            line = t.count("\n", 0, m.start()) + 1
            hits.append((reference.shown(f), line, body_at(t, m.start())))
    return hits


def find(name):
    """TCS Android (saga)."""
    return find_in(SAGA, name)


def find_pc(name):
    """TCS PC (saga-pc): the same compiler as ours, so its bodies are the
    first place to look."""
    return find_in(SAGA_PC, name)


def main(argv):
    if not argv or argv[0].startswith("-"):
        sys.exit(__doc__)
    if not SAGA.is_dir() and not SAGA_PC.is_dir():
        sys.exit(f"no checkout of saga-pc or saga in {reference.ROOT / reference.FOLDER}")
    names = progress.load()[2]
    for arg in argv:
        name = arg
        if arg.lower().startswith("0x"):
            full = names.get(int(arg, 16))
            if not full:
                print(f"// {arg}: no known name"); continue
            name = full.split("(")[0].split(" ")[-1].lstrip("_")
        hits = [("saga-pc", h) for h in find_pc(name)] + [("saga", h) for h in find(name)]
        if not hits:
            print(f"// {name}: not in saga-pc or saga"); continue
        for tree, (path, line, body) in hits:
            print(f"// {name}: {tree} {path}:{line}\n{body}\n")

