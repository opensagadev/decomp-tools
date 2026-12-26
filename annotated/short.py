"""Compact disasm listings: same instructions, no raw bytes, addresses only
where a jump lands. Sizes: `[x]` dword, `w[x]` word, `b[x]` byte, `q[x]` qword.

    short 0x5c8fd0 [0x...]
"""
import re
import sys

from . import disasm

LINE = re.compile(r"([0-9a-f]{8})  [0-9a-f]+ +(\S.*)")


def compact(lines):
    """disasm.Listing's lines, shortened."""
    rows = [(LINE.fullmatch(line), line) for line in lines]
    targets = {int(t, 16) for m, _ in rows if m for t in re.findall(r"^j\w+ 0x([0-9a-f]+)", m[2])}
    targets |= {int(t, 16) for m, line in rows if not m and line.startswith("table")
                for t in re.findall(r"0x([0-9a-f]+): ", line)}
    ended = False  # code after a jmp or ret is reached by a jump table or not at all
    for m, line in rows:
        if not m:
            yield line
            continue
        code = re.sub(r"\bdword ptr \[", "[", m[2])
        code = re.sub(r"\b([bwq])(?:yte|ord|word) ptr \[", r"\1[", code)
        code = re.sub(r" ([+*-]) (?=[^\[]*\])", r"\1", code).replace(", ", ",").rstrip()
        yield f"{m[1][2:]}: {code}" if int(m[1], 16) in targets or ended else f" {code}"
        ended = code.startswith(("jmp", "ret"))


def main(argv):
    if not argv or any(a.startswith("-") for a in argv):
        sys.exit(__doc__)
    listing = disasm.Listing()
    print("\n".join(compact([line for arg in argv for line in listing.lines(int(arg, 16))])))
