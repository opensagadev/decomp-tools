"""Add case-alias symlinks to the Windows headers so Linux tools can find them.

    python3 vc8/casefold.py TOOLCHAIN SOURCE      (make vc8, after vc8/setup.py)

cl.exe under wibo does not care about case; clangd on Linux does (the SDK has `Windows.h`, code says `<windows.h>`). For
each include dir of the toolchain: link every header's all-lowercase name, plus every spelling any header or file of
SOURCE actually #includes. Idempotent.
"""
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc8 import compilers

INC = re.compile(rb'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M)


def main(argv):
    if len(argv) != 2 or argv[0].startswith("-"):
        sys.exit(__doc__)
    toolchain, source = map(Path, argv)
    names = [name for c in compilers.COMPILERS.values() for name in (f"{c.folder}/include", f"{c.sdk}/Include")]
    dirs = [d for name in ("dxsdk/Include", "dxsdk-apr2006/Include", *names) if (d := toolchain / name).is_dir()]
    wanted = set()
    for d in dirs + [source]:
        for f in d.rglob("*"):
            if f.is_file() and f.suffix.lower() in (".h", ".hpp", ".inl", ".c", ".cpp", "") and f.stat().st_size < 2_000_000:
                wanted.update(m.decode("latin-1").replace("\\", "/") for m in INC.findall(f.read_bytes()))
    made = 0
    for d in dirs:
        for sub in [p for p in d.rglob("*") if p.is_dir()] + [d]:
            names = {p.name for p in sub.iterdir()}
            lower = {}
            for n in names:
                lower.setdefault(n.lower(), n)
            want_here = {w.split("/")[-1] for w in wanted} | {n.lower() for n in names}
            for w in want_here:
                real = lower.get(w.lower())
                if real and w != real and w not in names:
                    os.symlink(real, sub / w)
                    names.add(w)
                    made += 1
    print(f"casefold: {made} case-alias links in {', '.join(str(d) for d in dirs)}")


if __name__ == "__main__":
    main(sys.argv[1:])
