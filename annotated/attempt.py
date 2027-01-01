"""Measure a candidate body of one function, without touching src/.

    Judge().evaluate(src, addr, name, code, d)
        compile `code` in place of the function in a copy of its file under `d`, score it

tools/decomp-tools/decomp.py permute and tools/decomp-tools/decomp.py spell judge through this. The candidate replaces
the target's definition in a copy of the source file, compiled with the file's
own flags and its directory on the include path, so src/ only ever sees a winner
the caller writes.

Exact means what CI means: bytes equal at our relocations, no code missing
at the end (tools/decomp-tools/decomp.py match) and the manifest entry satisfied
(tools/decomp-tools/decomp.py manifest check). Otherwise the score is fuzzy's.
"""
import io
import re

import manifest
import match
from . import fuzzy, game, marked
from vc8 import diffclass, whyline
from vc8.reduced import body, cl, read_function

TU = match.BUILD / "loop" / "tu"


def span(text, addr):
    """(start, opening brace, end) of the definition annotated with `addr`; comments above it stay outside."""
    m = re.search(rf"//\s*(?:FUNCTION|STUB):\s*{match.MODULE}\s+0x0*{addr:x}\b[^\n]*\n", text, re.I)
    if not m:
        raise LookupError(f"no annotation for {addr:#x}")
    start = m.end()
    while True:
        line = text[start:text.find("\n", start) + 1 or len(text)]
        if not line or (line.strip() and not line.lstrip().startswith("//")):
            break
        start += len(line)
    opened, end = body(text, start)
    return start, opened, end


class Judge:
    """Holds what every evaluation needs: the original and the manifest."""

    def __init__(self):
        self.original = game.Original()
        self.sig = set()
        self.ranked = {}

    @staticmethod
    def symbol(src, addr, name, obj):
        """The linker name of the function in an object evaluate() made."""
        return game.linker_name(obj, match.find(match.functions_in_obj(obj), name, match.SIG.get((src, addr)))[1])

    def rank(self, addr, compiled, relocs):
        """evaluate()'s result for compiled code, without the report. Many sources compile to the
        same bytes, so results are kept."""
        k = (addr, compiled, *relocs)
        if k not in self.ranked:
            self.ranked[k] = self._rank(addr, compiled, relocs)[0]
        return self.ranked[k]

    def _rank(self, addr, compiled, relocs):
        """(the result, the original's instructions, ours)"""
        o = self.original
        original, target = o.target(addr, o.size(addr, len(compiled)))
        insns = match.insns(compiled, addr, len(compiled), relocs=relocs)
        ours, exact = game.shown(insns, addr), o.exact(addr, compiled, relocs)
        entries = o.ends.get(addr)
        if exact and entries and manifest.check(entries, compiled, relocs):
            exact = False
        out = {"exact": exact, "score": 100.0, "class": "exact", "hunks": 0, "spots": 0, "first_diff": ""}
        if not exact:
            d = diffclass.describe(target, ours)
            out.update({"score": min(round(fuzzy.ratio(original, insns), 1), 99.9),
                        "hunks": d["diff_hunks"], "class": d["diff_class"]})
        return out, target, ours

    def evaluate(self, src, addr, name, code, workdir, text=None, symbol=None):
        """{"exact", "score", "class", "hunks", "first_diff", "spots"} or {"error"} for `code` as the function at addr.
        `text` stands in for the file when the function is not in it yet. With the function's linker
        name as `symbol` there is no report: "spots" and "first_diff" stay empty, in half the time."""
        if src not in self.sig:  # fills match.SIG for this file
            match.annotations(src)
            match.annotations(src, stubs=True)
            self.sig.add(src)
        text = text or marked.read(src)
        start, _, end = span(text, addr)
        workdir.mkdir(parents=True, exist_ok=True)
        copy, obj, listing = workdir / src.name, workdir / "out.obj", workdir / "out.cod"
        copy.write_text(text[:start] + code + text[end:])
        whole, part = copy, src
        while (including := match.including(part)) is not None:  # compiled with the files that include it
            whole = workdir / including.name
            whole.write_text(re.sub(rf'(#[ \t]*include[ \t]*")[^"\n]*?{re.escape(part.name)}"', rf'\g<1>{part.name}"', including.read_text()))
            part = including
        obj.unlink(missing_ok=True)
        r = cl(match.unit(src), whole, *(() if symbol else ("/FAsc", f"/FaZ:{listing}")), f"/FoZ:{obj}")
        if r.returncode or not obj.is_file():
            errors = [l.split(" : ", 1)[-1].strip() for l in (r.stdout + r.stderr).splitlines() if " error " in l]
            return {"error": "compile: " + "; ".join(errors[:3])[:500]}
        try:
            if symbol:
                return self.rank(addr, *read_function(obj, symbol))
            (compiled, relocs), key = match.find(match.functions_in_obj(obj), name, match.SIG.get((src, addr)))
        except LookupError as e:
            return {"error": f"not in the object: {e}"[:300]}
        out, target, ours = self._rank(addr, compiled, relocs)
        if out["exact"]:
            return out
        entries = whyline.parse_listing(listing.read_text(errors="replace"), game.linker_name(obj, key))
        lines = copy.read_text().splitlines()

        def source_line(file, line):
            mine = file is None or file.replace("\\", "/").lower().endswith("/" + copy.name.lower())
            return lines[line - 1].strip() if mine and 0 < line <= len(lines) else "(in a header)"

        buf = io.StringIO()
        found = whyline.report(target, ours, entries, source_line, context=2, out=buf)
        first = buf.getvalue().split("\n== spot 2 ")[0].split("\n", 2)[-1].strip()
        out.update(spots=len(found), first_diff=first)
        return out


def better(a, b):
    """Is result `a` better than `b` (None or a result)? Exact, then score, then fewer hunks."""
    if "error" in a:
        return False
    if b is None or "error" in b:
        return True
    return (a["exact"], a["score"], -a["hunks"]) > (b["exact"], b["score"], -b["hunks"])
