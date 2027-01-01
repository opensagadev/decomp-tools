"""Check src/ against the hashes its game publishes, without the exe.

The module manifest is the command, and says in its docstring how to call it: commands/manifest.py, or a game's own
tools/manifest.py. It sets what is the game's and takes the rest from here with `from annotated.verifying import *`, its
last import:

    HASHES              retail-hashes.csv, which judges alone (annotated/retail.py)
    MANIFEST            a file in build/: the functions of the exe with what their operands refer to (annotated/hashes.py)
    STARTS              function starts the generator can't find, and false ones (`-address`)
    UNCHECKED           what src/ may compile unchecked, one digest a line (annotated/surface.py)
    ALLOWED             {file: sha256} of third-party code that may have asm and the like, and of its license
    ASM                 {address: sha256} of the game's own asm functions, from the // FUNCTION: line to the closing brace
    ASM_MACROS          may be missing: {file: sha256} of headers whose macros are the asm of the game's own source. Only
                        functions that ASM pins may use them, so such a header holds nothing else
    LAYOUT_EXEMPT       {file: why} of the files whose functions may interleave with others
    NOTES               the folder of the notes on functions, 0x<address>.md
    ONLY_NOTES          the folder that may hold nothing but .md files
    PRAGMAS             the pragmas src/ may use beside annotated/surface.py's
    OTHER_FILES         may be missing: suffixes of files in src/ that the compiler does not read, such as ".rc"
    OTHER_BUILDS        may be missing: the macros that only a build of our own defines, such as a debug build. What
                        stands in their `#ifdef` is not in the original
"""
import hashlib
import os
import re
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from functools import lru_cache
from multiprocessing import get_context
from pathlib import Path

import manifest
import match
import progress
import reloccheck

from annotated import libraries, made, retail, surface, symbols
from annotated.hashes import *  # noqa: F403
from annotated.hashes import known_starts
from vc8 import setup

# Source that CI compiles. File names reach a compiler command line, so keep
# them boring. Hand-written machine code (inline asm, _emit, naked functions,
# custom code sections) would "match" without being decompiled and would put
# the game's code into the repo, so it is refused here, not left to review.
SAFE_PATH = re.compile(r"[A-Za-z0-9_./-]+")
LOOSE = re.compile(r"//\s*(FUNCTION|STUB|SYNTHETIC):\s*" + match.MODULE + r"\s+0x([0-9a-fA-F]+)")
IN_FILE = re.compile(r"//\s*(?:FUNCTION|SYNTHETIC|GLOBAL):\s*" + match.MODULE + r"\s+0x[0-9a-fA-F]+")
FORBIDDEN = re.compile(r"\b(?:__asm|_asm|_emit|naked|code_seg|alloc_text)\b|\ballocate(?=\s*(?:\(|$))")
NO_ASM = "a function C can't match stays a // STUB: in C (tools/decomp-tools/docs/manifest.md, \"Asm\")"


TRIGRAPH = {"??=": "#", "??/": "\\", "??'": "^", "??(": "[", "??)": "]", "??!": "|", "??<": "{", "??>": "}", "??-": "~"}
LINE_DIRECTIVE = re.compile(r"^\s*#\s*(?:line\b|\d)", re.M)


def as_compiled(text):
    """text after translation phases 1-2 (VC8 still does trigraphs), so a
    check can't be dodged with ??= or a backslash-newline."""
    text = re.sub(r"\?\?[=/'()!<>-]", lambda m: TRIGRAPH[m.group()], text)
    return re.sub(r"\\\r?\n", "", text)


def asm_macros():
    """What finds a use of a macro out of the headers manifest.ASM_MACROS names, or None."""
    names = set()
    for rel in getattr(manifest, "ASM_MACROS", {}):
        if (match.ROOT / rel).is_file():
            names.update(re.findall(r"^\s*#\s*define\s+(\w+)", as_compiled((match.ROOT / rel).read_text(errors="replace")), re.M))
    return re.compile(r"\b(?:" + "|".join(sorted(names)) + r")\b") if names else None


def pinned_asm(text):
    """The functions in text that are the asm manifest.ASM pins: from the first line of the digest to the closing brace."""
    pins, out = set(manifest.ASM.values()), []
    ends = [0, *(m.end() for m in re.finditer(r"^}$", text, re.M))] if pins else []
    macros = asm_macros()
    for start, end in zip(ends, ends[1:]):
        block = text[start:end]
        if FORBIDDEN.search(block) or macros and macros.search(block):
            starts = [0, *(m.end() for m in re.finditer("\n", block))]
            out += [block[n:] for n in starts if hashlib.sha256(block[n:].encode()).hexdigest() in pins]
    return out


def lint(src, pins, found=None):
    """Why src's text is refused, or None. found: collects its dead branches
    for unchecked.tsv instead of refusing those that aren't in pins."""
    rel = src.relative_to(match.ROOT).as_posix()
    if not SAFE_PATH.fullmatch(rel):
        return f"{rel}: file names may only use A-Z a-z 0-9 _ . / -"
    if surface.known(src):
        return None
    if src.suffix in (".hlsl", *getattr(manifest, "OTHER_FILES", ())):  # read by the shader compiler alone, which lint_expanded() checks
        return None
    text = as_compiled(src.read_text(errors="replace"))
    # lint_expanded() trusts the preprocessor's idea of which file a line
    # came from; #line would let source claim to be a system header
    if LINE_DIRECTIVE.search(text):
        return f"{rel}: #line isn't allowed in src/"
    code = text
    for f in pinned_asm(text):
        code = code.replace(f, "\n" * f.count("\n"))
    bare = surface.uncommented(code)
    if getattr(manifest, "ASM_MACROS", {}).get(rel) != hashlib.sha256(src.read_bytes()).hexdigest():
        macros = asm_macros()
        for k, line in enumerate(bare.split("\n"), 1):
            if FORBIDDEN.search(line):
                return f"{rel}:{k}: inline asm, naked functions and custom code sections aren't allowed in src/; {NO_ASM}"
            if macros and macros.search(line):
                return f"{rel}:{k}: only a function that ASM pins may use a macro out of ASM_MACROS (tools/settings.py)"
    for k, line in enumerate(bare.split("\n"), 1):
        if why := surface.pragma(line):
            return f"{rel}:{k}: {why}"
    for k, pin, line in surface.pasted(bare):
        if found is not None:
            found.add(("pp", pin, rel, line))
        elif ("pp", pin) not in pins:
            return f"{rel}:{k}: a new token paste isn't allowed in src/ (unchecked.tsv)"
    for k, pin, directive in surface.branches(bare, src.suffix == ".cpp"):
        if found is not None:
            found.add(("pp", pin, rel, directive))
        elif ("pp", pin) not in pins:
            return (f"{rel}:{k}: `#{directive}` is a branch that no build of the game compiles; delete it "
                    "(unchecked.tsv)")
    # tools/decomp-tools/decomp.py progress counts every annotation it sees, so each one must be
    # one this check compiles and verifies
    if symbols.kept_file() and (mark := IN_FILE.search(text)):
        return (f"{rel}: `{mark[0]}`: {symbols.kept_file().name} has the addresses; delete the comment and run "
                "tools/decomp-tools/decomp.py symbols")
    loose = sorted(int(a, 16) for _, a in LOOSE.findall(text))
    if loose and src.suffix not in (".c", ".cpp"):
        return f"{rel}: annotations go in the .c/.cpp that defines the function"
    if loose and loose != sorted(a for a, _ in match.commented(src) + match.commented(src, stubs=True)):
        return f"{rel}: an annotation isn't attached to a function (or a // SYNTHETIC: has no name)"
    # an address the manifest has no entry for is no function start it knows:
    # a // FUNCTION: there can't be verified, a // STUB: can never be promoted,
    # and tools/decomp-tools/decomp.py progress has no size for either
    unknown = [a for a in loose if a not in known_starts()]
    if unknown:
        return (f"{rel}: 0x{unknown[0]:08x} is not a function start in the manifest; fix the address, or "
                f"add it to {manifest.STARTS.relative_to(match.ROOT)} and regenerate (tools/decomp-tools/docs/manifest.md)")
    return None


@lru_cache(maxsize=None)
def norm(path):
    return os.path.realpath(path).lower() + "/"


def _expanded(src):
    return _lint_expanded(src)


def lint_expanded(src, pins, found=None):
    """After the preprocessor: every line comes from src/ or the toolchain's
    headers (nothing else on the machine gets read into a build log), and
    lint()'s code check holds for the src/ ones, so a macro can't paste a
    forbidden keyword together. The headers have asm of their own. What of src/
    then holds the checkout's path or the time has to be pinned or gone; found
    as in lint()."""
    tools = tuple(norm(d) for d in (match.VC8, match.vc8_bin(src).parent, match.DXSDK, match.WINSDK6))
    root = norm(match.SRC)
    allowed = {norm(p) for p in (*(match.ROOT / k for k in manifest.ALLOWED), *setup.FETCHED)}  # lint() checked their content
    rel = src.relative_to(match.ROOT)
    # each asm line of a pinned function may come out of the preprocessor once
    asm = [line for f in pinned_asm(as_compiled(src.read_text(errors="replace"))) for line in f.splitlines()]
    pinned = Counter(line.strip() for line in asm if FORBIDDEN.search(line))
    macros = asm_macros()
    uses = sum(bool(macros.search(line)) for line in asm) if macros else 0  # each may become one line of asm
    try:
        lines = match.preprocess(src)
    except LookupError as e:
        return f"{rel}: {e}"
    where = {}  # origin as cl spells it -> where it really is, normalized
    ours = []   # the text of src/ files
    for f, text in lines:
        if f not in where:
            p = match.on_disk(f) if f else None
            where[f] = norm(p) if p else None
        if where[f] is None:
            return f"{rel}: includes {f}, which can't be located"
        f = where[f]
        if f.endswith(".hlsl/"):
            return f"{rel}: includes {f[:-1]}, but no check reads shaders, so only the shader compiler may"
        if f.startswith(tools) or f in allowed:
            continue
        if not f.startswith(root):
            return f"{rel}: includes {f[:-1]}, which is outside src/ and the toolchain"
        ours.append(text)
        if dated := surface.DATED.search(text):
            return f"{rel}: after macros: {dated[0]} may be the time of the build, which would differ from day to day"
        for line in text.splitlines() if FORBIDDEN.search(text) or "pragma" in text else ():
            code = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)  # not inside string literals
            if why := surface.pragma(code):
                return f"{rel}: after macros: {why}"
            if FORBIDDEN.search(code):
                if pinned[line.strip()]:
                    pinned[line.strip()] -= 1
                    continue
                if uses:
                    uses -= 1
                    continue
                return f"{rel}: after macros, inline asm / naked / code sections: {line.strip()[:80]}; {NO_ASM}"
    for pin, statement in surface.path_uses("\n".join(ours), match.ROOT):
        if pin is None:
            return (f"{rel}: after macros: `{statement[:200]}` holds the checkout's path (__FILE__), which may only be "
                    "an argument of a function called by its plain name (tools/decomp-tools/docs/manifest.md)")
        if found is not None:
            found.add(("path", pin, rel.as_posix(), statement[:200]))
        elif ("path", pin) not in pins:
            return (f"{rel}: after macros: `{statement[:200]}` holds the checkout's path (__FILE__), so its code could "
                    "differ from machine to machine; a use not in unchecked.tsv isn't allowed (tools/decomp-tools/docs/manifest.md)")
    return None


def layout_violations(placed):
    """[(file, other, [functions of file inside other's range], [functions of
    other inside file's range])] for files whose address ranges overlap.
    placed: {file: [(start, end, name)]}. An overlap always puts a start of
    one file inside the other's range, i.e. a function between its functions."""
    rng = {f: (min(a for a, _, _ in fs), max(e for _, e, _ in fs)) for f, fs in placed.items() if fs}
    order = sorted(rng, key=rng.get)
    out = []
    for i, f in enumerate(order):
        for g in order[i + 1:]:
            if rng[g][0] >= rng[f][1]:
                break
            inside = lambda x, y: [(a, n) for a, _, n in placed[x] if rng[y][0] <= a < rng[y][1]]  # noqa: E731
            out.append((f, g, inside(f, g), inside(g, f)))
    return out


# The linker collects these from every file and puts them behind the rest of the code: the initializers of variables,
# what runs for them at exit, and what an exception runs. There each file's functions are together again.
APART = (".text$x", ".text$yc", ".text$yd")


def verify_layout(placed, complete):
    """Problems with where the matched functions of each file sit. complete:
    every // FUNCTION is in placed, so a missing overlap means there is none."""
    files = Counter(a for fs in placed.values() for a in {a for a, _, _ in fs})
    # what several files have at one address is a copy of each, such as a handler of a template: it is the first file's
    live = {f: [x for x in fs if files[x[0]] == 1] for f, fs in placed.items() if f not in manifest.LAYOUT_EXEMPT}
    probs = []
    for f, g, fin, gin in layout_violations(live):
        show = lambda xs: ", ".join(f"{n} {a:#x}" for a, n in xs[:3]) + (f" (+{len(xs) - 3})" if len(xs) > 3 else "")  # noqa: E731
        probs.append(f"{f} and {g} interleave: " + "; ".join(
            m for m in (fin and f"{f}'s {show(fin)} lie in {g}'s range", gin and f"{g}'s {show(gin)} lie in {f}'s range") if m))
    for f, why in manifest.LAYOUT_EXEMPT.items():
        if complete and f in placed and not any(f in (a, b) for a, b, _, _ in layout_violations(
                {k: v for k, v in placed.items() if k == f or k not in manifest.LAYOUT_EXEMPT})):
            probs.append(f"{f} no longer interleaves with another file: delete its LAYOUT_EXEMPT entry")
    return probs


def duplicate_addresses(srcs):
    """Addresses that carry more than one annotation, with every place."""
    at = {}
    for src in srcs:
        rel = src.relative_to(match.ROOT).as_posix()
        for n, line in enumerate(src.read_text(errors="replace").splitlines(), 1):
            for _, a in LOOSE.findall(line):
                at.setdefault(int(a, 16), []).append(f"{rel}:{n}")
    return [f"0x{a:08x} is annotated more than once: {' and '.join(p)}" for a, p in at.items() if len(p) > 1]


# A note on a function (manifest.NOTES) written while its function was a stub says what blocks it.
# Once the function matches the note has to say so, or the next reader works
# from blockers that are gone.
SAYS_MATCHED = re.compile(r"\[confirmed\][^\n]*\bmatch(?:ed|es)\b", re.I)


def stale_notes(matched):
    """(note, why) for each note of a matched address that doesn't say so."""
    for note in sorted(manifest.NOTES.glob("*.md")):
        try:
            addr = int(note.stem, 16)
        except ValueError:
            continue
        if addr in matched and not SAYS_MATCHED.search(note.read_text(errors="replace")):
            rel = note.relative_to(match.ROOT)
            yield rel, (f"{rel}: {addr:#010x} is matched now. Delete the note, or cut what no longer "
                        "holds and add a line `- [confirmed] matched: <what did it>`")


# What the last whole verify() found besides the functions of src/, for annotated/results.py: {address: whether it is code} of
# the variables, literals and library functions, and {address: Piece} of the variables that differ
defined, differing = {}, {}


def verify(argv, found=None):
    """The problems with src/. found: collects what unchecked.tsv has
    to pin instead of refusing what it doesn't."""
    stubs = "-s" in argv
    files = {Path(a).resolve() for a in argv if a.endswith((".c", ".cpp"))}
    judge = retail.Judge(manifest.HASHES)
    pins = surface.pins()
    good = bad = other = stub_good = stub_bad = 0  # bad: functions; other: LINT, DUP, LAYOUT
    fails = []
    # all of src/, or the files asked for and every header they could include
    every = [p for p in sorted(match.SRC.rglob("*"))
             if (not files or p.suffix not in (".c", ".cpp") or p.resolve() in files) and not match.not_built(p)]
    for src in every:  # lint first, headers included: they get compiled too
        # a symlink could pull any file on the machine into a build log
        why = surface.stray(src) or (lint(src, pins, found) if src.is_file() else None)
        if why:
            other += 1
            fails.append((0, "-", src.relative_to(match.ROOT), why))
            print(f"LINT  {why}")
    for why in () if files else filter(None, map(surface.stray, sorted(manifest.ONLY_NOTES.rglob("*")))):
        other += 1
        fails.append((0, "-", "notes", why))
        print(f"LINT  {why}")
    complete = not other  # every file in src/ gets compiled
    asked = {match.unit(p) for p in every if p.suffix in (".c", ".cpp")}
    srcs = [] if other else [p for p in match.sources() if p in asked]  # never compile a refused tree
    placed = {}  # file -> [(start, end, name)] of the matched functions
    apart = {section: {} for section in APART}  # the same for those the linker puts elsewhere
    built = []   # (TU, [(addr, name)] that matched): relocation targets are checked once every TU exists
    todo = []
    for src in srcs:
        ann = [(a, n, False) for a, n in match.annotations(src)]
        unmatched = match.annotations(src, stubs=True)
        if unmatched and match.COMPLETE:  # tools/hybrid.py would run them, compared with nothing
            other += 1
            why = (f"{src.relative_to(match.ROOT)}: // STUB: isn't allowed ("
                   + ", ".join(f"{a:#010x}" for a, _ in unmatched) + "): what CI merges has to match")
            fails.append((0, "-", src.relative_to(match.ROOT), why))
            print(f"LINT  {why}")
        if stubs:
            ann += [(a, n, True) for a, n in unmatched]
        todo.append((src, ann))  # one without annotations is compiled too
    # what tools/decomp-tools/decomp.py progress counts by the symbol file has to be what this compares
    checked = {a for _, ann in todo for a, _, _ in ann} | {a for src, _ in todo for a, _ in match.annotations(src, stubs=True)}
    for address, (path, name) in sorted(symbols.placed().items()) if symbols.in_use() and not files and not other else ():
        if address not in checked:
            other += 1
            why = f"{path}: the symbol file has {name} at {address:#010x} there, src/ has not: tools/decomp-tools/decomp.py symbols"
            fails.append((address, name, path, why))
            print(f"LINT  {why}")
    for rel, why in stale_notes({a for _, ann in todo for a, _, is_stub in ann if not is_stub}):
        other += 1
        fails.append((0, "-", rel, why))
        print(f"LINT  {why}")
    # It mostly reads text, so threads would wait for each other; `found` is filled in this process.
    global _lint_expanded
    _lint_expanded = lambda src: lint_expanded(src, pins, found)  # noqa: E731
    with (ThreadPoolExecutor(os.cpu_count()) if found is not None else
          ProcessPoolExecutor(os.cpu_count(), get_context("fork"))) as ex:
        refused = dict(zip((src for src, _ in todo), ex.map(_expanded, [src for src, _ in todo], chunksize=1)))
    match.compile_all([src for src, _ in todo if not refused[src]])  # never compile a refused file
    tus = {src: reloccheck.TU(src, match.compile_tu(src)) for src, _ in todo if not refused[src]}
    reloccheck.demangle_all(tus.values())
    for src, ann in todo:
        rel = src.relative_to(match.ROOT)
        why = refused[src]
        if why:
            other += 1
            complete = False
            fails.append((0, "-", rel, why))
            print(f"LINT  {why}")
            continue
        tu = tus[src]
        objf = match.functions_in_obj(tu.obj)
        ok = []
        for addr, name, is_stub in ann:
            try:
                (code, _), key = match.find(objf, name, match.SIG.get((src, addr)))
                why = judge.why_not(retail.Piece(tu, symbols.unit_of(src), tu.funcs[key], addr, len(code)))
            except LookupError as e:
                why = str(e)
            if is_stub:
                stub_good += why is None
                stub_bad += why is not None
                if why is None:
                    print(f"STUB-MATCH {addr:08x} {name} (change // STUB: to // FUNCTION:)   [{rel}]")
                continue
            if why is None:
                good += 1
                ok.append((addr, name))
                section = tu.secs[tu.funcs[key].section_idx - 1].name
                where = apart[section] if section in APART else placed
                where.setdefault(rel.as_posix(), []).append((addr, addr + len(code), name))
            else:
                bad += 1
                fails.append((addr, name, rel, why))
                print(f"DIFF  {addr:08x} {name}: {why}   [{reloccheck.location(src, addr)}]")
        built.append((tu, ok))
    # Whole-tree checks: they need every file built (a missing one could make a
    # callee resolve to a namesake), not every function matching.
    if not files and complete:
        for why in duplicate_addresses(srcs):
            other += 1
            fails.append((0, "-", "duplicate", why))
            print(f"DUP  {why}")
        for why in [w for group in (placed, *apart.values()) for w in verify_layout(group, group is placed and not bad)]:
            other += 1
            fails.append((0, "-", "layout", why))
            print(f"LAYOUT  {why}")
        ck = reloccheck.Checker([tu for tu, _ in built], judge)
        from annotated import results  # it needs this module
        known_wrong = results.unfinished()
        defined.clear()
        differing.clear()
        for _, ok in built:
            defined.update(dict.fromkeys((addr for addr, _ in ok), True))
        for piece in retail.variables([tu for tu, _ in built], judge.rows):
            defined[piece.address] = False
            if why := judge.why_not(piece):
                differing[piece.address] = piece
                if piece.address in known_wrong:
                    continue
                other += 1
                rel = piece.tu.src.relative_to(match.ROOT)
                fails.append((piece.address, piece.symbol.name, rel, why))
                print(f"DATA  {piece.address:08x} {piece.symbol.name}: {why}   [{rel}]")
            ck.compared.add((piece.tu.path, piece.symbol.name))
        for item in libraries.items():
            defined[item.row["address"]] = item.function
            if why := libraries.why_not(item, judge.hashes):
                other += 1
                fails.append((item.row["address"], item.row["symbol"], item.unit, why))
                print(f"LIBRARY  {item.row['address']:08x} {item.row['symbol']}: {why}   [{item.unit}]")
        for item in made.items():
            defined[item.address] = False
            if why := made.why_not(item, judge.hashes):
                other += 1
                fails.append((item.address, item.symbol, item.unit, why))
                print(f"MADE  {item.address:08x} {item.symbol}: {why}   [{item.unit}]")
        if absent := sum(item.data is None for item in made.items()):
            print(f"not compared: {absent} variables that another tool than the compiler makes, which is not installed here")
        tus_built = [tu for tu, _ in built]
        defined.update(dict.fromkeys(judge.constants(tus_built), False))
        for address, name, why in judge.misplaced(tus_built):
            other += 1
            fails.append((address, name, progress.SYMBOL_FILE, why))
            print(f"ROW  {address:08x} {name}: {why}   [{Path(progress.SYMBOL_FILE).relative_to(match.ROOT)}]")
        # placed() has only the game's code; outside it, what src/ has is what was compared
        written = symbols.placed().keys() | {addr for _, ann in todo for addr, _, _ in ann}
        for row in [*results.rows(), *results.rows("data")] if results._instead is None else ():
            address = int(row["address"], 16)
            if row["status"] == "exact" and address not in written and address not in defined:
                other += 1
                why = "matching.json calls it exact, but neither src/ nor a library has it: tools/decomp-tools/decomp.py results"
                fails.append((address, row["symbol"], "matching.json", why))
                print(f"ROW  {address:08x} {row['symbol']}: {why}")
        for tu, ok in built:
            for addr, name in ok:
                for off, msg in ck.numbers(tu, addr, name):
                    good -= 1
                    bad += 1
                    rel = tu.src.relative_to(match.ROOT)
                    fails.append((addr, name, rel, f"relocation at +{off:#x}: {msg}"))
                    print(f"DIFF  {addr:08x} {name}: relocation at +{off:#x}: {msg}   [{reloccheck.location(tu.src, addr)}]")
                    break
        wrong = {f[0] for f in fails}
        for tu, addr, name, off, msg in ck.consistency():
            if addr not in wrong:  # one line per function, as above
                wrong.add(addr)
                rel = tu.src.relative_to(match.ROOT)
                why = msg if off is None else f"relocation at +{off:#x}: {msg}"
                if msg.startswith("variable "):  # twice()'s data: no function to mark down
                    other += 1
                    fails.append((addr, name, rel, why))
                    print(f"DUP  {why}   [{rel}]")
                    continue
                good -= 1
                bad += 1
                fails.append((addr, name, rel, why))
                print(f"DIFF  {addr:08x} {name}: {why}   [{reloccheck.location(tu.src, addr)}]")
        for a, n in judge.gaps([(start, end) for group in (placed, *apart.values()) for fs in group.values()
                               for start, end, _ in fs]) if match.COMPLETE else ():
            other += 1
            fails.append((a, "-", "gap", f"{n} B of game code that no matched function has"))
            print(f"GAP   {a:08x} {n:5d} B  no matched function has this code")
        try:
            for src in surface.moved([tu for tu, _ in built]):
                other += 1
                why = "compiles differently from another directory: __FILE__ may only be passed on as it is"
                fails.append((0, "-", src.relative_to(match.ROOT), why))
                print(f"LINT  {src.relative_to(match.ROOT).as_posix()}: {why}")
        except LookupError as e:
            other += 1
            fails.append((0, "-", "__FILE__", str(e)))
            print(f"LINT  {e}")
        same, links = set(), {}
        for tu, _ in built:
            annotated = {m for _, _, m in tu.mangled()}
            same.update(pin for s, pin in surface.functions(tu) if s.name in annotated)
            for raw in surface.defined(tu):
                links.setdefault(raw, []).append(tu.src.relative_to(match.ROOT).as_posix())
        for raw, where in sorted(links.items()):
            if len(where) > 1 and not raw.startswith(reloccheck.COMPILER):
                pin = surface.digest(surface.stable(raw), sorted(where))
                if found is not None:
                    found.add(("dup", pin, " ".join(sorted(where)), raw))
                    continue
                if ("dup", pin) in pins:
                    continue
                other += 1
                why = f"{match.demangle([raw]).get(raw, raw)} is defined in {' and '.join(where)}"
                fails.append((0, "-", "duplicate", why))
                print(f"DUP  {why}")
        for tu, _ in built:  # last: the checks above say which variables were compared
            rel = tu.src.relative_to(match.ROOT).as_posix()
            bad_links, unseen = surface.unchecked(tu, {m for _, _, m in tu.mangled()}, ck.compared, same)
            # of an unfinished game what isn't annotated yet would all be here, of a library what the game doesn't use
            unseen = unseen if match.COMPLETE and tu.src.resolve() not in setup.FETCHED else ()
            why = [f"{rel}: {w}" for w in bad_links]
            if found is not None:
                found.update((kind, pin, rel, tu.dem.get(name, name)) for kind, pin, name in unseen)
            else:
                why += [f"{rel}: {tu.dem.get(name, name)}: " + {
                    "fn": "a function no // FUNCTION: covers, and no copy of one that is",
                    "data": "a variable with a value that no matched function refers to",
                    "eh": "what it does when something is thrown",
                    "sec": "a section the game's code has no need for"}[kind] + "; nothing compares it with the "
                    "original (unchecked.tsv)" for kind, pin, name in unseen if (kind, pin) not in pins]
            for w in why:
                other += 1
                fails.append((0, "-", rel, w))
                print(f"LINT  {w}")
    line = f"{good} functions match the hashes, {bad} differ"
    if other:
        line += f", {other} lint/layout/duplicate problem(s)"
    if stubs:
        line += f"; stubs: {stub_good} match, {stub_bad} don't"
    print(line)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as s:
            s.write(f"### {'✅' if not fails else '❌'} {line}\n\n")
            if fails:
                s.write("| address | function | file | why |\n|---|---|---|---|\n")
                for a, n, f, why in fails:
                    s.write(f"| `{a:08x}` | `{n}` | `{f}` | {why} |\n")
                s.write("\nSee the diff locally: `make match FUNC=0x...` (needs your exe).\n")
    return bad + other


def allow():
    found = set()
    verify([], found=found)
    with open(manifest.UNCHECKED, "w") as out:
        out.write("# kind\tdigest\tfile\tname   what src/ compiles that nothing compares with the original; "
                  "tools/decomp-tools/docs/manifest.md\n# regenerate: tools/decomp-tools/decomp.py manifest allow (never automatically: "
                  "a new line is a maintainer's word for it)\n")
        rows_ = {}
        for kind, pin, rel, name in sorted(found, key=lambda f: (f[0], f[2], f[3], f[1])):
            rows_.setdefault((kind, pin), f"{kind}\t{pin}\t{rel}\t{name}\n")
        out.writelines(rows_.values())
    print(f"manifest: {len(rows_)} entries -> {manifest.UNCHECKED.relative_to(match.ROOT)}")


def generate():
    retail.write()


def run():
    """The command of a game."""
    command, args = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else (None, [])
    if command == "generate" and not args:
        generate()
    elif command == "allow" and not args:
        allow()
    elif command == "verify" and not {a for a in args if a.startswith("-")} - {"-s"}:
        sys.exit(min(verify(args), 125))
    else:
        sys.exit(manifest.__doc__)
