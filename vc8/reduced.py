"""Reduced translation units: compile one function of a file quickly with VC8.

The file is preprocessed once with `cl /E`. Every declaration stays; the bodies
of functions that cannot influence the target's code become prototypes (free
functions) or go away (member functions, declared in their class). Kept are:

- the target and every function defined in the file that it names, transitively
  (VC8 may inline any of them, static or not);
- every function that names a kept static or member function (a static nothing
  references is not emitted, and is inlined differently with fewer callers);
- static functions named outside function bodies (initialisers);
- constructors and destructors (their calls are not visible in the text).

A candidate is spliced in as source text between `#define`s and `#undef`s of
the macros the function uses, so it is compiled without preprocessing anything.

A reduced compile is a filter, never a verdict: symbol ids shift when bodies go
(tools/decomp-tools/notes/symbol-ids.md), and that can change registers.
Unit.fit() wants the full file's bytes and relocations for the unchanged
function, and keeps more bodies until it has them; the caller compiles the full
file when it raises, and again for every result it keeps.

Functions are found in the preprocessed text by marker names put around them before `cl /E`. There is no precompiled
header: it can change VC8's code.
"""
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

import clang.cindex as ci

from . import project

K = ci.CursorKind
FUNCTIONS = (K.FUNCTION_DECL, K.CXX_METHOD, K.CONSTRUCTOR, K.DESTRUCTOR, K.CONVERSION_FUNCTION)
IDENT = re.compile(r"[A-Za-z_]\w*")
MARK = re.compile(r"\bTRYMARK_([a-z]+)_(\d+)\b")
EXTRA = {"i8", "u8", "i16", "u16", "i32", "u32"}  # type names tools/decomp-tools/vc8/mutate.py brings in
BEFORE = (0, 10, 1 << 30)  # Unit.fit(): definitions kept in front of the target
NUMBERED = re.compile(r"^\$(SG[0-9a-f]{8}\.|(LN|L|T))\d+")  # names the compiler numbers by position in the file


def code_chars(text, start=0, end=None):
    """(index, char) of every character outside comments and string/char literals."""
    i, end = start, len(text) if end is None else end
    while i < end:
        c = text[i]
        if text.startswith("//", i):
            i = text.find("\n", i)
            i = end if i < 0 else i
        elif text.startswith("/*", i):
            i = text.find("*/", i + 2)
            i = end if i < 0 else i + 2
        elif c in "\"'":
            j = i + 1
            while j < end and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
        else:
            yield i, c
            i += 1


def body(text, start):
    """(index of the opening brace, index past the closing one) of the definition at `start`."""
    paren = depth = 0
    opened = None
    for i, c in code_chars(text, start):
        if opened is None:
            if c == "(":
                paren += 1
            elif c == ")":
                paren -= 1
            elif c == ";" and not paren:
                raise LookupError("a declaration, not a definition")
            elif c == "{" and not paren:
                opened, depth = i, 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if not depth:
                return opened, i + 1
    raise LookupError("no complete function body")


def cl(src, copy, *args):
    """Run the compiler on a copy of `src` somewhere else: src's flags, src's directory searched for includes."""
    game = project.game
    command = [*game.command(src, f"/I{game.windows(src.parent)}", *args)[:-1], game.windows(copy)]
    return subprocess.run(command, cwd=game.root, capture_output=True, text=True, errors="replace",
                          env=bare_env(command[0], copy.parent))


def bare_env(wibo, tmp):
    """All cl needs. wibo reads every directory on PATH when it starts, and the one temporary files
    go to for each file it opens there: a full PATH or a crowded /tmp costs more than the compile."""
    return {"PATH": os.path.dirname(shutil.which(wibo)), "TMPDIR": str(tmp)}


def read_function(obj, symbol):
    """(bytes, {offset: name the relocation there refers to}) of a function in an object file."""
    data = obj.read_bytes()
    _, sections, _, table, count = struct.unpack_from("<HHIII", data)
    strings = table + 18 * count

    def name(i):
        raw = data[table + 18 * i:table + 18 * i + 8]
        if raw[:4] == b"\0\0\0\0":
            at = strings + int.from_bytes(raw[4:], "little")
            raw = data[at:data.index(b"\0", at)]
        return raw.rstrip(b"\0").decode("latin-1")

    i = 0
    while i < count:
        value, section, kind, _, aux = struct.unpack_from("<IhHBB", data, table + 18 * i + 8)
        if kind == 0x20 and 0 < section <= sections and name(i) == symbol:
            size, at, rel, _, n = struct.unpack_from("<IIIIH", data, 20 + 40 * (section - 1) + 16)
            relocs = (struct.unpack_from("<II", data, rel + 10 * k) for k in range(n))
            return (data[at + value:at + size],
                    {a - value: NUMBERED.sub(r"$\1", name(s)) for a, s in relocs if a >= value})
        i += 1 + aux
    raise LookupError(f"{symbol}: not in the object")


def functions(tu, path):
    """Cursors of the function definitions written in the file itself."""
    pending = list(tu.cursor.get_children())
    while pending:
        c = pending.pop()
        start, end = c.extent.start, c.extent.end
        if start.file is None or start.file.name != str(path) or end.file is None or end.file.name != str(path):
            continue
        if c.kind in (K.LINKAGE_SPEC, K.NAMESPACE, K.UNEXPOSED_DECL):
            pending.extend(c.get_children())
        elif c.kind in FUNCTIONS and c.is_definition():
            yield c


class Definition:
    def __init__(self, cursor):
        self.start, self.end = cursor.extent.start.offset, cursor.extent.end.offset
        self.open = next(c.extent.start.offset for c in cursor.get_children() if c.kind == K.COMPOUND_STMT)
        self.name = cursor.spelling
        self.special = cursor.kind in (K.CONSTRUCTOR, K.DESTRUCTOR)
        self.static = cursor.linkage == ci.LinkageKind.INTERNAL
        self.member = cursor.semantic_parent.kind in (K.CLASS_DECL, K.STRUCT_DECL, K.UNION_DECL, K.CLASS_TEMPLATE)
        # A qualified name is declared elsewhere already and cannot be declared again.
        self.outside = cursor.semantic_parent != cursor.lexical_parent


def definitions(tu, path, text):
    """The Definitions in the file, in order, without those that a macro writes."""
    found = (Definition(c) for c in functions(tu, path))
    return sorted((d for d in found if text[d.open] == "{" and text[d.end - 1] == "}"), key=lambda d: d.start)


def hollow(tu, path, text, start, end):
    """`text` around the function at start:end, (before, after), with the insides of the other
    functions blanked: same offsets and lines, much less for libclang to parse again."""
    out, at = [], 0
    for d in definitions(tu, path, text):
        if not start <= d.start < end:
            out += [text[at:d.open + 1], re.sub(r"[^\n]", " ", text[d.open + 1:d.end - 1])]
            at = d.end - 1
    whole = "".join(out) + text[at:]
    return whole[:start], whole[end:]


def names(text):
    """Identifiers in `text` outside comments and literals."""
    return set(IDENT.findall("".join(c for _, c in code_chars(text))))


def keep_set(roots, defs, text, uses=frozenset()):
    """Definitions whose bodies stay when those of `roots` do (module docstring), and of the functions
    named in `uses`."""
    by_name = {}
    for d in defs:
        by_name.setdefault(d.name, []).append(d)
    for d in defs:
        d.refs = {n for n in IDENT.findall(text[d.open:d.end]) if n in by_name}
    outside, at = [], 0
    for d in sorted(defs, key=lambda d: d.start):
        outside.append(text[at:d.start])
        at = d.end
    named = names("".join(outside) + text[at:])
    pending = list(roots) + [d for d in defs if d.special or d.static and d.name in named]
    pending += [d for n in uses & by_name.keys() for d in by_name[n]]
    keep = set()
    while pending:
        d = pending.pop()
        if d in keep:
            continue
        keep.add(d)
        for n in d.refs:
            pending.extend(by_name[n])
        if d.static or d.member:
            pending.extend(c for c in defs if d.name in c.refs)
    return keep


def macro_block(used, values, files):
    """(#defines, #undefs) for the macros named in `used`: `values` has what the plain ones expand to,
    the text of `files` has the ones with parameters, closed over macros their bodies use."""
    found = {}
    for f in files:
        text = f.read_text(encoding="latin-1") if isinstance(f, Path) else f
        for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+(\w+)((?:[^\n\\]|\\\r?\n|\\.)*)", text, re.M):
            found[m[1]] = m[2].rstrip()  # the last definition wins; a wrong guess fails verify()
    found.update((n, " " + v) for n, v in values.items())
    todo, block = list(used), {}
    while todo:
        n = todo.pop()
        if n in found and n not in block:
            block[n] = found[n]
            todo.extend(IDENT.findall(found[n]))
    return ("".join(f"#define {n}{b}\n" for n, b in block.items()), "".join(f"#undef {n}\n" for n in block))


def included(name):
    """The file that a #line of the compiler's /E output names, or None."""
    path = re.sub(r"^[A-Za-z]:", "", re.sub(r"\\+", "/", name))
    found = project.on_disk(os.path.join(project.game.root, path))
    return found and Path(found)


class Unit:
    """The reduced unit of one function: `text` is the file, `start:end` the function in it, `uses`
    what the candidates may name besides it."""

    def __init__(self, src, text, start, end, tu, work, uses=frozenset()):
        self.suffix, self.text, self.work, self.uses = src.suffix, text, work, uses
        # Debug info is not code.
        self.command = [f for f in project.game.command(src)[:-1] if f not in ("/Z7", "/Zi", "/ZI")]
        work.mkdir(parents=True, exist_ok=True)
        self.defs = definitions(tu, src, text)
        self.target = next((k for k, d in enumerate(self.defs) if start <= d.start and d.end <= end), None)
        if self.target is None:
            raise LookupError("the function's definition is not where its annotation is")
        # Every name the function uses, each after a mark: what comes back changed is a macro.
        wanted = sorted(names(text[start:end]) | uses | EXTRA)
        marks = [(start, "".join(f" TRYMARK_probe_{k} {n}" for k, n in enumerate(wanted)) + " TRYMARK_target_0 "),
                 (end, " TRYMARK_end_0 ")]
        for k, d in enumerate(self.defs):
            if k != self.target:
                marks += [(d.start, f" TRYMARK_from_{k} "), (d.open, f" TRYMARK_body_{k} "), (d.end, f" TRYMARK_past_{k} ")]
        out, at = [], 0
        for offset, mark in sorted(marks):
            out += [text[at:offset], mark]
            at = offset
        copy = work / src.name
        copy.write_text("".join(out) + text[at:], encoding="latin-1")
        r = cl(src, copy, "/E")
        if r.returncode:
            raise LookupError("the file does not preprocess")
        self.parts = MARK.split(r.stdout)
        expanded = {int(k): " ".join(after.split()) for kind, k, after in self._marks() if kind == "probe"}
        values = {n: expanded[k] for k, n in enumerate(wanted) if expanded.get(k, n) != n}
        own = next((after for kind, _, after in self._marks() if kind == "target"), "")
        used = (names(text[start:end]) | uses) - set(IDENT.findall(own)) | set(values)
        files = [included(m) for m in dict.fromkeys(re.findall(r'^#line \d+ "(.*)"', r.stdout, re.M))
                 if re.split(r"[\\/]", m)[-1].lower() != src.name.lower()] if used else []
        self.defines, self.undefs = macro_block(used, values, [f for f in files if f] + [text[:start]])
        self.defines += f"#line {text.count(chr(10), 0, start) + 1}\n"
        self.reduce(0)

    def _marks(self):
        return zip(self.parts[1::3], self.parts[2::3], self.parts[3::3])

    def reduce(self, before):
        """Drop every body that may go, but none of the `before` definitions in front of the target."""
        roots = self.defs[max(0, self.target - before):self.target + 1]
        keep = keep_set(roots, self.defs, self.text, self.uses)
        self.kept = len(keep)
        out, side, skip = [[self.parts[0]], [], []], 0, None
        for kind, k, after in self._marks():
            if kind in ("target", "end"):
                side += 1
            elif kind == "probe":
                continue
            elif kind == "past":
                skip = None
            elif self.defs[int(k)] not in keep:
                d = self.defs[int(k)]
                whole = d.member or d.outside
                if kind == "body" and not whole:
                    out[side].append(";")
                if kind == "body" or whole:
                    skip = k
            if skip is None:
                out[side].append(after)
        if side != 2 or skip is not None:
            raise LookupError("the function is not in the preprocessed file")
        head, _, tail = ("\n".join(l for l in "".join(part).splitlines() if l.strip() and not l.startswith("#line"))
                         for part in out)
        self.head, self.tail = f"{head}\n{self.defines}", f"\n{self.undefs}{tail}\n"

    def fit(self, code, symbol, want):
        """Reduce as far as gives `want`, the full file's read_function(), for the unchanged `code`.
        Bodies before the function matter most: they decide how many symbol ids went before its own."""
        for before in BEFORE:
            self.reduce(before)
            if self.compile([code], symbol)[0] == want:
                return
        raise LookupError("no reduced unit gives the full file's code")

    def objects(self, codes):
        """[the object, or None when it does not compile] for each text of the function; the next call overwrites them.
        One cl run takes them all: starting it costs as much as compiling a small unit."""
        windows, sources = project.game.windows, []
        for k, code in enumerate(codes):
            one = self.work / f"r{k}{self.suffix}"
            one.write_text(self.head + code + self.tail, encoding="latin-1")
            one.with_suffix(".obj").unlink(missing_ok=True)
            sources.append(one)
        # /Fo wants a folder to end in a slash.
        out = windows(self.work / "r").removesuffix("r")
        subprocess.run([*self.command, f"/Fo{out}", *map(windows, sources)], cwd=project.game.root,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=bare_env(self.command[0], self.work))
        objects = [one.with_suffix(".obj") for one in sources]
        return [obj if obj.is_file() else None for obj in objects]

    def compile(self, codes, symbol):
        """[(bytes, relocations) or None when it does not compile] for each text of the function."""
        out = []
        for obj in self.objects(codes):
            try:
                out.append(obj and read_function(obj, symbol))
            except (OSError, LookupError):
                out.append(None)
        return out
