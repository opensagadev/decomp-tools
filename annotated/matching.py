"""Compile annotated source and compare each function's bytes with the original.

The module match is the command, and says in its docstring how to call it: commands/match.py, or a game's own tools/match.py.
It sets what is the game's and takes the rest from here with `from annotated.matching import *`, its last import:

    ROOT, SRC, BUILD    the checkout, its source, and the folder for objects
    VC8                 the compiler's folder, whichever compiler it is (COMPILER in tools/settings.py)
    MODULE              the name in `// FUNCTION: MODULE 0x...`
    FUNCTIONS, ENDS     Ghidra's functions (address, size, name) and the manifest's possible ends (address, length, ...)
    COMPLETE            True when every function is written: code that no function matches is then an error
    vc8_bin(src)        the folder of the cl.exe that builds src
    cflags(src)         its options, the include folders among them
    open_exe()          the original, as a pefile.PE
    game_names()        {address: name} of the original's functions, beside what src/ annotates
    corrected(sizes)    changes {address: size} where the game knows better
    also_wrong(pe, address, code, relocs)
                        [(offset, what)] that is wrong in a function whose bytes match
    LABEL               what the last line starts with

A game with COMPLETE set also has GAME, the address ranges of its code, and LIBRARY, the library functions between them,
in the module progress.
"""
import atexit
import hashlib
import json
import os
import pickle
import re
import signal
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

import match
from annotated import symbols
from compare import recorded
from vc8 import coff
from vc8.project import on_disk

ANNOT = re.compile(r"//\s*FUNCTION:\s*" + match.MODULE + r"\s+0x([0-9a-fA-F]+)")
IDENT = re.compile(r"((?:[A-Za-z_~][\w~]*(?:<[^()]*>)?::)*"
                   r"(?:operator\s*(?:\(\)|[^\s(]+)|[A-Za-z_~][\w~]*)(?:<[^()]*>)?)\s*\(")
TYPEDEF = {"u8": "unsigned char", "i8": "char", "u16": "unsigned short", "i16": "short",
           "u32": "unsigned int", "i32": "int", "BOOL": "int", "u64": "unsigned __int64",
           "i64": "__int64", "f32": "float", "f64": "double"}
# `unsigned id`: the int goes without saying
BARE_SIGN = re.compile(r"\b(?:un)?signed\b(?!\s+(?:char|short|int|long|__int64)\b)")

@lru_cache(maxsize=None)
def untemplate(s):
    """Drop template arguments: our src and the demangler spell them differently."""
    prev = None
    while prev != s:
        prev, s = s, re.sub(r"<[^<>()]*>", "", s)
    return s
DECLSPEC = re.compile(r"__declspec\s*\([^()]*(?:\([^()]*\)[^()]*)*\)")
SIG = {}  # (path, addr) -> source parameter list, to tell overloads apart

def die(msg):
    print("match: " + msg, file=sys.stderr)
    sys.exit(2)

STUB_ANNOT = re.compile(r"//\s*STUB:\s*" + match.MODULE + r"\s+0x([0-9a-fA-F]+)")
# reccmp style, for compiler-generated functions with no source line: the
# name is on the annotation, as llvm-undname prints it, e.g.
#   // SYNTHETIC: MODULE 0x005a3c30 FadeBase::`scalar deleting destructor'
SYNTH_ANNOT = re.compile(r"//\s*SYNTHETIC:\s*" + match.MODULE + r"\s+0x([0-9a-fA-F]+)\s+(\S.*?)\s*$")
UNDNAME = {"destructor'": "dtor'"}  # reccmp spelling -> llvm-undname spelling

class Memo:
    """Results of a pure function of file contents, kept in build/memo/ from one
    run to the next. Keys are content hashes and the file name carries the hash
    of the code that computed them, so an entry is right or it is not found."""
    KEEP = 4000  # entries; the least recently used go first

    def __init__(self, name):
        code = hashlib.sha1()
        for f in (match.__file__, __file__, Path(__file__).with_name("relocations.py"), coff.__file__):
            code.update(Path(f).read_bytes())
        self.path = match.BUILD / "memo" / f"{name}-{code.hexdigest()[:12]}"
        self.old, self.used, self.dirty = None, {}, False

    def get(self, key, make):
        if self.old is None:
            try:
                self.old = pickle.loads(self.path.read_bytes())
            except (OSError, EOFError, pickle.UnpicklingError):
                self.old = {}
            atexit.register(self.save)
        if key not in self.used:
            hit = key in self.old
            self.used[key] = self.old.pop(key) if hit else make()
            self.dirty |= not hit
        return self.used[key]

    def save(self):
        if not self.dirty:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        part = self.path.with_name(f"{self.path.name}.{os.getpid()}")
        part.write_bytes(pickle.dumps(dict(list({**self.old, **self.used}.items())[-self.KEEP:])))
        os.replace(part, self.path)

_ANNOTATIONS = Memo("annotations")

def asked_for(path, line):
    """Whether this run is about that annotation: it is, unless the command
    line names other files or addresses. Several people can edit one tree, and
    a half-written annotation should only stop a run that needs it."""
    files = [a for a in sys.argv[1:] if a.endswith((".cpp", ".c"))]
    addrs = {int(a, 16) for a in sys.argv[1:] if re.fullmatch(r"(?:0x)?[0-9a-fA-F]{6,8}", a)}
    return not (files or addrs) or Path(path).resolve() in {Path(f).resolve() for f in files} \
        or int(ANNOT.search(line)[1], 16) in addrs

INCLUDED = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"\n]+\.c(?:pp)?)"', re.M)

@lru_cache(maxsize=None)
def included():
    """{file: [each .cpp or .c it includes, in that order]}. One that another one includes is a part of that unit: it is
    not compiled by itself, and its functions are the unit's."""
    out = {}
    for src in sorted([*match.SRC.rglob("*.cpp"), *match.SRC.rglob("*.c")]):
        names = INCLUDED.findall(src.read_text(errors="ignore"))
        found = [p for p in (Path(os.path.normpath(src.parent / name)) for name in names) if p.is_file()]
        if found:
            out[src] = found
    return out

@lru_cache(maxsize=None)
def _unit_of():
    return {part: src for src, found in included().items() for part in found}

def including(src):
    """The file that includes src, or None."""
    return _unit_of().get(src)

def unit(src):
    """The file src is compiled in: src itself, or the one that includes it."""
    while src in _unit_of():
        src = _unit_of()[src]
    return src

def pieces(src):
    """src and every .cpp or .c it includes."""
    return [src] + [p for part in included().get(src, ()) for p in pieces(part)]

def sources():
    """Every file of src/ that is compiled by itself for the game."""
    return [src for src in sorted([*match.SRC.rglob("*.cpp"), *match.SRC.rglob("*.c")])
            if src not in _unit_of() and not not_built(src)]


def not_built(src):
    """Whether src is a source file of a folder that only a build of our own has: NOT_BUILT of the game's match.py names
    those folders, under src/."""
    return src.suffix in (".c", ".cpp") and any(src.is_relative_to(match.SRC / folder) for folder in getattr(match, "NOT_BUILT", ()))


def annotations(path, stubs=False):
    """[(addr, 'Class::name' or 'name')] in file order (STUBs instead, if asked): from the symbol file if one is in use
    (annotated/symbols.py), else from the comments, those of the .cpp files it includes too."""
    if not symbols.in_use():
        out = []
        for piece in pieces(path):
            found = commented(piece, stubs)
            out += found
            for addr, _ in found if piece != path else ():
                if (piece, addr) in SIG:
                    SIG[(path, addr)] = SIG[(piece, addr)]
        return out
    from . import results
    out = []
    for addr, name, _, shown in symbols.functions(path):
        if (addr in results.unfinished()) != stubs:
            continue
        out.append((addr, name))
        SIG[(path, addr)] = symbols.Exact(shown)
    return out

def commented(path, stubs=False):
    """annotations() by the comments in the file."""
    raw = path.read_bytes()
    out, sigs, lost = _ANNOTATIONS.get((hashlib.sha1(raw).digest(), stubs), lambda: parse_annotations(raw.decode(), stubs))
    for n in lost:
        if not stubs and asked_for(path, raw.decode().splitlines()[n - 1]):
            die(f"{path}:{n}: cannot find a function name after the annotation")
        print(f"match: warning: {path}:{n}: {'STUB' if stubs else 'FUNCTION'} not followed by a function", file=sys.stderr)
    for addr, sig in sigs:
        SIG[(path, addr)] = sig
    return list(out)

def parse_annotations(text, stubs):
    """(annotations, [(addr, source parameter list)], lines of annotations with no function)."""
    lines = text.splitlines()
    out, sigs, lost = [], [], []
    for i, line in enumerate(lines):
        sm = None if stubs else SYNTH_ANNOT.search(line)
        if sm:
            name = sm.group(2)
            for a, b in UNDNAME.items():
                name = name.replace(a, b)
            out.append((int(sm.group(1), 16), name))
            continue
        m = (STUB_ANNOT if stubs else ANNOT).search(line)
        if not m:
            continue
        for j, nxt in enumerate(lines[i + 1:], i + 1):
            s = nxt.strip()
            # a STUB may sit above `#if 0`; skip only blank, comment and
            # preprocessor lines (skipping every line without "(" let markers
            # slide onto an unrelated prototype further down)
            if not s or s.startswith("//") or (stubs and s.startswith("#")):
                continue
            # clang-format may put a long return type on its own line, with
            # its __declspec(noinline)
            k = j
            while "(" not in DECLSPEC.sub(" ", s) and k + 1 < len(lines) and k < j + 3:
                k += 1
                s += " " + lines[k].strip()
            mm = IDENT.search(DECLSPEC.sub(" ", s))
            if mm:
                s = DECLSPEC.sub(" ", s)
                rest = " ".join([s] + [l.strip() for l in lines[k + 1:k + 8]])
                sigs.append((int(m.group(1), 16), params_of(rest[mm.end() - 1:])))
            if not mm:
                lost.append(i + 1)
                break
            out.append((int(m.group(1), 16), re.sub(r"\s+", "", untemplate(mm.group(1)))))
            break
    return out, sigs, lost

def cl(src, *args):
    """Run VC8's cl.exe on src. No shell: a file name must never be able to run
    anything (CI compiles PRs); wibo builds the guest command line from argv.
    cl's intermediates go to build/tmp: wibo lists a directory to open a file
    in it, and a shared /tmp can hold tens of thousands of entries."""
    tmp = match.ROOT / "build/tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    return subprocess.run(cl_command(src, *args), capture_output=True, text=True,
                          env={**os.environ, "TMPDIR": str(tmp)})

def cl_command(src, *args, compiler=None):
    """The command line of cl(); compiler: a copy of VC8's Bin to run instead."""
    cl_exe = (compiler or match.vc8_bin(src)) / "cl.exe"
    if not cl_exe.exists():
        die(f"{cl_exe} is missing: run make vc8")
    return ["wibo", str(cl_exe), *match.cflags(src), *args, f"Z:{src}"]

_SHA, _names = {}, None

def _sha(path):
    st = os.stat(path)
    k = (path, st.st_mtime_ns, st.st_size)
    if k not in _SHA:
        _SHA[k] = hashlib.sha1(Path(path).read_bytes()).digest()
    return _SHA[k]

def same_names():
    """{file name: the paths in src/ that carry it}."""
    out = {}
    for p in sorted(match.SRC.rglob("*")):
        out.setdefault(p.name.lower(), []).append(p.relative_to(match.SRC).as_posix())
    return out

def tu_key(src, deps):
    """Everything an object depends on, hashed: the flags and toolchain, the
    source, every file it included, and for each of those the files in src/
    with the same name (a new one could be found first by the same #include)."""
    global _names
    if _names is None:
        _names = same_names()
    pin = match.ROOT / "tools/decomp-tools/vc8/toolchain.json"
    h = hashlib.sha1(repr((match.cflags(src), str(match.vc8_bin(src)), pin.read_text() if pin.exists() else "")).encode())
    for p in [str(src), *deps]:
        h.update(p.encode() + _sha(p) + repr(_names.get(os.path.basename(p).lower())).encode())
    return h.hexdigest()

def use_build(name, flags):
    """Compile for one of the game's other builds (BUILDS in tools/settings.py) from here on: with more flags, into its own folder."""
    plain = match.cflags
    match.BUILD, match.cflags = match.BUILD / name, lambda src: [*plain(src), *flags]

def obj_path(src):
    src = unit(src)
    return match.BUILD / (src.relative_to(match.SRC).as_posix().replace("/", "__") + ".obj")

def obj_deps(obj):
    """The files cl read to build obj, as build() noted them."""
    try:
        return json.loads(obj.with_suffix(".d").read_text())[1]
    except (OSError, ValueError):
        return []

def obj_key(obj):
    """The tu_key an object was built under; None if it can't be reused."""
    try:
        return json.loads(obj.with_suffix(".d").read_text())[0]
    except (OSError, ValueError):
        return None

# VC8's "defined already" errors, each followed by a note naming the first one
REDEFINED = re.compile(r"^(.+)\((\d+)\) : error (C2011|C2084|C2086|C2370|C2374): (.+)\n\s+(.+)\((\d+)\) : see .*$", re.M)

def redefinitions(said):
    """A `DUP  ...` line, naming both places, for each redefinition in cl's output."""
    def at(path, line):
        p = path.replace("\\", "/").removeprefix("Z:").removeprefix("z:")
        p = Path(on_disk(p) or p)
        return f"{p.relative_to(match.ROOT).as_posix() if p.is_relative_to(match.ROOT) else p}:{line}"
    return [f"DUP  {what}: {at(f, n)}, first at {at(g, m)} ({code})"
            for f, n, code, what, g, m in REDEFINED.findall(said)]

def build(src):
    """(object, None), or (None, the compiler's complaint). The object is
    reused while its tu_key holds: cl's /showIncludes names what it read, kept
    beside the object as <name>.d, with cl's warnings. Objects land by rename, so tools may run
    side by side on one build/. Of a file that another one includes: that one's."""
    src = unit(src)
    match.BUILD.mkdir(parents=True, exist_ok=True)
    obj = obj_path(src)
    dep = obj.with_suffix(".d")
    try:
        key, deps, *_ = json.loads(dep.read_text())
        if obj.exists() and key == tu_key(src, deps):
            return obj, None
    except (OSError, ValueError):
        pass
    part = obj.with_name(f"{obj.name}.{os.getpid()}.{threading.get_ident()}")
    r = cl(src, "/showIncludes", f"/FoZ:{part}")
    said, deps = [], []
    for line in r.stdout.splitlines():
        m = re.match(r"Note: including file:\s*(.*)", line)
        if m:
            deps.append(on_disk(m.group(1).replace("\\", "/").removeprefix("Z:").removeprefix("z:")))
        else:
            said.append(line)
    if r.returncode != 0 or not part.exists():
        part.unlink(missing_ok=True)
        said = "\n".join(said)
        return None, "\n".join([f"compile failed for {src}:", said, r.stderr, *redefinitions(said)])
    os.replace(part, obj)
    if None in deps:  # an include we can't locate: never reuse this object
        dep.unlink(missing_ok=True)
    else:
        part.write_text(json.dumps([tu_key(src, deps), deps, said]))
        os.replace(part, dep)
    return obj, None

def compile_tu(src):
    obj, err = build(src)
    if err:
        die(err)
    return obj

def compile_all(srcs):
    """Build what build/ doesn't hold yet, on all cores. A file that doesn't
    compile is left for compile_tu to report where the caller gets to it."""
    global _names
    _names = same_names()  # src/ may have changed since this process last looked
    with ThreadPoolExecutor(os.cpu_count()) as ex:
        list(ex.map(build, srcs))

def preprocess(src):
    """[(file, text)] of the TU after the preprocessor: the runs of non-blank
    text between #line directives, each with the host path it came from."""
    r = cl(src, "/E")
    if r.returncode != 0:
        raise LookupError("preprocessor: " + next((l for l in r.stderr.splitlines() if " error " in l), "failed")[:200])
    # [text, file, text, file, text, ...]; splitting beats a match per line
    parts = re.split(r'^#line \d+ "(.*)".*\n?', r.stdout, flags=re.M)
    return [(f and f.replace("\\\\", "/").replace("\\", "/").removeprefix("Z:").removeprefix("z:"), text)
            for f, text in zip([None, *parts[1::2]], parts[::2]) if text.strip()]

_DEMANGLED = {}  # mangled -> demangled, or None

def demangle(names):
    """{mangled: demangled} of the C++ names (?...) among names. llvm-undname
    takes longer to start than to run, so it only sees names not asked before."""
    new = [n for n in names if n[:1] == "?" and n not in _DEMANGLED]
    if new:
        _DEMANGLED.update(dict.fromkeys(new))
        r = subprocess.run(["llvm-undname"], input="\n".join(new) + "\n", capture_output=True, text=True)
        # llvm-undname prints "mangled\n\ndemangled\n\n" per name
        for c in r.stdout.split("\n\n"):
            parts = c.strip().split("\n")
            if len(parts) >= 2:
                _DEMANGLED[parts[0].strip()] = parts[-1].strip()
    return {n: d for n in names if (d := _DEMANGLED.get(n)) is not None}

def functions_in_obj(obj):
    """{demangled: (bytes, {reloc offset: target symbol})} for every function symbol
    of an object file, or of one coff.parse() already read."""
    o = obj if isinstance(obj, coff.Object) else coff.parse(obj)
    secs = o.sections
    syms = [s for s in o.symbols if s.type == 32 and s.section_idx > 0]
    rnames = {r.symbol.name for sec in secs for r in sec.relocations if r.symbol}
    dem = demangle([s.name for s in syms] + sorted(rnames))
    short = lru_cache(None)(lambda n: re.sub(r".*?(\b[\w:~]+)\s*\(.*", r"\1", dem.get(n, n)) if n else "")
    out = {}
    for s in syms:
        sec = secs[s.section_idx - 1]
        data = sec.content[s.value:]
        relocs = {}
        for r in sec.relocations:
            if r.address >= s.value:
                name = r.symbol.name if r.symbol else ""
                relocs[r.address - s.value] = short(name).lstrip("_")
        out[dem.get(s.name, s.name)] = (data, relocs)
    return out

def params_of(text):
    """'(a, b) ...' -> canonical parameter types [(last type word, pointer count)]."""
    depth, out, cur = 0, [], ""
    for ch in text:
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        if ch == "," and depth == 1:
            out.append(cur); cur = ""
        else:
            cur += ch
    out.append(cur)
    sig = []
    for p in out:
        p = p.split("=")[0].strip()
        if not p or p == "void":
            continue
        p = BARE_SIGN.sub(r"\g<0> int", p)
        words = [w for w in re.findall(r"[A-Za-z_]\w*", p) if w not in ("const", "struct", "union", "enum", "class", "signed")]
        unsigned = "unsigned" in words
        words = [w for w in words if w != "unsigned"]
        if len(words) > 1 and not p.rstrip().endswith(("*", "&")):
            words = words[:-1]  # drop the parameter name
        w = words[-1] if words else ""
        w = TYPEDEF.get(w, w)
        sig.append(("unsigned " + w if unsigned else w, p.count("*") + p.count("&")))
    return sig

def same_params(a, b, signs=False):
    """Whether two params_of lists agree; an unread type matches any, and a
    difference in sign counts only with `signs`."""
    def word(w):
        return w if signs else w.replace("unsigned ", "")
    return len(a) == len(b) and all(
        p == q and (not s or not t or word(s) == word(t)) for (s, p), (t, q) in zip(a, b))

def params_at(name, plain):
    """Where the parameter list of `name` opens in a demangled symbol, or -1.
    Plain string search: a regex per name costs more than the whole lookup."""
    i = plain.find(name + "(")
    while i > 0 and not (plain[i - 1].isspace() or plain[i - 1] in ":*&"):
        i = plain.find(name + "(", i + 1)
    return -1 if i < 0 else i + len(name)

def named(funcs, name):
    """{symbol: untemplated} of the functions in funcs that are `name`: a C++
    symbol demangles to "... Name(...)"; a C (extern "C") symbol stays
    undecorated: _Name (cdecl), _Name@N (stdcall), @Name@N (fastcall)."""
    last = name.split("::")[-1]  # a cheap test first: a file can hold hundreds
    hits = {}
    for k in funcs:
        if last not in k:
            continue
        plain = untemplate(k)
        head, at, size = k[1:].partition("@")
        if params_at(name, plain) >= 0 or (k[:1] in ("_", "@") and head == last and (not at or size.isdigit())):
            hits[k] = plain
    return hits

def find(funcs, name, sig=None):
    """(funcs[symbol], symbol) of our function `name`; sig picks among overloads."""
    if isinstance(sig, symbols.Exact):
        if sig not in funcs:
            raise LookupError(f"{name}: not in the .obj")
        return funcs[sig], str(sig)
    if "<" in name or "(" in name:  # a SYNTHETIC that spells out template arguments or parameters
        full = re.compile(r"(?:^|[\s:*&])" + re.escape(name) + r"(?:\(|$|(?<=\))\s*const$)")
        spelled = [k for k in funcs if full.search(k)]
        if len(spelled) == 1:
            return funcs[spelled[0]], spelled[0]
    plain = named(funcs, name)
    hits = list(plain)
    if len(hits) > 1 and sig is not None:  # overloads: compare parameter lists
        at = {k: params_at(name, plain[k]) for k in hits}
        args = {k: params_of(plain[k][at[k]:]) if at[k] >= 0 else None for k in hits}
        same = [k for k in hits if args[k] is not None and len(args[k]) == len(sig)]
        exact = [k for k in same if same_params(args[k], sig)]
        if len(exact) > 1:
            exact = [k for k in exact if same_params(args[k], sig, signs=True)]
        hits = exact if len(exact) == 1 else same if len(same) == 1 else hits
    if not hits:
        raise LookupError(f"{name}: not in the .obj (a static nothing references is never emitted)")
    if len(hits) != 1:
        raise LookupError(f"{name}: ambiguous symbol in .obj ({hits})")
    return funcs[hits[0]], hits[0]

# --- comparison ------------------------------------------------------------------
def mask(b, relocs):
    b = bytearray(b)
    for off in relocs:
        b[off:off + 4] = b"\0\0\0\0"
    return bytes(b)

# For display, each side is masked on its own terms: our object at its
# relocations, the original at operands that look like addresses (memory
# displacements in the image, call/jump targets leaving the function, and
# immediates of mov/push/cmp in the image). The verdict does not use this.

MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True
IMG_LO, IMG_HI = 0x00400000, 0x02C00000

def operand_spans(i):
    """(offset, size, value) of imm/disp fields inside one instruction."""
    spans = []
    imm_off, disp_off = getattr(i, "imm_offset", 0), getattr(i, "disp_offset", 0)
    imm_sz, disp_sz = getattr(i, "imm_size", 0), getattr(i, "disp_size", 0)
    for op in i.operands:
        if op.type == X86_OP_IMM and imm_off and imm_sz == 4:
            spans.append((imm_off, 4, op.imm & 0xffffffff))
        elif op.type == X86_OP_MEM and disp_off and disp_sz == 4:
            spans.append((disp_off, 4, op.mem.disp & 0xffffffff))
    return spans

def insns(code, addr, size, relocs=None, names=None):
    """Instructions as dicts: text, masked bytes, display hex, a normalized key."""
    out = []
    # ours is masked at its relocations and needs no operand details, which
    # cost capstone's python bindings most of their time
    decoded = MD.disasm(code, addr) if relocs is None else MD.disasm_lite(code, addr)
    for i in decoded:
        at, n, mnemonic, op_str = (i.address, i.size, i.mnemonic, i.op_str) if relocs is None else i
        off = at - addr
        raw = bytes(code[off:off + n])
        b = bytearray(raw)
        masked = set()
        label = {}
        if relocs is not None:                      # ours: exact relocations
            for r, sym in relocs.items():
                if off <= r < off + n:
                    masked.update(range(r - off, min(r - off + 4, n)))
                    label[r - off] = sym
        else:                                       # original: address-like operands
            rel_branch = mnemonic == "call" or (mnemonic.startswith("j") and n >= 5)
            for so, sz, val in operand_spans(i):
                if rel_branch and mnemonic == "call":
                    tgt = val
                    masked.update(range(so, so + sz)); label[so] = names.get(tgt, f"{tgt:#x}") if names else f"{tgt:#x}"
                elif rel_branch and not (addr <= val < addr + size):
                    masked.update(range(so, so + sz)); label[so] = f"{val:#x}"
                elif IMG_LO <= val < IMG_HI and not rel_branch and (
                        mnemonic in ("mov", "push", "cmp", "lea") or any(
                            op.type == X86_OP_MEM and op.mem.disp & 0xffffffff == val for op in i.operands)):
                    masked.update(range(so, so + sz)); label[so] = names.get(val, f"{val:#x}") if names else f"{val:#x}"
        for k in masked:
            b[k] = 0
        text = f"{mnemonic} {op_str}".strip()
        if mnemonic == "call" and label:
            text = f"call {next(iter(label.values())) or 'extern'}"
        out.append({"addr": at, "raw": raw, "masked": masked,
                    "text": text, "key": (mnemonic, bytes(b)), "norm": bytes(b)})
    return out

def color_on():
    if os.environ.get("NO_COLOR"):
        return False
    force = os.environ.get("FORCE_COLOR")
    if force is not None and force != "":
        return force != "0"
    return sys.stdout.isatty()

C = {}
def init_colors():
    on = color_on()
    for k, v in {"g": "32", "r": "31", "y": "33", "b": "1", "d": "2", "c": "36", "x": "0"}.items():
        C[k] = f"\033[{v}m" if on else ""

def hexcol(ins, other, side_diff):
    """Hex bytes; masked as ??, bytes that differ from the paired row in bold."""
    out = []
    for k, byte in enumerate(ins["raw"]):
        if k in ins["masked"]:
            out.append(f"{C['d']}??{C['x']}")
        elif side_diff and (other is None or k >= len(other["norm"]) or other["norm"][k] != ins["norm"][k]):
            out.append(f"{C['b']}{byte:02x}{C['x']}")
        else:
            out.append(f"{byte:02x}")
    return "".join(out), 2 * len(ins["raw"])

CONTEXT = 3  # equal rows a listing keeps on each side of a difference

def show(orig, ours, full=False):
    """Side-by-side, aligned like diff. Unless full, long runs of equal rows are
    cut to CONTEXT rows around each difference."""
    import difflib
    sm = difflib.SequenceMatcher(a=[x["key"] for x in orig], b=[x["key"] for x in ours], autojunk=False)
    rows = []
    for tag, a0, a1, b0, b1 in sm.get_opcodes():
        if tag == "equal":
            rows += [("=", orig[a0 + k], ours[b0 + k]) for k in range(a1 - a0)]
        else:
            n = max(a1 - a0, b1 - b0)
            for k in range(n):
                o = orig[a0 + k] if a0 + k < a1 else None
                c = ours[b0 + k] if b0 + k < b1 else None
                rows.append(("!" if o and c else "<" if o else ">", o, c))
    w = max((len(r[1]["text"]) for r in rows if r[1]), default=20)
    w = min(max(w, 24), 46)
    print(f"  {C['b']}{'ORIGINAL':<{8 + 2 + 22 + 1 + w}}   RECOMPILED{C['x']}")
    differ = [k for k, r in enumerate(rows) if r[0] != "="]
    shown = set(range(len(rows)))
    if differ and not full:
        shown = {k for d in differ for k in range(d - CONTEXT, d + CONTEXT + 1)}
    skipped = 0
    for k, (mark, o, c) in enumerate(rows):
        # a lone hidden row is no longer than the line that would stand for it
        if k not in shown and (k - 1 not in shown or k + 1 not in shown):
            skipped += 1
            continue
        if skipped:
            print(f"  {C['d']}... {skipped} same{C['x']}")
            skipped = 0
        diff = mark != "="
        col = C["g"] if not diff else C["r"]
        def cell(ins, other):
            if ins is None:
                return " " * (8 + 2 + 22 + 1 + w)
            hx, n = hexcol(ins, other, diff)
            text = ins["text"]
            text = text[: w - 1] + "…" if len(text) > w else text
            t = f"{C['b']}{text}{C['x']}" if diff else text
            return f"{C['d']}{ins['addr']:08x}{C['x']}  {hx}{' ' * max(0, 22 - n)} {t}{' ' * (w - len(text))}"
        print(f"  {cell(o, c)} {col}{C['b']}{mark}{C['x']} {cell(c, o)}")
    if skipped:
        print(f"  {C['d']}... {skipped} same{C['x']}")

def load_names():
    """Original addresses -> names, for call targets and globals in the listing."""
    names = match.game_names()
    for src in sources():
        for a, n in annotations(src):
            names[a] = n
    return names

def ghidra_sizes():
    """{addr: size} of FUNCTIONS, or without it of the symbol file. Ghidra counts the bytes of a
    body wherever they are (a tail-jumped neighbour's too), so a size is cut at
    the next function; its unaligned starts are catch blocks, which don't count."""
    sizes = {}
    if match.FUNCTIONS.exists():
        for line in open(match.FUNCTIONS):
            if not line.startswith("#"):
                a, s, _ = line.rstrip("\n").split("\t")
                sizes[int(a, 16)] = int(s)
    elif symbols.in_use():
        sizes = {row["address"]: row["size"] for row in symbols.in_use().rows if row["size"]}
    nxt = None
    for a in sorted(sizes, reverse=True):
        if nxt:
            sizes[a] = min(sizes[a], nxt - a)
        if a % 16 == 0:
            nxt = a
    return sizes

def orig_sizes():
    """ghidra_sizes(), corrected: {addr: bytes of the original's function}."""
    sizes = ghidra_sizes()
    # ghidra stops early at a jump table or a shared tail: then the next end the
    # original's code allows (ENDS) is the function's
    for a, n in recorded.lengths(match.ENDS).items():
        if sizes.get(a) and sizes[a] not in n:
            sizes[a] = min((x for x in n if x > sizes[a]), default=sizes[a])
    match.corrected(sizes)
    return sizes

def verdict(pe, base, addr, code, relocs, osize):
    """(the original's bytes at addr, original runs on past ours, ours are
    the original's). Bytes are compared masked at our relocations on both
    sides. Sound: any layout difference shows up as unequal bytes. Original
    longer than ours (osize is ghidra's size; beyond int3/nop padding, which
    ghidra sometimes counts) means code is missing."""
    orig = pe.get_data(addr - base, max(len(code), osize or 0))
    tail = orig[len(code):osize] if osize and osize > len(code) else b""
    short = any(x not in (0xCC, 0x90) for x in tail)
    return orig, short, mask(code, relocs) == mask(orig[:len(code)], relocs) and not short

def matched_sizes():
    """{addr: bytes} of every // FUNCTION: that matches the exe. A matched
    function is as long in the original as it compiles to, which is the one
    exact measure of its size: ghidra's can stop early or run on."""
    pe = match.open_exe()
    base = pe.OPTIONAL_HEADER.ImageBase
    sizes = orig_sizes()
    todo = [(src, annotations(src)) for src in sources()]
    todo = [(src, ann) for src, ann in todo if ann]
    compile_all([src for src, _ in todo])
    out = {}
    for src, ann in todo:
        funcs = functions_in_obj(compile_tu(src))
        for addr, name in ann:
            try:
                (code, relocs), _ = find(funcs, name, SIG.get((src, addr)))
            except LookupError:
                continue
            if verdict(pe, base, addr, code, relocs, sizes.get(addr))[2]:
                out[addr] = len(code)
    return out

def uncovered(pe, base, placed, sizes):
    """[(address, length)] of the code in the game's ranges that no matched
    function has: neither padding, the thunk table, nor a listed library one
    with its stubs."""
    import progress
    import reloccheck
    asm = []
    for a in progress.LIBRARY:  # and the `jmp [table]` stubs written after each
        end = a + sizes[a]
        while pe.get_data(end - base, 2) == b"\xff\x25":
            end += 6
        asm.append((a, end))
    have = sorted([(reloccheck.ILT_LO, reloccheck.ILT_HI)] + placed + asm)
    out = []
    for lo, hi in progress.GAME:
        at = lo
        for start, end in [(s, e) for s, e in have if e > lo and s < hi] + [(hi, hi)]:
            if start > at:
                gap, run = pe.get_data(at - base, start - at), None
                for a, n, mnemonic, _ in MD_LITE.disasm_lite(gap, at):
                    if mnemonic == "int3":
                        if run is not None:
                            out.append((run, a - run))
                            run = None
                        continue
                    if mnemonic == "nop" and run is None:  # a nop inside code aligns a loop
                        continue
                    run = a if run is None else run
                    if mnemonic == "jmp" and run == a and n == 5:  # a lone jump is a function
                        out.append((a, n))
                        run = None
                if run is not None:
                    out.append((run, start - run))
            at = max(at, end)
    return out

MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_LITE.skipdata = True

def parse_selectors(argv):
    """Addresses (0x-prefixed or not) and function names to restrict the run to."""
    addrs, names = set(), set()
    for a in argv:
        if a.startswith("-") or a.endswith((".c", ".cpp")):
            continue
        if re.fullmatch(r"(0x)?[0-9a-fA-F]{5,8}", a):
            addrs.add(int(a, 16))
        else:
            names.add(a)
    return addrs, names

def main(argv):
    if {"-h", "--help"} & set(argv):
        print(match.__doc__)
        return 0
    import reloccheck
    init_colors()
    verbose = "-v" in argv
    only, only_names = parse_selectors(argv)
    files = {Path(a).resolve() for a in argv if a.endswith((".c", ".cpp"))}
    pe = match.open_exe()
    base = pe.OPTIONAL_HEADER.ImageBase
    names, sizes = lru_cache(load_names), orig_sizes()  # names: only for a diff that is shown
    total = matched = bad = seen = 0
    failed, placed = set(), []  # addresses that differ; [(start, end)] of the matches
    todo = []
    for src in sources():
        if files and not files & {p.resolve() for p in pieces(src)}:
            continue
        sel = lambda a, n: a in only or n in only_names or n.split("::")[-1] in only_names
        ann = [(a, n, False) for a, n in annotations(src) if (not only and not only_names) or sel(a, n)]
        # a STUB is only test-matched when named explicitly; it never counts
        if only or only_names:
            ann += [(a, n, True) for a, n in annotations(src, stubs=True) if sel(a, n)]
        if ann:
            todo.append((src, ann))
    compile_all([src for src, _ in todo])
    tus = [reloccheck.TU(src, compile_tu(src)) for src, _ in todo]
    reloccheck.demangle_all(tus)
    # reloccheck names a callee by the object that defines it: take those of the
    # other files as they are (stale names them as well)
    mine = {src for src, _ in todo}
    rest = [src for src in reloccheck.sources() if src not in mine and annotations(src)]
    missing = [src for src in rest if not obj_path(src).exists()]
    # files new since the last full run; a run over whole files (the pre-commit
    # hook's) builds everything, so that it never passes unchecked
    if len(missing) <= 8 or files:
        compile_all(missing)
        missing = []
    checker = None if missing else reloccheck.Checker(
        tus + [reloccheck.TU(src, obj_path(src)) for src in rest if obj_path(src).exists()], reloccheck.Exe())
    for tu, (src, ann) in zip(tus, todo):
        funcs = functions_in_obj(tu.obj)
        for addr, name, is_stub in ann:
            seen += 1
            if is_stub and not named(funcs, name):
                print(f"STUB  {addr:08x}  {name}: not compiled (still in #if 0?)   [{src.relative_to(match.ROOT)}]")
                continue
            try:
                (code, relocs), sym = find(funcs, name, SIG.get((src, addr)))
            except LookupError as e:
                print(f"{'STUB-MISS' if is_stub else 'MISS'}  {addr:08x}  {e}   [{src.relative_to(match.ROOT)}]")
                bad += 0 if is_stub else 1
                continue
            # The disassembly is for reading only, so it is made only when shown.
            osize = sizes.get(addr)
            orig, short, ok = verdict(pe, base, addr, code, relocs, osize)
            wrong = checker.check(tu, addr, name, False) if ok and checker else []
            if ok:
                wrong += match.also_wrong(pe, addr, code, relocs)
            ok = ok and not wrong
            if is_stub:
                tag = (f"{C['g']}{C['b']}STUB-MATCH{C['x']} (change // STUB: to // FUNCTION:)" if ok
                       else f"{C['y']}{C['b']}STUB-DIFF{C['x']}")
                print(f"{tag} {addr:08x} {len(code):5d} B  {sym}   {C['d']}[{src.relative_to(match.ROOT)}]{C['x']}")
                for off, msg in wrong:
                    print(f"  {C['y']}wrong target at +{off:#x}: {msg}{C['x']}")
                if verbose or not (ok or wrong):  # wrong: the bytes are equal
                    show(insns(orig, addr, len(orig), names=names()), insns(code, addr, len(code), relocs=relocs), verbose)
                continue
            total += len(code); matched += len(code) if ok else 0; bad += 0 if ok else 1
            if ok:
                placed.append((addr, addr + len(code)))
            else:
                failed.add(addr)
            tag = f"{C['g']}{C['b']}MATCH{C['x']}" if ok else f"{C['r']}{C['b']}DIFF {C['x']}"
            print(f"{tag} {addr:08x} {len(code):5d} B  {sym}   {C['d']}[{src.relative_to(match.ROOT)}]{C['x']}")
            if short:
                print(f"  {C['y']}original is {osize} B, yours {len(code)} B: code missing at the end{C['x']}")
            for off, msg in wrong:
                print(f"  {C['y']}wrong target at +{off:#x} ({reloccheck.location(src, addr)}): {msg}{C['x']}")
            if verbose or not (ok or wrong):
                show(insns(orig, addr, len(orig), names=names()), insns(code, addr, len(code), relocs=relocs), verbose)
    if seen == 0 and (only or only_names):
        die("no annotated function matches " + " ".join(argv))
    if checker is None:
        print("globals and callees not checked: run a full `make match` once")
    # a stub named on the command line is compared above but is in neither number
    stubs = [f"{addr:08x}" for _, ann in todo for addr, _, is_stub in ann if is_stub]
    note = f"; NOT COUNTED, still // STUB: {' '.join(stubs)}" if stubs else ""
    # what no single function shows
    whole = not (only or only_names or files)
    other = 0
    if checker:
        for tu, addr, name, off, msg in checker.consistency():
            at = f"+{off:#x}" if off is not None else ""
            print(f"{C['r']}{C['b']}WRONG{C['x']} {addr:08x}{at}  {name}: {msg}   "
                  f"[{reloccheck.location(tu.src, addr)}]")
            if addr not in failed:
                failed.add(addr)
                other += 1
    if checker and whole:
        for tu, va, name, _, msg in checker.vtables():
            other += 1
            print(f"{C['r']}{C['b']}VTABLE{C['x']} {msg}   [{tu.src.relative_to(match.ROOT).as_posix()}]")
        gaps = uncovered(pe, base, placed, sizes) if match.COMPLETE else []
        for a, n in gaps:
            print(f"{C['r']}{C['b']}GAP{C['x']}   {a:08x} {n:5d} B  no matched function has this code")
        other += len(gaps)
        s = checker.stats
        print(f"\nvtables: {s['slots']} slots compared, {s['slots unnamed']} of them on a symbol nothing annotates, "
              f"{s['vtables unplaced']} vtables not found in the exe")
        print(f"{checker.unchecked()} symbols have one operand and no annotation: nothing checks those")
        if gaps:
            print(f"{len(gaps)} run(s) of game code, {sum(n for _, n in gaps)} B, matched by nothing")
    print(f"\n{match.LABEL}{matched}/{total} bytes matched, "
          f"{bad} function(s) differ{note}")
    if other:
        print(f"{other} problem(s) more: WRONG, VTABLE and GAP above")
    return min(bad + other, 255)

def run():
    """The command."""
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # `| head` ends it quietly
    sys.exit(main(sys.argv[1:]))
