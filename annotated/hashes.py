"""What a game publishes about its exe so that matches can be checked without it:
hashes of its functions, constants and variables. Written from the exe
(generate_manifest, Recording), read back by the check (load, Recorded, check).
The game's docs/manifest.md says what the files hold and what they prove; its
tools/manifest.py has the settings (annotated/verifying.py lists them).
"""
import bisect
import contextlib
import hashlib
import os
import re
import struct
from collections import namedtuple
from functools import lru_cache
from pathlib import Path

import manifest
import match
import reloccheck
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

from annotated.relocations import digest8
from compare import recorded

if "DERIVED" in os.environ:
    manifest.MANIFEST, manifest.CONSTS = map(recorded.derived, (manifest.MANIFEST, manifest.CONSTS))

PAD = (0xCC, 0x90)
STRMAX = 0x1000       # longest string or constant run hashed in consts.tsv
MAXLEN = 0x8000       # longest region considered for a strong start
MAXLEN_WEAK = 0x2000  # same, for starts only weak signals point at

MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = True
MD.skipdata = True  # keep going over bytes that don't decode (tables, padding)


def digest(b):
    return hashlib.sha256(bytes(b)).hexdigest()[:32]


def masked(code, offs):
    b = bytearray(code)
    for o in offs:
        b[o:o + 4] = b"\0\0\0\0"
    return b


# --- reading the original -----------------------------------------------------------
Insn = namedtuple("Insn", "off size mnem branch imm disp table short")
# imm/disp: (offset in function, 32-bit value); table: jmp [reg*4 + table];
# short: target of a rel8 jump


def decode(region, addr):
    """What we need from each decoded instruction (a region is decoded once)."""
    out = []
    for i in MD.disasm(region, addr):
        if i.id == 0:
            continue
        off, m = i.address - addr, i.mnemonic
        branch = m == "call" or m.startswith(("j", "loop"))
        imm = disp = short = None
        table = False
        for op in i.operands:
            if op.type == X86_OP_IMM and i.imm_size == 1 and branch:
                short = op.imm & 0xFFFFFFFF
            if op.type == X86_OP_IMM and i.imm_size == 4:
                imm = (off + i.imm_offset, op.imm & 0xFFFFFFFF)
            elif op.type == X86_OP_MEM and i.disp_size == 4:
                disp = (off + i.disp_offset, op.mem.disp & 0xFFFFFFFF)
                table = m == "jmp" and bool(op.mem.index) and op.mem.scale == 4
        out.append(Insn(off, i.size, m, branch, imm, disp, table, short))
    return out


def layout(insns, addr, n):
    """(instructions before the data, data offset, jump-table offsets) for length n.

    Switch tables sit after a function's code, so everything from the first
    in-function data reference on is data, not instructions.
    """
    data_at, tables = n, []
    for i in insns:
        if i.off >= data_at:
            break
        if i.disp and addr + i.off < i.disp[1] < addr + n:
            data_at = min(data_at, i.disp[1] - addr)
            if i.table:
                tables.append(i.disp[1] - addr)
    return [i for i in insns if i.off < data_at and i.off + i.size <= n], data_at, tables


def operands(code, insns, addr, img, mark=0):
    """({offset: target} that must be relocations, {offset: value} that may be).
    mark: a bit that an address may carry (a second build's, manifest.load)."""
    lo, hi = img
    n, end = len(code), addr + len(code)
    body, _, tables = layout(insns, addr, n)
    relocs, values = {}, {}
    for i in body:
        if i.imm:
            so, v = i.imm
            if i.branch:
                if i.mnem == "call" or not (addr <= v < end):
                    relocs[so] = v
            elif lo <= v & ~mark < hi:
                values[so] = v
        if i.disp and lo <= i.disp[1] & ~mark < hi:
            values[i.disp[0]] = i.disp[1]
    for t in tables:  # jump-table entries: addresses inside the function
        while t + 4 <= n and addr <= (v := int.from_bytes(code[t:t + 4], "little")) < end:
            relocs[t] = v
            values.pop(t, None)
            t += 4
    return ({o: v for o, v in relocs.items() if o + 4 <= n},
            {o: v for o, v in values.items() if o + 4 <= n})


# --- generate --------------------------------------------------------------------
def text_bounds(pe, base):
    s = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    return base + s.VirtualAddress, base + s.VirtualAddress + s.Misc_VirtualSize


# Which signals end the region of the start before them. Cutting can only
# make a correct match fail (its length is lost), never let a wrong one pass,
# so this is tuned by measurement: tools/manifest.py verify over src/.
# Data pointers don't cut: SEH scope tables point at __except blocks inside
# functions.
CUTS = ("ghidra", "call", "ilt", "post-int3", "extra")


def starts(pe, base):
    """(ghidra sizes, {signal: starts}, end of .text), from the exe alone.

    Signals: ghidra's functions (match.FUNCTIONS), call targets,
    incremental-link thunk targets, code after int3 padding, pointers in data
    (vtables, callback tables), address immediates (callbacks), jmp rel32
    targets, code right after a ret, and manifest.STARTS (starts none of
    these find, and false ones). Game functions are 16-aligned (the CRT's and the
    thunks aren't, and calls to them don't cut), so other signals only count
    when aligned. src/ is
    not read here: the manifest must cover functions nobody has annotated yet,
    and a PR must not decide what it's checked against. (Ghidra's dump is seeded
    from src/ at make ghidra-import, so merged code does reach the next refresh;
    docs/manifest.md.)
    """
    ghidra, ilt = match.ghidra_sizes(), (reloccheck.ILT_LO, reloccheck.ILT_HI)
    lo, hi = text_bounds(pe, base)
    text = pe.get_data(lo - base, hi - lo)
    ok = lambda v: lo <= v < hi and v % 16 == 0  # noqa: E731
    sig = {k: set() for k in ("call", "ilt", "jmp", "imm", "after-ret", "post-int3", "data", "extra")}
    # ghidra's unaligned starts outside the thunks are catch blocks inside
    # functions: starts, but they must not cut their parent
    sig["ghidra"] = {a for a in ghidra if lo <= a < hi and (a % 16 == 0 or ilt[0] <= a < ilt[1])}
    sig["catch"] = {a for a in ghidra if lo <= a < hi} - sig["ghidra"]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True
    before_pad, run, prev = None, 0, None  # instruction before the int3 run, its length
    for a, size, mnem, _ in md.disasm_lite(text, lo):
        o = a - lo
        # code after int3 padding (decoded int3s: a 0xcc can be an operand
        # byte). Inside a function VC8 puts one int3 behind a call that never
        # returns, so a single int3 after a call is not padding.
        if prev == "int3" and mnem not in ("int3", "nop") and ok(a) and not (before_pad == "call" and run == 1):
            sig["post-int3"].add(a)
        if mnem == "int3":
            before_pad, run = (prev, 1) if prev != "int3" else (before_pad, run + 1)
        prev = mnem
        if size == 5 and text[o] in (0xE8, 0xE9):  # call / jmp rel32
            t = (a + 5 + int.from_bytes(text[o + 1:o + 5], "little", signed=True)) & 0xFFFFFFFF
            if lo <= t < hi and (t % 16 == 0 or ilt[0] <= t < ilt[1]):
                sig["call" if text[o] == 0xE8 else "ilt" if ilt[0] <= a < ilt[1] else "jmp"].add(t)
        elif size >= 5:  # push/mov offset fn
            v = int.from_bytes(text[o + size - 4:o + size], "little")
            if ok(v):
                sig["imm"].add(v)
        if mnem == "ret" and ok(a + size):
            sig["after-ret"].add(a + size)
    for s in pe.sections:
        if s.Name.rstrip(b"\0") in (b".rdata", b".data", b"CONST"):
            d = s.get_data()
            for o in range(0, len(d) - 3, 4):
                v = int.from_bytes(d[o:o + 4], "little")
                if ok(v):
                    sig["data"].add(v)
    for line in open(manifest.STARTS):
        line = line.split("#", 1)[0].strip()
        if line.startswith("-"):  # not a start, whatever the signals say
            wrong = int(line[1:], 16)
            ghidra.pop(wrong, None)
            for found in sig.values():
                found.discard(wrong)
        elif line:
            sig["extra"].add(int(line, 16))
    return ghidra, sig, hi


def ends(region, insns, addr, starts_set, gbytes, capped):
    """Lengths the function at addr could have, inside its region.

    Candidates: VC8 16-aligns functions with int3 padding, so a function ends
    where padding runs to the next 16-byte boundary, flush against a 16-aligned
    neighbour after ret/jmp, or after the int3 VC8 puts behind a call that never
    returns. At a ghidra start, a ret as the first instruction ends it wherever
    it is: nothing runs past it. In code an end must be an instruction boundary
    (a 0x90 or 0xcc inside an instruction is not padding); in a trailing data
    table any byte.
    The region's end counts only if a start is there (capped: it isn't).

    A candidate is then dropped if it can't be the whole function:
    - code before it branches or points into the cut-off rest of the region,
      except to a known start there (a tail jump to the next function);
    - at a ghidra start, the original's bytes after it up to ghidra's size
      (gbytes, read past the region if need be) aren't all padding
      (tools/match.py's rule).
    """
    n = len(region)

    def pads_to_boundary(e):
        stop = min(n, e + (-(addr + e) % 16))
        return e < stop and all(b in PAD for b in region[e:stop])

    body, data_at, _ = layout(insns, addr, n)
    cand = set()
    for i in body:
        e = i.off + i.size
        if e >= n:
            if e == n and not capped and i.mnem in ("ret", "jmp"):  # never padding: VC8 doesn't emit it
                cand.add(e)
            continue
        if i.mnem not in ("int3", "nop") and region[e] in PAD and pads_to_boundary(e):
            cand.add(e)
        if i.mnem in ("ret", "jmp") and (addr + e) % 16 == 0:
            cand.add(e)
        if i.mnem == "ret" and i.off == 0 and gbytes:  # an empty function
            cand.add(e)
        if i.mnem == "call" and region[e] == 0xCC:
            cand.add(e + 1)
    for e in range(data_at + 1, n + 1):  # trailing data table: byte level
        if region[e - 1] in PAD:
            continue
        if (e == n and not capped) or pads_to_boundary(e) or \
                (e < n and (addr + e) % 16 == 0 and (region[e] in PAD or addr + e in starts_set)):
            cand.add(e)

    # (offset of the referencing instruction, target) for references, short
    # jumps included, that stay inside the region and don't land on a known
    # start. Past the region they prove nothing: VC8 jumps into its neighbours.
    refs = [(i.off, v) for i in body for v in (i.imm and i.imm[1], i.disp and i.disp[1], i.short)
            if v and addr < v < addr + n and v not in starts_set]
    out = []
    for e in sorted(c for c in cand if 0 < c <= n):
        if gbytes and e < len(gbytes) and any(b not in PAD for b in gbytes[e:]):
            continue
        if any(off < e <= v - addr for off, v in refs):
            continue
        out.append(e)
    return out


def entry(code, insns, a, img, mark=0):
    """(hash, relocs, values) of a function of len(code) bytes at a."""
    r, v = operands(code, insns, a, img, mark)
    return digest(masked(code, set(r) | set(v))), r, v


def manifest_row(a, n, e):
    h, r, v = e
    return (f"{a:x}\t{n}\t{h}\t" + ",".join(f"{o:x}:{x:x}" for o, x in sorted(r.items())) + "\t"
            + ",".join(f"{o:x}:{x:x}" for o, x in sorted(v.items())) + "\n")


def header(what):
    return f"# {what}   what this is: docs/manifest.md; regenerate: tools/manifest.py generate\n"


@contextlib.contextmanager
def written(path):
    """A file to write, that takes the path's place when it is complete: tools may run side by side."""
    part = path.with_name(f"{path.name}.{os.getpid()}")
    with open(part, "w") as out:
        yield out
    os.replace(part, path)


def generate_manifest():
    pe = match.open_exe()
    base = pe.OPTIONAL_HEADER.ImageBase
    img = (base, base + pe.OPTIONAL_HEADER.SizeOfImage)
    ghidra, sig, text_hi = starts(pe, base)
    cut = sorted(set().union(*(sig[k] for k in CUTS)))
    every = set().union(*sig.values())
    rows = found = 0
    targets = set()  # addresses operands point at, for consts.tsv
    with written(manifest.MANIFEST) as out:
        out.write(header("addr\tlen\thash\trelocs (off:target)\tvalues (off:value)"))
        for a in sorted(every):
            k = bisect.bisect_right(cut, a)
            nxt = cut[k] if k < len(cut) else text_hi
            cap = MAXLEN if a in ghidra else MAXLEN_WEAK
            region = pe.get_data(a - base, min(nxt - a, cap))
            capped = nxt - a > cap
            insns = decode(region, a)
            gbytes = pe.get_data(a - base, ghidra[a]) if a in ghidra else None
            ns = ends(region, insns, a, every, gbytes, capped)
            found += bool(ns)
            for n in ns:
                e = entry(region[:n], insns, a, img)
                targets.update(e[2].values())
                out.write(manifest_row(a, n, e))
                rows += 1
    print(f"manifest: {rows} entries for {found} of {len(every)} possible function starts -> {manifest.MANIFEST.relative_to(match.ROOT)}")
    consts = constants(pe, base, targets)
    with written(manifest.CONSTS) as out:
        out.write(header("addr\tkind\thash"))
        out.writelines(f"{a:x}\t{kind}\t{h}\n" for (a, kind), h in consts.items())
    print(f"manifest: {len(consts)} constants -> {manifest.CONSTS.relative_to(match.ROOT)}")
    known_starts.cache_clear()


def constants(pe, base, targets):
    """{(address, kind): hash} of what read-only data operands point at, for reloccheck's float
    constants and string literals: the bytes themselves stay out of the repo.
    One line per (address, kind): 4/8 = that many bytes (float, double),
    s/w = a NUL-terminated (narrow/wide) string, terminator included."""
    secs = [(base + s.VirtualAddress, base + s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections
            if s.Name.rstrip(b"\0") in (b".rdata", b"CONST")]
    real = getattr(pe, "placed", lambda va: va)  # where a target is in pe's sections (a second build's View has its own)
    out = {}
    for a in sorted(targets):
        at = real(a)
        hi = next((hi for lo, hi in secs if at is not None and lo <= at < hi), None)
        if hi is None:
            continue
        data = pe.get_data(a - base, min(hi - at, STRMAX))
        want = {"4": data[:4], "8": data[:8]}
        if (k := data.find(b"\0")) >= 0:
            want["s"] = data[:k + 1]
        for k in range(0, len(data) - 1, 2):
            if data[k:k + 2] == b"\0\0":
                want["w"] = data[:k + 2]
                break
        for kind, b in want.items():
            if len(b) >= (int(kind) if kind.isdigit() else 1):
                out[a, kind] = digest8(b)
    return out


# --- verify ----------------------------------------------------------------------
def parse_pairs(s):
    return {int(o, 16): int(x, 16) for o, x in (p.split(":") for p in s.split(",") if p)}


def rows(path):
    with open(path) as f:
        for line in f:
            if not line.startswith("#"):
                yield line.rstrip("\n").split("\t")


def functions():
    """The rows of MANIFEST. A game that publishes retail-hashes.csv (annotated/retail.py) has that file only in build/:
    it is written from the exe when it is missing or older than what it comes from."""
    if getattr(manifest, "HASHES", None):
        made = manifest.MANIFEST.stat().st_mtime if manifest.MANIFEST.exists() and manifest.CONSTS.exists() else 0
        if any(path.exists() and path.stat().st_mtime > made for path in (match.FUNCTIONS, manifest.STARTS, match.EXE, Path(__file__))):
            manifest.MANIFEST.parent.mkdir(parents=True, exist_ok=True)
            generate_manifest()
    return rows(manifest.MANIFEST)


def load(version=None):
    """{address: {length: (hash, relocs, values)}}. version: which of
    manifest.DATA's builds; a game with a second one brings its own load."""
    man = {}
    for a, n, h, r, v in functions():
        man.setdefault(int(a, 16), {})[int(n)] = (h, parse_pairs(r), parse_pairs(v))
    return man


def read_consts(version=None):
    return {(int(a, 16), kind): h for a, kind, h in rows(manifest.CONSTS)}


def built(version):
    """What turns a string of that build into the one our source has."""
    return lambda s: s


@lru_cache(None)
def known_starts():
    if path := getattr(manifest, "HASHES", None):
        return frozenset(recorded.lengths(path))
    return frozenset(manifest.load())


def holes(placed):
    """[(start, end)] of the game's ranges that no function of placed, [(start,
    end)], has; the thunk table counts as had."""
    import progress
    have = sorted([(reloccheck.ILT_LO, reloccheck.ILT_HI), *placed])
    out = []
    for lo, hi in progress.GAME:
        at = lo
        for start, end in have:
            if end <= at or start >= hi:
                continue
            if start > at:
                out.append((at, start))
            at = end
        if at < hi:
            out.append((at, hi))
    return out


def within(ranges, lo, hi):
    """Whether one of the sorted, disjoint ranges has all of [lo, hi)."""
    k = bisect.bisect_right(ranges, (lo, float("inf"))) - 1
    return k >= 0 and hi <= ranges[k][1]


class Recorded:
    """The original as manifest.py generate recorded it (reloccheck.Exe's
    counterpart for runs without the exe)."""

    unread = "don't match what recorded.tsv records (a new or resized variable needs `make refresh`)"

    def __init__(self, man, version):
        self.man = man
        self.partial = not match.COMPLETE  # code written since the last generate isn't in it
        # the incremental-link thunks (5-byte jmp rel32): a row there may run on
        # over several of them, each recorded as a call/jump target at off+1
        self.text_end = max(man)  # the last function start: data lies after it
        self.thunks = {a + o - 1: t for a, es in man.items() if reloccheck.ILT_LO <= a < reloccheck.ILT_HI
                       for _, r, _ in es.values() for o, t in r.items()}
        self.consts = manifest.read_consts(version)
        self.built = manifest.built(version)
        self.zeros, self.padding, self.vars, self.slots, self.imports, self.rtti = [], [], {}, {}, {}, {}
        self.rdata = (0, 0)
        for kind, a, *rest in rows(manifest.DATA[version]):
            if kind == "t":
                self.rtti.setdefault(a, []).append(int(rest[0], 16))
                continue
            a = int(a, 16)
            if kind == "d":
                size, h, ptrs = rest
                self.vars[a, int(size, 16)] = h, parse_pairs(ptrs)
            elif kind == "p":
                self.slots[a] = int(rest[0], 16)
            elif kind == "s":
                self.consts[a, rest[0]] = rest[1]
            elif kind == "i":
                self.imports[a] = rest[0]
            elif kind == "r":
                self.rdata = a, int(rest[0], 16)
            else:
                {"z": self.zeros, "g": self.padding}[kind].append((a, int(rest[0], 16)))
        self.zeros.sort()
        self.padding.sort()

    def original(self, va, size, ours, slots):
        """The original's bytes at va if they can be told: zeros where it has
        only zeros, else ours with its pointers put in, if that hashes right."""
        if within(self.zeros, va, va + size):
            return bytearray(size)
        h, ptrs = self.vars.get((va, size), (None, {}))
        got = bytearray(ours)
        for o, t in ptrs.items():
            got[o:o + 4] = struct.pack("<I", t)
        return got if len(got) == size and digest(got) == h else None

    def pointer(self, content, off):
        return struct.unpack_from("<I", content, off)[0]

    def pointer_at(self, va):
        return self.slots.get(va)

    def string_at(self, v):
        lo, hi = self.rdata
        return "a string or constant in .rdata" if lo <= v < hi else None

    def gaps(self, placed):
        return [(lo, hi - lo) for lo, hi in holes(placed) if not within(self.padding, lo, hi)]

    def operand(self, addr, n, off, rel32):
        e = self.man.get(addr, {}).get(n)
        return e and e[1].get(off, e[2].get(off))  # a call/jump's target, or an operand's value

    def thunk(self, va):
        for _ in range(2):
            va = self.thunks.get(va, va)
        return va

    def in_code(self, va):
        return 0x400000 < va <= self.text_end

    def in_data(self, va):
        return va > self.text_end

    def holds(self, va, want, tag):
        h = self.consts.get((va, tag))
        if h is None:
            return "isn't data the original uses that way"
        return None if h == digest8(self.built(want)) else "hashes differently"


class Recording(reloccheck.Exe):
    """The exe, noting what a verify asks it that Recorded must answer."""

    def __init__(self, version):
        super().__init__()
        self.version = version
        self.known = manifest.read_consts(version)
        self.vars, self.slots, self.strings, self.padding = {}, {}, {}, []
        opt = self.pe.OPTIONAL_HEADER
        self.span = (opt.ImageBase, opt.ImageBase + opt.SizeOfImage)
        # .data's runs of zeros, the .bss at its end among them, at the annotations' addresses
        start, size, _, raw = self.image.sections[".data"]
        runs = [(start + m.start(), start + m.end()) for m in re.finditer(rb"\0{16,}", raw)]
        if runs and runs[-1][1] == start + len(raw):
            runs[-1] = runs[-1][0], start + size
        else:
            runs.append((start + len(raw), start + size))
        at = self.image.annotated
        self.zeros = sorted((at(a), at(a) + b - a) for a, b in runs if at(b - 1) - at(a) == b - 1 - a)

    def original(self, va, size, ours, slots):
        got = super().original(va, size, ours, slots)
        if got is not None and not within(self.zeros, va, va + size):
            _, ptrs = self.vars.setdefault((va, size), (bytes(got), {}))
            lo, hi = self.span
            ptrs.update({o: self.pointer(got, o) for o in slots
                         if not (v := struct.unpack_from("<I", got, o)[0]) or lo <= v < hi})
        return got

    def pointer_at(self, va):
        got = super().pointer_at(va)
        if got is not None:
            self.slots[va] = got
        return got

    def holds(self, va, want, tag):
        why = super().holds(va, want, tag)
        if why is None and tag in "sw" and (va, tag) not in self.known:
            self.strings[va, tag] = digest8(self.image.built(want))
        return why

    def gaps(self, placed):
        out = match.uncovered(self.pe, self.base, placed, match.orig_sizes())
        self.padding = [(lo, hi) for lo, hi in holes(placed) if not any(a < hi and lo < a + n for a, n in out)]
        return out

    def write(self):
        start, size, _, _ = self.image.sections[".rdata"]
        out = [f"r\t{start:x}\t{start + size:x}\n"]
        out += [f"z\t{a:x}\t{b:x}\n" for a, b in self.zeros]
        out += [f"g\t{a:x}\t{b:x}\n" for a, b in self.padding]
        out += [f"i\t{a:x}\t{name}\n" for a, name in sorted(self.imports.items())]
        out += [f"t\t{name}\t{a:x}\n" for name, at in sorted(self.rtti.items()) for a in sorted(at)]
        out += [f"p\t{a:x}\t{t:x}\n" for a, t in sorted(self.slots.items())]
        out += [f"s\t{a:x}\t{tag}\t{h}\n" for (a, tag), h in sorted(self.strings.items())]
        for (va, n), (got, ptrs) in sorted(self.vars.items()):
            b = bytearray(got)
            for o, t in ptrs.items():
                b[o:o + 4] = struct.pack("<I", t)
            out.append(f"d\t{va:x}\t{n:x}\t{digest(b)}\t" + ",".join(f"{o:x}:{t:x}" for o, t in sorted(ptrs.items())) + "\n")
        with open(manifest.DATA[self.version], "w") as f:
            f.write(header("kind\taddr ..."))
            f.writelines(out)
        print(f"manifest: {len(self.vars)} variables, {len(self.slots)} vtable slots -> "
              f"{manifest.DATA[self.version].relative_to(match.ROOT)}")


def check(entries, code, relocs):
    """None if the candidate matches, else why not."""
    if not entries:
        return "no manifest entry at this address"
    e = entries.get(len(code))
    if not e:
        return f"{len(code)} B; the original's could be {' or '.join(map(str, sorted(entries)))} B"
    h, r, v = e
    c = set(relocs)
    if set(r) - c:
        return "the original calls/jumps out at " + ", ".join(f"+{o:#x}" for o in sorted(set(r) - c)) + "; yours doesn't"
    if c - set(r) - set(v):
        return "relocation where the original has none: " + ", ".join(f"+{o:#x}" for o in sorted(c - set(r) - set(v)))
    if digest(masked(code, set(r) | set(v))) != h:
        return "bytes differ"
    for o, x in sorted(v.items()):
        got = int.from_bytes(code[o:o + 4], "little")
        if o not in c and got != x:
            return f"operand at +{o:#x} is {got:#x}, the original's is {x:#x}"
    return None
