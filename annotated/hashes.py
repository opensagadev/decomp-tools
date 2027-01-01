"""The functions of the exe as hashes, with an address for each operand: build/manifest.tsv, for the tools that look for
a match. Written from the exe (generate_manifest), read back by load and check. What a game publishes and what judges it is
annotated/retail.py's. The module manifest has the settings (annotated/verifying.py lists them).
"""
import bisect
import contextlib
import hashlib
import os
from collections import namedtuple
from functools import lru_cache
from pathlib import Path

import manifest
import match
import reloccheck
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

from compare import recorded

if "DERIVED" in os.environ:
    manifest.MANIFEST = recorded.derived(manifest.MANIFEST)

PAD = (0xCC, 0x90)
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


def operands(code, insns, addr, img):
    """({offset: target} that must be relocations, {offset: value} that may be)."""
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
            elif lo <= v < hi:
                values[so] = v
        if i.disp and lo <= i.disp[1] < hi:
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
# so this is tuned by measurement: tools/decomp-tools/decomp.py manifest verify over src/.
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
    tools/decomp-tools/docs/manifest.md.)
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
      (match's rule).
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


def entry(code, insns, a, img):
    """(hash, relocs, values) of a function of len(code) bytes at a."""
    r, v = operands(code, insns, a, img)
    return digest(masked(code, set(r) | set(v))), r, v


def manifest_row(a, n, e):
    h, r, v = e
    return (f"{a:x}\t{n}\t{h}\t" + ",".join(f"{o:x}:{x:x}" for o, x in sorted(r.items())) + "\t"
            + ",".join(f"{o:x}:{x:x}" for o, x in sorted(v.items())) + "\n")


def header(what):
    return f"# {what}   what this is: tools/decomp-tools/docs/manifest.md; regenerate: tools/decomp-tools/decomp.py manifest generate\n"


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
                out.write(manifest_row(a, n, e))
                rows += 1
    print(f"manifest: {rows} entries for {found} of {len(every)} possible function starts -> {manifest.MANIFEST.relative_to(match.ROOT)}")
    known_starts.cache_clear()


# --- verify ----------------------------------------------------------------------
def parse_pairs(s):
    return {int(o, 16): int(x, 16) for o, x in (p.split(":") for p in s.split(",") if p)}


def rows(path):
    with open(path) as f:
        for line in f:
            if not line.startswith("#"):
                yield line.rstrip("\n").split("\t")


def functions():
    """The rows of MANIFEST. It is written from the exe when it is missing or older than what it comes from."""
    made = manifest.MANIFEST.stat().st_mtime if manifest.MANIFEST.exists() else 0
    if any(path.exists() and path.stat().st_mtime > made for path in (match.FUNCTIONS, manifest.STARTS, match.EXE, Path(__file__))):
        manifest.MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        generate_manifest()
    return rows(manifest.MANIFEST)


def load():
    """{address: {length: (hash, relocs, values)}}"""
    man = {}
    for a, n, h, r, v in functions():
        man.setdefault(int(a, 16), {})[int(n)] = (h, parse_pairs(r), parse_pairs(v))
    return man


@lru_cache(None)
def known_starts():
    return frozenset(recorded.lengths(manifest.HASHES))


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
