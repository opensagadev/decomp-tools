"""Disassemble functions of the original: disasm ADDR [ADDR ...]

Annotates .rdata operands with the string, or the f32/f64 value when it is
not a string (`const 0.25f`: what an x87 or SSE instruction reads there, a
literal of the source), and call targets with their name (the game's list, or
the annotated src/ name), through incremental-link thunks. A switch's jump
table is printed as `table` lines: target, then the values that go there (as
they are at the `jmp` or the byte table: after the `sub`/`add` before the `cmp`).
Faster than ghidra for "what does this compile to".
"""
import ctypes
import math
import re
import struct
import sys

import match
import progress
from annotated import symbols
from . import marked
from vc8 import project


def constant(i, v, read):
    """The literal that float instruction `i` reads at .rdata address v, as C writes it."""
    m = re.search(rf"\b([dq]word) ptr \[{v:#x}\]", i.op_str)
    if not m or not (i.mnemonic.startswith("f") and not i.mnemonic.startswith("fi")
                     or i.mnemonic.endswith(("ss", "sd")) and not i.mnemonic.startswith("cvtsi")):
        return None
    kind = "<f" if m[1] == "dword" else "<d"
    x = struct.unpack(kind, read(v, struct.calcsize(kind)))[0]
    if not math.isfinite(x):
        return None
    back = ctypes.c_float if kind == "<f" else ctypes.c_double
    digits = next((d for p in range(1, 17) if back(float(d := f"{x:.{p}g}")).value == x), f"{x:.17g}")
    return repr(float(digits)) + ("f" if kind == "<f" else "")


def tables(insns, addr, end, read):
    """[(address, end, line)] of the jump tables `insns` go through."""
    out, bytemap, last = [], None, None
    for i in insns:
        if i.mnemonic == "cmp" and (m := re.search(r", (0x[0-9a-f]+|\d+)$", i.op_str)):
            last = int(m[1], 0)
        elif i.mnemonic == "movzx" and (m := re.search(r"byte ptr \[e\w\w \+ (0x[0-9a-f]+)\]", i.op_str)) and addr < int(m[1], 16) < end:
            bytemap = int(m[1], 16)
        elif i.mnemonic == "jmp" and (m := re.search(r"\[e\w\w\*4 \+ (0x[0-9a-f]+)\]", i.op_str)) and last is not None:
            at, count = int(m[1], 16), last + 1
            if not addr < at < end:
                continue
            index = list(read(bytemap, count)) if bytemap else list(range(count))
            slots = max(index) + 1
            to = struct.unpack(f"<{slots}I", read(at, slots * 4))
            if not all(addr <= t < end for t in to):
                continue
            cases = {}
            for value, slot in enumerate(index):
                cases.setdefault(to[slot], []).append(str(value))
            out.append((at, at + slots * 4, f"table of the jmp at {i.address:08x}: "
                        + "  ".join(f"0x{t:x}: {','.join(v)}" for t, v in cases.items())))
            if bytemap:
                out.append((bytemap, bytemap + count, ""))
            bytemap = None
    return out


class Listing:
    def __init__(self):
        self.pe = match.open_exe()
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        rdata = next(s for s in self.pe.sections if s.Name.rstrip(b"\0") == b".rdata")
        self.rdata = range(self.base + rdata.VirtualAddress, self.base + rdata.VirtualAddress + rdata.Misc_VirtualSize)
        self.sizes, self.names = project.game.known()
        if symbols.kept_file():
            self.names |= {a: name for _, a, _, name in progress.marks() if name}
        for f in match.SRC.glob("**/*.c*"):
            for m in re.finditer(rf"//\s*FUNCTION:\s*{match.MODULE}\s+0x([0-9a-fA-F]+)\n(?:\s*//.*\n)*\s*([^\n{{;]+)", marked.read(f)):
                self.names[int(m[1], 16)] = m[2].strip()

    def read(self, va, size):
        return self.pe.get_data(va - self.base, size)

    def string_at(self, va):
        d = self.read(va, 200)
        s = d[:d.find(b"\0")]
        text = len(s) >= 2 and all(32 <= c < 127 or c in b"\t\r\n" for c in s)
        return s.decode().replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t") if text else None

    def through(self, v):
        """Where a jmp thunk leads; any other address as it is."""
        d = self.read(v, 5) if v not in self.names else b""
        return v + 5 + struct.unpack("<i", d[1:])[0] if d[:1] == b"\xe9" else v

    def notes(self, i):
        """What the addresses in instruction `i` are."""
        out = ""
        for m in re.finditer(r"0x([0-9a-f]{6,8})", i.op_str):
            v = int(m[1], 16)
            if i.mnemonic in ("call", "jmp") and (to := self.through(v)) != v:
                out += f"  ; thunk of 0x{to:x} {self.names.get(to, '')}"
            elif i.mnemonic == "call" and v in self.names:
                out += f"  ; {self.names[v]}"
            elif v in self.rdata:
                if c := constant(i, v, self.read):
                    out += f"  ; const {c}"
                elif s := self.string_at(v):
                    out += f'  ; "{s}"'
                else:
                    d = self.read(v, 8)
                    out += f"  ; f32={struct.unpack('<f', d[:4])[0]!r} f64={struct.unpack('<d', d)[0]!r}"
        return out

    def lines(self, addr):
        # up to the next known start (ghidra's or an annotation) or the end of the game's code, stopping at the
        # first int3: ghidra's own size can be short (tail jumps) or merged
        ends = [*self.names, *(end for _, end in progress.GAME)]
        nxt = min((a for a in ends if a > addr), default=addr + 0x4000)
        body = self.read(addr, min(nxt - addr, 0x4000))
        insns = []
        for i in match.MD.disasm(body, addr):
            if i.mnemonic == "int3":   # padding: the function ended
                break
            insns.append(i)
        size = (insns[-1].address + insns[-1].size - addr) if insns else 0
        if found := tables(insns, addr, addr + len(body), self.read):  # data after the code, not instructions
            size = max(e for _, e, _ in found) - addr
            insns = [i for i in insns if i.address + i.size <= min(a for a, _, _ in found)]
        note = "" if self.sizes.get(addr) in (None, size) else f"  (ghidra: {self.sizes[addr]} B)"
        yield f"=== {addr:08x}  {size} B  {self.names.get(addr, '')}{note}"
        for i in insns:
            yield f"{i.address:08x}  {i.bytes.hex():<20} {i.mnemonic} {i.op_str}{self.notes(i)}"
        yield from (line for _, _, line in found if line)


def main(argv):
    if not argv or any(a.startswith("-") for a in argv):
        sys.exit(__doc__)
    listing = Listing()
    for arg in argv:
        print("\n".join(listing.lines(int(arg, 16))))
