"""How a game whose source marks each function with its address (`// FUNCTION: MODULE 0x...`) meets the shared tools.

Such a game has these modules, from commands/ or of its own: match and reloccheck, which hold its settings and take the rest
from matching.py (compiles src/ and compares with the original) and relocations.py (where a symbol of ours is in the
original); manifest, which does the same with verifying.py; and progress (annotated/__init__.py).
"""
import collections
import functools
import os
import re
import struct
import sys
from pathlib import Path

import manifest
import match
import progress
import reloccheck
from vc8 import coff, compilers, diffclass, project
from compare.archive import archive_members
import mapped.game
from annotated import matching
from mapped import symbols

# the environment variables that say where a part of the toolchain is, and its folder in a compile_flags.txt
COMPILER_NAME = getattr(progress, "COMPILER", compilers.DEFAULT)
COMPILER = compilers.get(COMPILER_NAME)
KITS = {"WINSDK6": f"toolchain/{COMPILER.sdk}", "VC8": f"toolchain/{COMPILER.folder}", "DXSDK": f"toolchain/{getattr(progress, 'DXSDK', 'dxsdk')}"}

PAD = b"\xcc\x90"


def instructions(code, addr, relocs=None, names=None):
    """[diffclass.Instruction], addresses blanked; relocs given = our object, else the original."""
    return shown(match.insns(code, addr, len(code), relocs=relocs, names=names), addr)


@functools.lru_cache(1 << 16)
def _decode(code, addr):
    i = next(match.MD.disasm(code, addr))
    return i.mnemonic, i.op_str


def shown(insns, addr):
    """instructions() of a list from match.insns()."""
    out = []
    for ins in insns:
        mnemonic, operands = _decode(ins["norm"], ins["addr"])
        operands = "ADDR" if mnemonic == "call" and ins["masked"] else operands
        out.append(diffclass.Instruction(ins["addr"] - addr, mnemonic, operands, ins["text"]))
    return out


def targets(argv):
    """[(source, addr, name, is stub)] the selectors name; none given: every STUB."""
    only, names = match.parse_selectors(argv)
    out = []
    for src in sorted([*match.SRC.rglob("*.c"), *match.SRC.rglob("*.cpp")]):
        for stub in (False, True):
            for a, n in match.annotations(src, stubs=stub):
                if a in only or n in names or n.split("::")[-1] in names or (stub and not only and not names):
                    out.append((src, a, n, stub))
    if not argv and not out:
        print("no // STUB: in src/: nothing to do")
        sys.exit()
    return out


class Original:
    def __init__(self):
        self.pe = match.open_exe()
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.sizes = match.orig_sizes()
        self.ends = manifest.load()
        self.names = match.load_names()

    def size(self, addr, ours=0):
        """functions.tsv's size; without one, the manifest's candidate end nearest `ours` bytes."""
        if addr in self.sizes:
            return self.sizes[addr]
        return min(self.ends.get(addr) or [ours], key=lambda n: abs(n - ours))

    @functools.lru_cache(64)
    def target(self, addr, size):
        """(match.insns() of the original's `size` bytes at addr, instructions() of them without padding)"""
        raw = self.pe.get_data(addr - self.base, size)
        return (match.insns(raw, addr, size, names=self.names), instructions(raw.rstrip(PAD), addr, names=self.names))

    def exact(self, addr, code, relocs):
        """Byte-exact as `make match` judges it?"""
        size = self.size(addr, len(code))
        raw = self.pe.get_data(addr - self.base, max(size, len(code)))
        return (match.mask(code, relocs) == match.mask(raw[:len(code)], relocs)
                and not raw[len(code):size].strip(PAD))

    def sides(self, addr, code, relocs):
        """(original instructions, ours, byte-exact as `make match` judges it)."""
        return (self.target(addr, self.size(addr, len(code)))[1], instructions(code, addr, relocs=relocs),
                self.exact(addr, code, relocs))


def listed(path):
    """({addr: bytes}, {addr: name}) of a table of functions as Ghidra's export writes it: address, size, ..., name."""
    sizes, names = {}, {}
    for line in path.read_text().splitlines():
        if not line.startswith("#"):
            addr, size, *_, name = line.split("\t")
            sizes[int(addr, 16)], names[int(addr, 16)] = int(size), name
    return sizes, names


def linker_name(obj, key):
    """The symbol match.functions_in_obj() demangled to `key`: the listing's PROC name."""
    symbols = [s.name for s in coff.parse(obj).symbols if s.type == 32 and s.section_idx > 0]
    demangled = match.demangle(symbols)
    return next(s for s in symbols if demangled.get(s, s) == key)


def hints(target, addr, code, relocs, names):
    """[(text, offset in ours or None)] for float constants and calls to annotated
    functions that only one side has. `target` is the original's bytes, `relocs`
    ours as match.find returns them."""
    exe = reloccheck.Exe()
    rdata = next(s for s in exe.pe.sections if s.Name.startswith(b".rdata"))
    lo = exe.base + rdata.VirtualAddress
    known = set(names.values())
    consts, calls, where = ({}, {}), (collections.Counter(), collections.Counter()), {}
    for side, data in enumerate((target, code)):
        for i in match.MD.disasm(data, addr):
            off = i.address - addr
            sym = next((v for k, v in relocs.items() if off <= k < off + i.size), None) if side else None
            if i.mnemonic in ("call", "jmp"):
                if not side and i.operands[0].type == match.X86_OP_IMM:
                    sym = names.get(exe.thunk(i.operands[0].imm))
                elif sym and (hexed := re.search(r"(?:FUN|Unk|DAT)_?0*([4-9a-f][0-9a-f]{5})(?!\w)", sym)):
                    sym = names.get(int(hexed[1], 16), sym)  # a local alias of an annotated address
                if sym in known:
                    calls[side][sym] += 1
                    where.setdefault(sym, off if side else None)
            elif i.mnemonic.startswith("f"):
                raw = None
                if sym and sym.startswith("real@"):
                    raw = bytes.fromhex(sym[5:])[::-1]
                elif not side:
                    for o in i.operands:
                        if o.type == match.X86_OP_MEM and not (o.mem.base or o.mem.index) \
                                and lo <= o.mem.disp < lo + rdata.Misc_VirtualSize:
                            raw = exe.read(o.mem.disp, o.size)
                if raw and len(raw) in (4, 8):
                    consts[side].setdefault(raw, off if side else None)
    only = [[v for v in consts[side] if v not in consts[1 - side]] for side in (0, 1)]
    lost = [calls[side] - calls[1 - side] for side in (0, 1)]
    out = []
    for side, who in enumerate(("original", "ours")):
        # a constant or callee missing on one side alone is often just a name we
        # can't resolve (an extern const, a folded function): report swaps only
        if only[0] and only[1]:
            for raw in only[side]:
                value = struct.unpack("<f" if len(raw) == 4 else "<d", raw)[0]
                out.append((f"only {who} reads {'float' if len(raw) == 4 else 'double'} {value!r}", consts[side][raw]))
        if lost[0] and lost[1]:
            for name, k in lost[side].items():
                out.append((f"{who} calls {name} {k} more time(s)", where[name]))
    return out


class Game(mapped.game.Game):
    """A game's own class gives the attributes without a value. Its tools/ folder is on the path."""
    compiler_name = COMPILER_NAME
    symbols_have_units = True
    helpers = {}            # {address: symbol} of the functions of the C library the compiler calls on its own
    notes = None            # the folder with a note per function, named ADDRESS.md
    listings = ()           # tables of functions for listed(), the best first: the first that exists is read. Without one it is the symbol file
    function_tool = None    # the script whose `row` and `end` a matcher works with

    @functools.cached_property
    def cookie(self):
        """The address of __security_check_cookie."""
        return next((address for address, name in self.helpers.items() if "security_check_cookie" in name), None)

    root = match.ROOT
    build = match.BUILD
    other_platforms = r"(?i:android)|\biOS\b|IOS_|OpenGL|\bGLES\d*\b"

    @functools.cached_property
    def original(self):
        return Original()

    def known(self):
        """({addr: bytes}, {addr: name}) of the original's functions, for a listing. A game adds its own names."""
        if path := next((path for path in self.listings if path.exists()), None):
            return listed(path)
        rows = [row for row in symbols.load(progress.SYMBOL_FILE, units=True) if row["address"]]
        return ({row["address"]: row["size"] for row in rows if row["size"]},
                {row["address"]: symbols.source_name(row["symbol"]) or row["symbol"] for row in rows})

    # --- what the tools of `mapped` ask: for a game with a symbol file

    def inventory(self):
        return symbols.load(progress.SYMBOL_FILE, units=True)

    def program(self):
        from compare.binary import PE
        return PE(progress.EXE)

    def text_range(self):
        if not progress.EXE.is_file():
            return progress.GAME[0][0], progress.DATA_LO
        section = next(s for s in self.program().sections if s["name"] == ".text")
        start = self.program().image_base + section["virtual_address"]
        return start, start + section["virtual_size"]

    def original_sections(self):
        if not progress.EXE.is_file():
            return {}
        pe = self.program()
        starts = {s["name"]: pe.image_base + s["virtual_address"] for s in pe.sections}
        return {s["name"]: (starts[s["name"]], starts[s["name"]] + s["virtual_size"]) for s in pe.sections}

    def library_files(self):
        folders = [match.ROOT / progress.TOOLCHAIN / "msvc8-runtime/lib", match.VC8 / "lib", match.WINSDK6 / "Lib", match.DXSDK / "Lib/x86"]
        return [path for folder in folders for path in sorted(folder.glob("*.[Ll]ib"))]

    def object_path(self, unit):
        return match.obj_path(self.root / unit)

    def library_entries(self):
        return symbols.library_entries(self.inventory(), self.archive_path)

    def archive_path(self, archive):
        """libcmt.lib and libcpmt.lib of the compiler or of its update, `dxsdk/NAME` of the DirectX SDK, `platformsdk/NAME` of the
        Windows SDK."""
        folder, _, name = archive.rpartition("/")
        update = match.ROOT / progress.TOOLCHAIN / "msvc8-runtime/lib" / archive
        if update.is_file():
            return update
        path = {"": match.VC8 / "lib", "dxsdk": match.DXSDK / "Lib/x86", "platformsdk": match.WINSDK6 / "Lib"}[folder] / name
        if not path.is_file():
            raise ValueError(f"{path} is missing")
        return path

    def library_member_path(self, archive, index, body=None):
        path = self.build / "lib" / archive / f"{index:05d}.obj"
        if body is None:
            body = next(found for at, _, found in archive_members(self.archive_path(archive)) if at == index)
        if not path.is_file() or path.read_bytes() != body:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        return path

    def vendored_units(self):
        """Every unit below `vendored`."""
        return [src for src in matching.sources() if src.relative_to(self.root).as_posix().startswith(self.vendored)]

    def analysis_kits(self):
        """The folders of the compiler's headers and the SDKs', for clang."""
        kits = match.VC8 / "include", match.DXSDK / "Include", match.WINSDK6 / "Include"
        text = (match.VC8 / "include/xstring").read_text(encoding="latin-1")
        accepted = text.replace("(basic_string<_Elem, _Traits, _Alloc>::size_type)", "(typename basic_string<_Elem, _Traits, _Alloc>::size_type)")
        if accepted == text:
            return kits
        folder = match.BUILD / "analysis"  # Visual C++ 2003's <xstring> lacks a `typename` that clang wants
        if not (folder / "xstring").is_file():
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "xstring").write_text(accepted, encoding="latin-1")
        return folder, *kits

    def analysis_flags(self):
        """How clang reads src/ the way the original's compiler sees it. It is stricter, so some warnings about code that
        matches are off. compile_flags.txt, paths made absolute, where a game has that file."""
        if (self.root / "compile_flags.txt").is_file():
            return self.listed_flags()
        folders = [folder for folder in self.include_folders if not folder.startswith(self.vendored)]
        system = [*self.analysis_kits(), *(self.root / folder for folder in self.include_folders if folder not in folders)]
        return ["--driver-mode=cl", "--target=i686-pc-windows-msvc", "-fms-compatibility-version=14.00", "-fms-extensions",
                "/X", "-nobuiltininc", *(flag for folder in system for flag in ("-imsvc", str(folder))),
                *(f"/I{self.root / folder}" for folder in folders),
                "/D_WIN32", "/D_M_IX86=600", "/DWIN32", "/D_Complex=_Complex_",
                # clang has these as builtins with other types
                "/D_interlockedbittestandset=_interlockedbittestandset_",
                "/D_interlockedbittestandreset=_interlockedbittestandreset_",
                *(f"/D{define}" for define in self.analysis_defines),
                "-Wno-microsoft", "-Wno-unused-value", "-Wno-writable-strings", *self.built_with.analysis_flags]

    def listed_flags(self):
        """compile_flags.txt, paths made absolute.

        The toolchain is the one tools/decomp-tools/decomp.py match uses: without its headers clang leaves every
        statement with an unknown name (`NULL`) out of the tree, and a rewrite then deletes it.
        For the same reason clang is told to accept what the compiler accepts where a flag can do that."""
        out = []
        for f in (self.root / "compile_flags.txt").read_text().split():
            for name, folder in KITS.items():
                if f.startswith(folder + "/"):
                    f = str(Path(os.environ.get(name, self.root / folder)) / f.removeprefix(folder + "/"))
                    break
            if f != "/TP":
                out.append(f)
        return [*out, *self.built_with.analysis_flags, f"/I{self.root / 'src'}"]

    def analysis_language(self, unit):
        """The language by suffix, the file's directory on the include path."""
        if str(unit).endswith(".c"):
            out = ["/TC", "-Wno-implicit-function-declaration"]
        else:
            out = ["/TP", "/EHsc", "-Wno-c++11-narrowing", "-Wno-address-of-temporary"]
        if self.debug_define and str(unit).startswith(self.not_linked):
            out.append(f"/D{self.debug_define}")
        return out + [f"/I{(self.root / unit).resolve().parent}"]

    def functions(self, selectors, unit=None):
        out = []
        for src, addr, name, _ in targets(selectors):
            try:
                symbol = reloccheck.TU(src, match.compile_tu(src)).symbol(addr, name).name
            except (LookupError, SystemExit):  # still in #if 0, or the file does not compile: object() or compare() says so
                symbol = name
            out.append(project.Function(src, addr, symbol, name))
        return out

    def compiler(self, unit):
        return match.VC8 / "bin"

    def command(self, unit, *options, compiler=None):
        return match.cl_command(unit, *options, compiler=compiler)

    def environment(self):
        tmp = self.root / "build/tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        return dict(os.environ, TMPDIR=str(tmp))

    def windows(self, path):
        return f"Z:{path}"

    def object(self, function):
        try:
            return match.compile_tu(function.unit)
        except SystemExit:
            return None

    def compiled(self, function):
        return match.compile_tu(function.unit)

    def _code(self, function, obj):
        return match.find(match.functions_in_obj(obj), function.name, match.SIG.get((function.unit, function.address)))[0]

    def _bytes(self, function, ours):
        size = self.original.size(function.address, ours)
        return self.original.pe.get_data(function.address - self.original.base, size)

    def compare(self, function, obj):
        code, relocs = self._code(function, obj)
        target, base, exact = self.original.sides(function.address, code, relocs)
        return project.Comparison(target, base, exact, self.original.size(function.address, len(code)), tuple(relocs))

    def frame(self, function, obj):
        tu = reloccheck.TU(function.unit, obj)
        record = tu.symbol(function.address, function.name)
        section = tu.secs[record.section_idx - 1]
        code, callees = bytearray(section.content[record.value:]), {}
        for reloc in section.relocations:
            at = reloc.address - record.value
            if not 0 <= at <= len(code) - 4:
                continue
            if reloc.type == coff.REL32:  # a stand-in address per callee
                stand_in = 0x0F000000 + 16 * len(callees)
                callees[stand_in] = reloc.symbol.name
                struct.pack_into("<i", code, at, stand_in - (function.address + at + 4))
            elif reloc.type == coff.DIR32 and reloc.symbol.section_idx == record.section_idx:  # a jump table
                addend = struct.unpack_from("<I", code, at)[0]
                struct.pack_into("<I", code, at, function.address + reloc.symbol.value - record.value + addend)
        names = {a: mangled for s in reloccheck.sources() if match.annotations(s) and match.obj_path(s).exists()
                 for a, _, mangled in reloccheck.TU(s, match.obj_path(s)).mangled()}
        return project.Frame(bytes(code), self._bytes(function, len(code)).rstrip(PAD), callees.get, names.get)

    @functools.cached_property
    def identities(self):
        from . import identity
        exe = reloccheck.Exe()
        return identity.Symbols(reloccheck.Checker(identity.built(), exe), exe)

    def facts(self, function, obj):
        from . import identity
        return identity.facts(self.identities, self.original, function.unit, function.address, function.name, obj)

    def hints(self, function, obj):
        code, relocs = self._code(function, obj)
        return hints(self._bytes(function, len(code)), function.address, code, relocs, self.original.names)

    def variants(self, function, given):
        from . import marked, spell
        _, texts, said = spell.variants(given, marked.read(function.unit, encoding="latin-1"), function.address)

        def score(text):
            def judge(obj):
                got = spell.score((function.unit, function.address, function.name, text, obj))
                return "EXACT" if got.get("exact") else got.get("score", got.get("error"))
            return judge
        return [(said(pick), text, score(text)) for text, pick in sorted(texts.items(), key=lambda i: any(i[1]))]
