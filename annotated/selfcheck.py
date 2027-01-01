"""Whether this version of the shared tools works in this game, on a machine without the original.

    selfcheck             for a game's CI: fails when a tool does not work, or accepts code that is wrong
    selfcheck --keep      leave the stand-in in build/selfcheck/
    selfcheck --stand-in  only make the stand-in, in build/selfcheck/standin/, to link src/ with where the original is not

Most tools read the original, so CI can't run them with it. But an exact function is the original's bytes, and the symbol
file has its address: the stand-in is an executable with each exact function, variable, literal and import of src/ where
the original has it, and nothing in between. With it

    - `match` has to find every function of matching.json that is exact
    - `match` has to refuse a function with one wrong byte, and one that calls another function; `manifest.py verify` one with
      another hash, and a variable and a library function with another one
    - each tool that only reads has to run through, on a function that is exact and on one with the wrong byte

It is made anew each time and is not for anything else: never upload it.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

import match
import progress
from annotated import libraries, results, retail, symbols
from compare import recorded
from vc8 import project
from vc8.placed import IMPORT, THUNK, Addresses, Piece, thunk

FOLDER = match.BUILD / "selfcheck"
PAGE = 0x1000
SPOILED = 3  # functions that get a wrong byte, and as many that get a wrong callee

# What changes nothing, and runs on one function (ADDRESS), on its file (FILE) or on the whole game. Each ends with exit
# code 0, but for `symbols`: the stand-in lacks the vtables and the like that no row names, so it may miss an address.
READING = ("brief ADDRESS", "brief --next 3", "disasm ADDRESS", "whyline ADDRESS", "fingerprint ADDRESS", "like ADDRESS",
           "order FILE", "idiomscan ADDRESS", "diffclass ADDRESS", "fuzzy", "namecheck", "protos", "spell", "statics", "targets",
           "tiny --list", "linkmap", "symbols --check")
SAYS_EXACT = ("whyline", "fingerprint", "like", "idiomscan", "diffclass")  # and nothing else does of a wrong function


def pieces():
    """([(address, bytes)] of what src/ has exactly as the original, [(address, name)] of the imports, {address: offset of a
    call to another function} of the functions)."""
    tus, rows = symbols.objects(), symbols.in_use().rows
    known, hashes = Addresses(rows), recorded.load(retail_file())
    unfinished, out, constants = results.unfinished(), [], retail.constants(tus)
    ours = [p for p in retail.functions(tus) if p.address not in unfinished] + list(retail.variables(tus, rows))
    for piece in ours:
        with contextlib.suppress(LookupError):  # it is not exact then
            out.append((piece.address, piece.size, piece.filled(known.find)))
    imports = []
    for row in rows:
        address, name = row["address"], row["symbol"]
        if name in constants:
            out.append((address, constants[name].size, constants[name].code))
        elif name.startswith(IMPORT):
            imports.append((address, retail.import_name(name)))
        elif name.startswith(THUNK) and len(found := known.at.get(name.partition("(")[2][:-1], ())) == 1:
            out.append((address, 5, thunk(address, next(iter(found)))))
    out += [(item.row["address"], len(item.data), item.data) for item in libraries.items() if not item.problem]
    exact = [(a, data) for a, size, data in out if hashes.get((a, size)) == recorded.digest(data)]
    calls = {p.address: at for p in ours for at, symbol, relative, _ in p.relocations
             if relative and p.symbol.type == symbols.FUNCTION and symbol.name != p.symbol.name}
    return beside(ours, known, {a for a, _ in exact}) + exact, imports, calls


def beside(ours, known, seen):
    """[(address, bytes)] of the variables without a row that a piece refers to in its own section. `match` reads them."""
    out, todo = [], list(ours)
    while todo:
        piece = todo.pop()
        for _, symbol, _, _ in piece.relocations:
            address = piece.address + symbol.value - piece.symbol.value
            if symbol.section_idx == piece.symbol.section_idx and symbol.section_idx > 0 and symbol.type != symbols.FUNCTION \
                    and address not in seen:
                size = symbols.data_size(piece.tu, symbol)
                if not size:  # a literal has no type: it ends where the next name starts
                    size = min((s.value for s in piece.tu.obj.symbols if s.section_idx == symbol.section_idx and s.value > symbol.value),
                               default=len(piece.section.content)) - symbol.value
                seen.add(address)
                todo.append(Piece(piece.tu, piece.unit, symbol, address, size))
                with contextlib.suppress(LookupError):
                    out.append((address, todo[-1].filled(known.find)))
    return out


def retail_file():
    import manifest
    return manifest.HASHES


def executable(found, imports):
    """The bytes of a PE file with the pieces at their addresses: .text up to progress.DATA_LO, .rdata behind it."""
    base = 0x400000
    low, border = min(a for a, _ in found) & -PAGE, progress.DATA_LO & -PAGE
    end = max([a + len(data) for a, data in found] + [a + 4 for a, _ in imports])
    names = (end + PAGE) & -PAGE
    imports = imports or [(names - 4, b"ExitProcess")]  # there is always one
    runs = []  # a descriptor for each run of slots: the symbol file does not name the DLLs, and a reader goes on to the first 0
    for slot, name in sorted(imports):
        if not runs or slot != runs[-1][-1][0] + 4:
            runs.append([])
        runs[-1].append((slot, name))
    blob, table, at = bytearray(), bytearray(), names + 20 * (len(runs) + 1)
    for some in runs:
        lookup, texts = at + len(blob), bytearray()
        for slot, name in some:
            found = [*found, (slot, struct.pack("<I", lookup + 4 * len(some) + 4 + len(texts) - base))]
            texts += b"\0\0" + name + bytes(2 - len(name) % 2)
        blob += b"".join(data for _, data in found[-len(some):]) + bytes(4) + texts
        library = at + len(blob)
        blob += b"selfcheck.dll\0" + bytes(-(len(blob) + 14) % 4)
        table += struct.pack("<5I", lookup - base, 0, 0, library - base, some[0][0] - base)
    image = bytearray(names - low)
    image[:border - low] = b"\xcc" * (border - low)
    for address, data in found:
        image[address - low:address - low + len(data)] = data
    image += table + bytes(20) + blob
    image += bytes(-len(image) % PAGE)
    sections = [(b".text", low, border, 0x60000020), (b".rdata", border, low + len(image), 0xC0000040)]
    optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10b, 8, 0, border - low, 0, 0, low - base, low - base, border - base,
                           base, PAGE, PAGE, 4, 0, 0, 0, 4, 0, 0, low + len(image) - base, PAGE, 0, 2, 0, 0x100000, 0x1000,
                           0x100000, 0x1000, 0, 16)
    folders = [(0, 0)] * 16
    folders[1] = (names - base, len(table) + 20)
    head = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x14c, len(sections), 0, 0, 0,
                                                                                 224, 0x103)
    head += optional + b"".join(struct.pack("<II", *folder) for folder in folders)
    for name, start, stop, flags in sections:
        head += struct.pack("<8sIIIIIIHHI", name, stop - start, start - base, stop - start, PAGE + start - low, 0, 0, 0, 0, flags)
    return head + bytes(PAGE - len(head)) + image


def started(tool, exe, log):
    """A command of the game at work on the stand-in; log: the file for what it says. What it keeps of an exe stays beside it."""
    with open(log, "w") as out:
        return subprocess.Popen([sys.executable, *tool], cwd=match.ROOT,
                                env={**os.environ, "EXE": str(exe), "DERIVED": str(exe.parent), "NO_COLOR": "1"},
                                stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)


def run(tool, exe):
    """What a command of the game says about the stand-in, and its exit code."""
    handle, log = tempfile.mkstemp(dir=exe.parent, suffix=".log")
    os.close(handle)
    code = started(tool, exe, log).wait()
    return Path(log).read_text(errors="replace"), code


def differing(said):
    return listed("DIFF", said)


def listed(word, said):
    return {int(address, 16) for address in re.findall(rf"^{word}\s+([0-9a-f]{{8}}) ", said, re.M)}


def spread(addresses):
    """SPOILED of the addresses, from all over the game."""
    addresses = sorted(addresses)
    return {addresses[len(addresses) * n // SPOILED] for n in range(SPOILED)} if addresses else set()


def tail(said):
    return "\n".join("    " + line for line in said.splitlines()[-15:])


def matching(found, imports, calls, exact):
    """(what is wrong with `match` and `verify`, the functions that got a wrong byte)."""
    program = str(match.ROOT / "tools/decomp-tools/decomp.py"), "match"
    out = []
    whole = dict(found)
    callers = spread(a for a in exact if a in calls and a in whole)
    chosen = spread(a for a in exact - callers if a in whole)
    if not chosen:
        return [*out, "no exact function is in the stand-in"], chosen
    bad = {a: bytes([whole[a][0] ^ 1]) + whole[a][1:] for a in chosen}  # no address is in the first byte: it is never left out
    for a in callers:
        at = calls[a]
        bad[a] = whole[a][:at] + struct.pack("<I", (min(chosen) - a - at - 4) & 0xffffffff) + whole[a][at + 4:]
    exe = FOLDER / "spoiled" / progress.EXE.name
    exe.parent.mkdir(parents=True)
    exe.write_bytes(executable([(a, bad.get(a, data)) for a, data in found], imports))
    # Each run is one process, so both and verify go side by side. No threads here: verify forks.
    runs = [(started(program, exe, log), log) for exe in (FOLDER / "standin" / progress.EXE.name, exe)
            for log in [exe.with_suffix(".log")]]
    try:
        out += verifying(whole, chosen)
    finally:
        for process, _ in runs:
            process.wait()
    said = runs[0][1].read_text(errors="replace")
    if lost := exact - listed("MATCH", said):
        out.append(f"match does not find {len(lost)} exact functions in their own bytes, such as {min(lost):#010x}:\n{tail(said)}")
    said = runs[1][1].read_text(errors="replace")
    for kind, wrong in (("a wrong byte", chosen), ("a call to another function", callers)):
        if accepted := wrong - differing(said):
            out.append(f"match accepts {len(accepted)} of {len(wrong)} functions with {kind}, such as {min(accepted):#010x}")
    if more := differing(said) - chosen - callers:
        out.append(f"match refuses {len(more)} functions that have nothing wrong, such as {min(more):#010x}:\n{tail(said)}")
    return out, chosen


def verifying(whole, chosen):
    """What `manifest.py verify` accepts although a hash of it is wrong. whole: {address: bytes}; chosen: functions."""
    import manifest
    out = []
    # The check without the original goes through all of the game, so it sees the variables and the libraries too.
    wrong = {"DIFF": chosen, "LIBRARY": spread(item.row["address"] for item in libraries.items() if item.row["address"] in whole),
             "DATA": spread(int(row["address"], 16) for row in results.rows("data")
                            if row["status"] == "exact" and row["units"] and row["units"][0].startswith("src/"))}
    changed = {f"{a:#010x}" for some in wrong.values() for a in some}
    lines = manifest.HASHES.read_text().splitlines(keepends=True)
    altered = FOLDER / manifest.HASHES.name
    altered.write_text("".join(line[:-2] + ("1" if line[-2] != "1" else "2") + "\n" if line[:10] in changed else line
                               for line in lines))
    real, manifest.HASHES, said = manifest.HASHES, altered, io.StringIO()
    try:
        with contextlib.redirect_stdout(said):
            manifest.verify([])
    finally:
        manifest.HASHES = real
    for word, expected in wrong.items():
        found = listed(word, said.getvalue())
        if word == "DATA":  # a string has its own word
            found |= listed("ROW", said.getvalue()) & expected
        if not expected <= found <= set().union(*wrong.values()):  # src/ and a library can have the same constant
            out.append(f"verify refuses {len(found)} instead of {len(expected)} with another hash as {word}:\n{tail(said.getvalue())}")
    return out


def reading(address):
    """([(command, what it said)] of the tools that broke off, how many ran)."""
    command, tools = str(match.ROOT / "tools/decomp-tools/decomp.py"), []
    for folder in ("standin", "spoiled"):
        for tool in READING:
            if tool.startswith("symbols") and getattr(progress, "SYMBOLS_BY_HAND", False):
                continue
            if folder == "standin" or "ADDRESS" in tool:
                tools.append((folder, tool.replace("ADDRESS", f"{address:#010x}").replace("FILE", symbols.placed()[address][0])))
    # The first that needs build/manifest.tsv of an exe writes it, which takes longest: one of each exe alone, then the others.
    tools.sort(key=lambda job: not job[1].startswith("fingerprint"))
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        said = [done for jobs in (tools[:2], tools[2:])
                for done in pool.map(lambda job: run([command, *job[1].split()], FOLDER / job[0] / progress.EXE.name), jobs)]
    broken = []
    for (folder, tool), (text, code) in zip(tools, said):
        about = f"{tool} with the {'wrong byte' if folder == 'spoiled' else 'stand-in'}"
        if code and (tool.split()[0] != "symbols" or "Traceback (most recent call last)" in text):
            broken.append((f"{about}: exit code {code}", text))
        elif tool.split()[0] in SAYS_EXACT and bool(re.search(r"\bexact\b", text)) != (folder == "standin"):
            broken.append((f"{about}: {'exact, which is wrong' if folder == 'spoiled' else 'not exact, which is wrong'}", text))
    return broken, len(tools)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--stand-in", action="store_true")
    args = parser.parse_args(argv)
    if not symbols.kept_file() or not results.FILE.is_file():
        sys.exit("selfcheck: it needs the game's symbol file and matching.json")
    exact = {int(row["address"], 16) for row in results.rows() if row["status"] == "exact"} & set(symbols.placed())
    if len(exact) < 2:
        return print("selfcheck: nothing to try the tools on before two functions are exact")
    shutil.rmtree(FOLDER, ignore_errors=True)
    try:
        found, imports, calls = pieces()
        (FOLDER / "standin").mkdir(parents=True)
        (FOLDER / "standin" / progress.EXE.name).write_bytes(executable(found, imports))
        if args.stand_in:
            return print(f"selfcheck: made {FOLDER / 'standin' / progress.EXE.name}")
        problems, spoiled = matching(found, imports, calls, exact)
        broken, count = reading(min(spoiled)) if spoiled else ((), 0)
        problems += [f"{tool}:\n{tail(said)}" for tool, said in broken]
    finally:
        if not (args.keep or args.stand_in):
            shutil.rmtree(FOLDER, ignore_errors=True)
    for problem in problems:
        print(f"FAIL  {problem}")
    print(f"selfcheck: {len(problems)} problem(s); a stand-in with {len(exact)} exact functions, {count} runs of tools")
    return bool(problems)
