"""The source of a game that keeps its addresses in a symbol file, with the address of each function above it.

The tools that write and try source text find a function by the line `// FUNCTION: MODULE 0xADDRESS` above it. A game with
a symbol file in use (annotated/symbols.py) has no such lines in src/. read() puts them into the text it returns: where a
function stands comes from the line numbers in the object, or from the name where a file does not compile. write() takes
them out again, and gives an address that the symbol file does not have yet a row there.

    read(path)                  the text, with `// FUNCTION:`, `// STUB:` and `// GLOBAL:` lines
    write(path, text)           src/ gets the text without them
    line(text, n)               the line of the file in src/ that line n of such a text is

A function is a `// STUB:` when the game's matching.json has it as not exact. Without a symbol file in use all of this is
the plain file.
"""
import re
from functools import lru_cache

import match
import reloccheck
from mapped.symbols import load, write as save
from vc8 import coff
from . import counting, results, symbols

MARK = re.compile(rf"^[ \t]*// (?:FUNCTION|STUB|SYNTHETIC|GLOBAL): {match.MODULE} 0x[0-9a-fA-F]+[^\n]*\n", re.M)
KIND = re.compile(rf"^([ \t]*)// (FUNCTION|STUB|GLOBAL): {match.MODULE} 0x([0-9a-fA-F]+)")
# a line that the declaration on the next one is no part of
ENDS = re.compile(r"[;{}:]\s*(?://.*|/\*.*\*/\s*)?$|^\s*(?:#|//|/\*|$)|\*/\s*$|\\$")
POINTER = re.compile(r"\(\s*(?:__\w+\s*)?\*\s*$")  # in front of a function pointer's name
NO_DECLARATION = re.compile(r"\s*(?:return|if|while|for|else|switch|case|goto|\}|#|\*)")


def strip(text):
    return MARK.sub("", text) if symbols.kept_file() else text


def line(text, n):
    if not symbols.kept_file():
        return n
    return n - sum(1 for above in text.split("\n")[:n] if MARK.match(above + "\n"))


# --- where a declaration stands ----------------------------------------------------

def signature(lines, at):
    """The line where the definition starts whose code starts on line `at` (both from 0)."""
    while at > 0 and not ENDS.search(lines[at - 1]):
        at -= 1
    return at


def declaration(lines, name, function):
    """The line where the first declaration of `name` at file scope starts, or None."""
    word = re.compile(rf"(?<![\w.>]){re.escape(name)}\s*" + (r"\(" if function else r"(?:\[|=|;|\)|,|$)"))
    for i, text in enumerate(lines):
        if name in text and word.search(text.split("//")[0]) and not NO_DECLARATION.match(text):
            head = signature(lines, i)
            before = "\n".join([*lines[head:i], text[:word.search(text).start()]])
            if not function and before.count("(") > before.count(")") and not POINTER.search(before):
                continue  # a parameter
            if re.match(r"(?:    )?[A-Za-z_]", lines[head]):  # indented at most by an extern "C" block
                return head
    return None


@lru_cache(maxsize=1)
def variables():
    """({unit: [(name, address)]}, {name: address} of the names every file shares)"""
    own, shared = {}, {}
    for unit, name, address in symbols.variables():
        if unit:
            own.setdefault(unit, []).append((name, address))
        else:
            shared.setdefault(name, address)
    return own, shared


def places(src, text):
    """[(line from 0, mark)] of the functions and variables that the symbol file places in src."""
    lines, unit = text.split("\n"), symbols.unit_of(src)
    out = []
    if src.suffix != ".h":
        obj, error = match.build(src)
        at = {} if error else {s.name: line for s, line in coff.source_lines(coff.parse(obj)).items()}
        for address, name, raw, _ in symbols.functions(src):
            file, number = at.get(raw, ("", 0))
            if file.replace("\\", "/").lower().endswith("/" + src.name.lower()) and 0 < number <= len(lines):
                where = signature(lines, number - 1)
            else:  # the body is in a header, or the file does not compile now
                where = declaration(lines, name.split("::")[-1], True)
            if where is None:  # the compiler made it, or the body and its declaration are in a header
                out.append((len(lines) - 1, f"// SYNTHETIC: {match.MODULE} {address:#010x} {name}"))
            else:
                out.append((where, f"// {'STUB' if address in results.unfinished() else 'FUNCTION'}: {match.MODULE} {address:#010x}"))
    own, shared = variables()
    words = set(re.findall(r"\w+", text))
    named = own.get(unit, []) + [(name, shared[name]) for name in words & shared.keys()]
    for name, address in named:
        if (where := declaration(lines, name.split("::")[-1], False)) is not None:
            out.append((where, f"// GLOBAL: {match.MODULE} {address:#010x}"))
    return out


def insert(text, places):
    """The text with the marks above their lines, indented like them."""
    lines = text.split("\n")
    for at, mark in sorted(places, reverse=True):
        lines.insert(at, re.match(r"[ \t]*", lines[at])[0] + mark)
    return "\n".join(lines)


_READ = {}


def read(path, encoding=None, errors=None):
    text = path.read_text(encoding=encoding, errors=errors)
    if not symbols.kept_file():
        return text
    if (path, text) not in _READ:
        _READ[path, text] = insert(text, places(path, text))
    return _READ[path, text]


# --- writing -----------------------------------------------------------------------

def forget():
    """After the symbol file or a source changed."""
    for kept in (symbols.in_use, symbols._owned, symbols.lines_of, variables, results.recorded, counting.marks, counting.sources):
        kept.cache_clear()
    _READ.clear()


def file(address):
    """The source file that has the function, or None."""
    sources = reloccheck.sources()
    if symbols.kept_file():
        return next((src for src in sources if any(address == found[0] for found in symbols.functions(src))), None)
    mark = re.compile(rf"^[ \t]*// (?:FUNCTION|STUB|SYNTHETIC): {match.MODULE} 0x0*{address:x}\b", re.M | re.I)
    return next((src for src in sources if mark.search(src.read_text(errors="ignore"))), None)


def write(path, text, encoding=None):
    path.write_text(strip(text), encoding=encoding)
    if symbols.kept_file():
        _READ.clear()


def rows(path, text):
    """([row for the symbol file], [address]): the functions and variables that have a mark in `text`, a text of `path` as
    read() returns it, and no row yet; and those of them that the object does not have (a file that does not compile, a
    static nobody uses). write() the text first."""
    if not symbols.kept_file():
        return [], []
    own = {row["address"] for row in symbols.in_use().rows if row["size"]}  # a function without a size is only called
    known = {row["address"] for row in symbols.in_use().rows}
    lines = text.split("\n")
    wanted = {}  # line of the file from 1 -> (address, is it a function)
    for i, mark in enumerate(lines):
        if found := KIND.match(mark):
            address, function = int(found[3], 16), found[2] != "GLOBAL"
            if address not in (own if function else known):
                wanted[line(text, i + 2)] = address, function
    obj, error = match.build(path) if wanted else (None, True)
    found = {}  # address -> (symbol, size)
    if not error:
        parsed, plain = coff.parse(obj), strip(text).split("\n")
        shown = match.demangle({s.name for s in parsed.symbols})
        for symbol, (_, number) in coff.source_lines(parsed).items():
            if at := wanted.get(signature(plain, number - 1) + 1):
                found[at[0]] = symbol, len(parsed.sections[symbol.section_idx - 1].content) - symbol.value
        by_name = {reloccheck.data_key(shown.get(s.name, s.name), s.name): s for s in parsed.symbols if s.type != symbols.FUNCTION}
        for number, (address, function) in wanted.items():
            if not function and (symbol := by_name.get(reloccheck.decl_name(plain[number - 1]) or "")):
                found[address] = symbol, 0
    unit, new = symbols.unit_of(path), []
    for address, (symbol, size) in found.items():
        static = symbol.storage_class == coff.STATIC
        new.append(symbols.row_of(address, f"{unit}:{symbol.name}" if static else symbol.name, size, "" if static or not size else unit))
    return new, sorted({address for address, _ in wanted.values()} - found.keys())


def add(new, to=None):
    """Put rows into the symbol file, or into the copy `to`."""
    if new:
        names, taken = {row["symbol"] for row in new}, {row["address"] for row in new if row["size"]}
        kept = [row for row in load(symbols.kept_file(), units=True)
                if row["symbol"] not in names and not (row["size"] and row["address"] in taken)]
        save(to or symbols.kept_file(), sorted(kept + new, key=lambda row: (row["address"], row["symbol"])))
        if not to:
            forget()


def record(path, text):
    """Write the rows() into the symbol file. Returns the addresses that get none."""
    new, left = rows(path, text)
    add(new)
    return left
