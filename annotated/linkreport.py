"""What keeps src/ from linking: every symbol that is missing, and every one that several objects define (link --report)."""
from collections import defaultdict
import re
import sys

import match
import progress
from annotated import linkstat, symbols
from compare.binary import PE
from vc8 import gaps

NODUPLICATES = 1  # how a COMDAT says that a second one is an error
LITERAL = ("??_C@", "__real@", "__xmm@")  # the only thing two of these can differ in is their name
LABEL = re.compile(r"^\$?(LN|L|T|SG|S)\d+$")  # the compiler numbers them per file
PRODUCTS = {0x6D: "C", 0x6E: "C++"}  # what Visual C++ 2005 signs its objects with
TWICE = re.compile(r"(?:error LNK2005|warning LNK4006): (?:\".*\" \((\S+)\)|(\S+)) already defined in ", re.M)


def plain(name):
    """A linker name without its types, so that two declarations of one thing compare equal."""
    name = name.removeprefix("__imp_")
    if name.startswith("?"):
        return name[1:].split("@@")[0]
    return re.sub(r"@\d+$", "", name.removeprefix("_"))


def content(section):
    """What a section holds, with its relocations by the names they go to."""
    def target(symbol):
        return symbol and ("label" if LABEL.match(symbol.name) else symbol.name)
    return section.content, tuple((r.address, r.type, target(r.symbol)) for r in section.relocations)


def definitions(objects):
    """{symbol: [(object's name, its symbol, its section or None)]}: what the objects define for others."""
    out = defaultdict(list)
    for unit, obj in objects:
        for s in obj.symbols:
            if s.storage_class == symbols.EXTERNAL and (s.section_idx > 0 or s.section_idx == 0 and s.value):
                out[s.name].append((unit, s, obj.sections[s.section_idx - 1] if s.section_idx else None))
    return out


def duplicates(defined, refused):
    """{kind: [(symbol, [objects], "")]} for the symbols that several objects define. A linker keeps one of them, for an inline
    function without a word, even when they differ."""
    out = defaultdict(list)
    for name, found in sorted(defined.items()):
        sections = [section for _, _, section in found]
        same = None not in sections and len({content(section) for section in sections}) == 1
        if len(found) < 2 or same and name.startswith(LITERAL):
            continue
        what = "function" if any(s.type == symbols.FUNCTION for _, s, _ in found) else "vtable" if name.startswith("??_7") else "variable"
        if name in refused:
            inline = what == "function" and any(section.selection > NODUPLICATES for section in sections if section)
            how = f"refused: {what}" + (", inline in only some files" if inline else "") + (", same content" if same else ", content differs")
        elif None in sections:
            sizes = {len(section.content) if section else s.value for _, s, section in found}
            how = "merged: C variable without a value" + ("" if len(sizes) == 1 else ", sizes differ")
        else:
            how = f"first one kept: inline {what}" + (", same content" if same else ", CONTENT DIFFERS")
        out[how].append((name, [unit for unit, _, _ in found], ""))
    if outside := [(name, [unit for unit, _, _ in defined.get(name, ())], "") for name in sorted(refused) if len(defined.get(name, ())) < 2]:
        out["refused: also in a library"] = outside
    return out


def undefined(missing, objects, defined):
    """{kind: [(symbol, [objects that need it], where src/ has it instead)]}. The symbol file tells which other name is the same
    thing."""
    names, places = defaultdict(set), defaultdict(set)
    for row in symbols.in_use().rows:
        names[row["address"]].add(row["symbol"])
        places[row["symbol"]].add(row["address"])
    alike, static, functions, needed = defaultdict(set), {}, set(), defaultdict(list)
    for name in defined:
        alike[plain(name)].add(name)
    for unit, obj in objects:
        for s in obj.symbols:
            if s.storage_class == symbols.STATIC and s.section_idx > 0:
                static[s.name] = unit
            elif s.storage_class == symbols.EXTERNAL and s.section_idx == 0 and not s.value:
                needed[s.name].append(unit)
            if s.type == symbols.FUNCTION:
                functions.add(s.name)
    library = {plain(name) for name in linkstat.library_symbols()} if missing else ()
    out = defaultdict(list)
    for name in missing:
        what = "function" if name in functions else "variable"
        twins = {twin for address in places[name] for twin in names[address]} - {name}
        if elsewhere := sorted(twins & defined.keys()) or sorted(alike[plain(name)] - {name}):
            kind, hint = f"{what}, defined under another name or type", "; ".join(f"{twin} in {defined[twin][0][0]}" for twin in elsewhere)
        elif hidden := sorted(twins & static.keys() | ({name} & static.keys())):
            kind, hint = f"{what}, static in its file", "; ".join(f"{twin} in {static[twin]}" for twin in hidden)
        elif plain(name) in library:
            kind, hint = "library symbol, declared with another name or type", ""
        else:
            kind, hint = f"{what}, no definition found", " ".join(f"{address:#x}" for address in sorted(places[name]))
        out[kind].append((name, sorted(set(needed[name])), hint))
    return out


def write(objects, said, path):
    """Write the lists for [(name, parsed object)] and what link.exe said to `path`, and say what it comes to."""
    missing, twice = gaps.unresolved(said), {a or b for a, b in TWICE.findall(said)}
    defined = definitions(objects)
    lists = {**{f"missing: {kind}": rows for kind, rows in undefined(missing, objects, defined).items()}, **duplicates(defined, twice)}
    readable = match.demangle([name for rows in lists.values() for name, *_ in rows])
    with open(path, "w") as file:
        for kind, rows in sorted(lists.items()):
            file.write(f"== {kind}: {len(rows)}\n")
            for name, units, hint in rows:
                file.write(name + (f"   {readable[name]}" if readable.get(name, name) != name else "") + "\n"
                           + (f"    is {hint}\n" if hint else "") + f"    in {', '.join(units)}\n")
        file.write(f"== what the linker said\n{said}")
    print(f"link: {len(missing)} names are missing, {len(twice)} are defined twice: {path.relative_to(progress.ROOT)}", file=sys.stderr)
    for kind, rows in sorted(lists.items()):
        if kind.startswith(("missing", "refused")):
            print(f"  {kind}: {len(rows)}, such as {rows[0][0][:100]}", file=sys.stderr)
    if not missing and not twice and "error" in said:
        print(said[-2000:], file=sys.stderr)


def languages(original, ours):
    """Say how many C and C++ files each of the two programs was linked from, those of its libraries too: the linker counts
    them in the Rich header. A game of another compiler has none of these."""
    counts = []
    for path in (original, ours):
        found = PE(path).rich() if path.is_file() else None
        counts.append({language: sum(e["count"] for e in found["entries"] if e["product_id"] == product)
                       for product, language in PRODUCTS.items()} if found else None)
    if all(counts) and any(counts[0].values()):
        print("link: compiled files with the libraries': " + ", ".join(
            f"{counts[0][language]} {language} in the original and {counts[1][language]} in ours" for language in PRODUCTS.values()), file=sys.stderr)
