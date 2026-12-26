"""Show each spot where a function differs from the original, with the source lines behind it.

    whyline 0x0041de50                  # address or name
    whyline 0x0041de50 --context 2      # more equal instructions around each spot

`hint:` lines come first, for what the alignment cannot show, such as a float constant or a call that only
one side has.

The file that defines the function is compiled again with the build's flags plus `/FAsc` (assembly listing with
source lines and code offsets). When the function's code differs from the normal build's, that is reported
instead of being trusted.

Original and rebuilt instructions are aligned like `diffclass.count_hunks`
(register and stack offsets normalised). Each non-equal block is a spot; unless
`--no-registers`, instructions that only differ in registers or stack offsets
inside equal blocks are reported as spots too. For each spot the rebuilt
side's code offsets are mapped to the listing's `; LINE : text` comments, so
the output names the source lines that produced our side.
"""
import argparse
import bisect
import difflib
import os
from pathlib import Path
import re
import sys

from . import diffclass, project

SOURCE_LINE = re.compile(r"^; (\d+)\s*:")
FILE_LINE = re.compile(r"^; File (.+)$")
CODE_LINE = re.compile(r"^  ([0-9a-f]{5,8})\t")


def parse_listing(text, symbol):
    """[(offset, file, [line numbers])] for `symbol`'s PROC in a /FAsc listing.

    Each entry gives the source lines whose comments precede the code at `offset`.
    Lines are attributed to the file named by the most recent `; File` comment.
    """
    entries, current_file, pending, inside = [], None, [], False
    for line in text.splitlines():
        found = FILE_LINE.match(line)
        if found:
            current_file = found.group(1).strip()
            continue
        if not inside:
            if line.startswith(symbol + "\tPROC") or line.startswith(symbol + " PROC"):
                inside, pending = True, []
            continue
        if line.startswith(symbol + "\tENDP") or line.startswith(symbol + " ENDP"):
            break
        found = SOURCE_LINE.match(line)
        if found:
            pending.append(int(found.group(1)))
            continue
        found = CODE_LINE.match(line)
        if found and pending:
            entries.append((int(found.group(1), 16), current_file, pending))
            pending = []
    return entries


def lines_at(entries, offset):
    """(file, lines) of the listing block containing `offset`."""
    starts = [entry[0] for entry in entries]
    index = bisect.bisect_right(starts, offset) - 1
    if index < 0:
        return None, []
    return entries[index][1], entries[index][2]


def compile_listing(unit):
    """Compile `unit` with /FAsc; return (object path, listing path)."""
    folder = project.game.build / "whyline"
    folder.mkdir(parents=True, exist_ok=True)
    stem = folder / project.shown(unit).as_posix().replace("/", "__")
    paths = Path(f"{stem}.obj"), Path(f"{stem}.cod")
    parts = [p.with_name(f"{p.stem}.{os.getpid()}{p.suffix}") for p in paths]  # runs may be side by side
    windows = project.game.windows
    result = project.compile_unit(unit, "/FAsc", f"/Fa{windows(parts[1])}", f"/Fo{windows(parts[0])}")
    if result.returncode or not parts[0].is_file():
        for part in parts:
            part.unlink(missing_ok=True)
        raise SystemExit("Compilation failed:\n" + (result.stdout + result.stderr)[-3000:])
    for part, path in zip(parts, paths):
        os.replace(part, path)
    return paths


def source_reader(unit):
    """(file as a listing names it, line number) -> that line's text; file None: `unit` itself."""
    game, cache = project.game, {}
    index = {str(p).lower(): p for folder in game.source_folders for p in (game.root / folder).rglob("*") if p.is_file()}

    def read(file, line):
        path = unit
        if file is not None:
            name = re.sub(r"^[a-zA-Z]:", "", file.replace("\\", "/"))
            path = index.get(name.lower()) or (Path(name) if Path(name).is_file() else None)
        if path is None:
            return "?"
        if path not in cache:
            cache[path] = path.read_text(errors="replace").splitlines()
        lines = cache[path]
        return lines[line - 1].strip() if 0 < line <= len(lines) else "?"
    return read


def spots(target, base, registers=True):
    """[(tag, i1, i2, j1, j2)] differing blocks of two (mnemonic, operands) lists."""
    left, right = diffclass.normalize(target, True, True), diffclass.normalize(base, True, True)
    matcher = difflib.SequenceMatcher(None, left, right, autojunk=False)
    result = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            result.append((tag, i1, i2, j1, j2))
            continue
        if not registers:
            continue
        raw_left, raw_right = diffclass.normalize(target[i1:i2]), diffclass.normalize(base[j1:j2])
        start = None
        for k in range(len(raw_left) + 1):
            differs = k < len(raw_left) and raw_left[k] != raw_right[k]
            if differs and start is None:
                start = k
            elif not differs and start is not None:
                result.append(("regstack", i1 + start, i1 + k, j1 + start, j1 + k))
                start = None
    return result


def without_tables(target, base, address, relocated):
    """Both lists up to their jump tables, which decode as nonsense. A jump through one loses the table's address,
    which our side may not show."""
    pattern = r"\*4 ?\+ ?(0x[0-9a-f]+)\]"

    def start(instructions):
        tables = [int(m[1], 16) - address for i in instructions if i[1] == "jmp" and (m := re.search(pattern, i[2]))]
        return min((t for t in tables if t > 0), default=1 << 30)

    def cut(instructions, end):
        return [diffclass.Instruction(o, m, re.sub(pattern, "*4]", ops) if m == "jmp" else ops, text)
                for o, m, ops, text in instructions if o < end]
    in_a_row = min((at for at in relocated if at + 4 in relocated), default=1 << 30)  # no code has two addresses in a row
    return cut(target, start(target)), cut(base, min(start(base), in_a_row))


def jumps(target, base, address):
    """Spots of the jumps that agree but land elsewhere."""
    left, right = (diffclass.normalize(diffclass.plain(side), True, True) for side in (target, base))
    blocks = difflib.SequenceMatcher(None, left, right, autojunk=False).get_matching_blocks()
    pair = {i + k: j + k for i, j, n in blocks for k in range(n)}
    at = {address + row[0]: k for k, row in enumerate(target)}
    out = []
    for i, j in pair.items():
        if target[i][1].startswith("j") and target[i][2].startswith("0x") and base[j][2].startswith("0x"):
            goal = pair.get(at.get(int(target[i][2], 16)))
            if goal is not None and address + base[goal][0] != int(base[j][2], 16):
                out.append((f"jump, should land on our +0x{base[goal][0]:x} {base[goal][3]}", i, i + 1, j, j + 1))
    return out


def slots(target, base, listing, symbol, out=sys.stdout):
    """Which of our locals sit in other stack slots than the original's, by name."""
    lines = listing.splitlines()
    at = next((n for n, l in enumerate(lines) if re.match(rf"{re.escape(symbol)}\s+PROC", l)), None)
    if at is None:
        return
    home, k = {}, at - 1
    while k >= 0 and (lines[k].startswith(";") or (m := re.match(r"(\S+) = (-?\d+)\s*;", lines[k]))):
        if not lines[k].startswith(";"):
            home[m[1]] = int(m[2])
        k -= 1
    name_at = {}
    for line in lines[at:]:
        if re.match(rf"{re.escape(symbol)}\s+ENDP", line):
            break
        if (code := CODE_LINE.match(line)) and (m := re.search(r"([\w$?@]+)\[e[sb]p", line)) and m[1] in home:
            name_at[int(code[1], 16)] = m[1]
    left, right = (diffclass.normalize(diffclass.plain(side), True, True) for side in (target, base))
    moved = {}  # {(our slot, the original's): {local: [offsets in the original]}}
    where = re.compile(r"\[e[sb]p(?: \+ [a-z]\w+(?:\*\d)?)?(?: ([+-]) (0x[0-9a-f]+|\d+))?\]")
    for i, j, n in difflib.SequenceMatcher(None, left, right, autojunk=False).get_matching_blocks():
        for k in range(n):
            name = name_at.get(base[j + k][0])
            a, b = where.search(target[i + k][2]), where.search(base[j + k][2])
            if name and a and b:
                goes = home[name] + sum(s * int((m[1] or "+") + str(int(m[2] or "0", 0))) for s, m in ((1, a), (-1, b)))
                moved.setdefault((home[name], goes), {}).setdefault(name, []).append(target[i + k][0])
    if any(ours != goes for ours, goes in moved):
        print("\n== locals by stack slot, ours -> the original's. One local in two lines: the original has two variables there, or"
              "\n   another one of yours does that part. Two slots swapped: use counts (notes/stack-frames.md)", file=out)
        for (ours, goes), names in sorted(moved.items()):
            split = [n for n in names if sum(n in other for other in moved.values()) > 1]
            if ours == goes and not split:
                continue
            named = [n for n in names if n.startswith("_")]
            print(f"  {ours:+#x} -> {goes:+#x}" + (" (same)" if ours == goes else "") + ":  "
                  + ", ".join(f"{re.sub(r'^_|[$][0-9]*$', '', n)} {len(names[n])}x from +0x{names[n][0]:x}" for n in named)
                  + (f"{', ' if named else ''}{len(names) - len(named)} temporaries from +0x{min(names[n][0] for n in names if n not in named):x}" if len(names) > len(named) else ""), file=out)


def report(target, base, entries, source_lines, context=1, registers=True, out=sys.stdout, address=None):
    """`target` (original) and `base` (ours) are diffclass.Instruction lists."""
    found = spots(diffclass.plain(target), diffclass.plain(base), registers)
    if address:
        found += jumps(target, base, address)
    print(f"{len(found)} differing spots (original {len(target)} instructions, ours {len(base)})", file=out)
    for number, (tag, i1, i2, j1, j2) in enumerate(found, 1):
        anchor = base[j1][0] if j1 < len(base) else (base[-1][0] if base else 0)
        offsets = [base[j][0] for j in range(j1, j2)] or [anchor]
        files_lines = []
        for offset in offsets:
            name, lines = lines_at(entries, offset)
            for line in lines:
                if (name, line) not in files_lines:
                    files_lines.append((name, line))
        print(f"\n== spot {number} ({tag}) original +0x{target[min(i1, len(target) - 1)][0] if target else 0:x} / "
              f"ours +0x{anchor:x}", file=out)
        lo_t, lo_b = max(0, i1 - context), max(0, j1 - context)
        rows_t = [(k, target[k]) for k in range(lo_t, min(len(target), i2 + context))]
        rows_b = [(k, base[k]) for k in range(lo_b, min(len(base), j2 + context))]
        width = max([len(i[3]) for _, i in rows_t] + [20])
        for row in range(max(len(rows_t), len(rows_b))):
            def cell(rows, start, end):
                if row >= len(rows):
                    return ""
                k, (offset, _, _, text) = rows[row]
                mark = "*" if start <= k < end else " "
                return f"{mark}{offset:4x} {text}"
            left, right = cell(rows_t, i1, i2), cell(rows_b, j1, j2)
            print(f"  {left:<{width + 7}} | {right}", file=out)
        for name, line in files_lines:
            text = source_lines(name, line)
            label = "" if name is None else Path(name.replace("\\", "/")).name + ":"
            print(f"  -> {label}{line}: {text}", file=out)
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("function", help="address in the original (0x...) or name")
    parser.add_argument("--context", type=int, default=1, help="equal instructions shown around each spot")
    parser.add_argument("--no-registers", action="store_true",
                        help="only report spots that differ after register/stack normalisation")
    args = parser.parse_args(argv)
    game = project.game
    try:
        function = project.one_function(args.function)
        obj, listing_path = compile_listing(function.unit)
        both = game.compare(function, obj)
        built = game.object(function)
        if built and game.compare(function, built).base != both.base:
            print(f"warning: {project.shown(function.unit)} compiled with /FAsc differs from the normal build for "
                  f"{function.name}; line info is for the /FAsc compile", file=sys.stderr)
    except LookupError as error:
        sys.exit(str(error))
    address, symbol, target, base = function.address, function.symbol, both.target, both.base
    print(f"{function.name} ({symbol}) 0x{address:08x} size {both.size} file {project.shown(function.unit)}")
    hints = game.hints(function, obj)
    if both.exact and not hints:
        print("exact")
        return 0
    listing = listing_path.read_text(errors="replace")
    entries, source_lines = parse_listing(listing, symbol), source_reader(function.unit)
    for text, offset in hints:
        file, lines = (None, []) if offset is None else lines_at(entries, offset)
        label = "" if file is None else Path(file.replace("\\", "/")).name + ":"
        print(f"hint: {text}" + (f"  -> {label}{lines[-1]}: {source_lines(file, lines[-1])}" if lines else ""))
    if not both.exact:
        from . import idiomscan  # it imports this module
        print(diffclass.describe(target, base))
        target, base = without_tables(target, base, address, both.relocated)
        tagged = idiomscan.spot_tags(diffclass.plain(target), diffclass.plain(base))
        if any(idiomscan.OPERAND_ORDER.intersection(tags) for _, tags in tagged):
            print(f"hint: operand order differs: `c2trace operands {address:#010x}` prints each pair's sort key and "
                  "what reverses it")
        report(target, base, entries, source_lines, args.context, not args.no_registers, address=address)
        slots(target, base, listing, symbol)
    return 0
