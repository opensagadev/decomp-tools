"""Count what of a game is matched, from the annotations in src/, or the game's symbol file, and tables that are in its
repository.

The module progress is the command: commands/progress.py. It sets the values that
annotated/__init__.py lists and these, says in its
docstring which arguments it takes, and takes the rest from here with `from annotated.counting import *`, its last import:

    MANIFEST            the hashes of the original's functions (annotated/hashes.py or annotated/retail.py): the least
                        length each can have
    SIZES, FUZZY        what `--refresh` measures: the sizes Ghidra lacks or has wrong, and how close each stub is
    LIBRARY             addresses in GAME of library functions that Ghidra has no name for; may be empty
    read_names()        {address: name} from the game's own lists. It fills METHOD

Everything here but load(refresh=True) and refresh_fuzzy() reads only files of the repository, so it needs neither the
original nor a compiler nor a package.
"""
import bisect
import hashlib
import json
import re
import sys
from collections import defaultdict
from functools import lru_cache

import progress
from annotated import reference

MATCHED, STUB, NAMED, UNKNOWN = "matched", "stub", "named", "unknown"
ANNOT = re.compile(r"//\s*(FUNCTION|STUB|SYNTHETIC):\s*" + progress.MODULE + r"\s+0x([0-9a-fA-F]+)")
__all__ = ["MATCHED", "STUB", "NAMED", "UNKNOWN", "ANNOT", "in_game", "refresh_functions", "sources", "marks", "read_funcs",
           "read_sizes", "library", "unmatched", "load", "saga_bodies", "manifest_sizes", "saga_pc", "anchors", "summary",
           "todo", "write_todo", "stub_files", "refresh_fuzzy", "fuzzy_scores", "start"]


def in_game(a):
    return any(lo <= a < hi for lo, hi in progress.GAME)


def refresh_functions(dump):
    """FUNCS = the rows of ghidra's dump (addr, size, calling convention,
    name) that lie in GAME. Ghidra's project is local and unpinned: FUNCS is
    tracked, so a different analysis shows up as a diff here.

    Refuses a dump without a function FUNCS lists and src/ annotates: ghidra is
    seeded with src/'s starts, so that dump is from a project older than FUNCS."""
    rows, found = [], set()
    for line in open(dump):
        if not line.startswith("#"):
            a, s, _, n = line.rstrip("\n").split("\t")
            if in_game(int(a, 16)):
                found.add(int(a, 16))
                rows.append(f"{a}\t{s}\t{n}\n")
    listed = {int(line.split("\t")[0], 16) for line in open(progress.FUNCS) if not line.startswith("#")}
    lost = (listed - found) & {a for _, a, *_ in marks()}
    if lost:
        sys.exit(f"progress: {dump} is stale: it lacks {len(lost)} function(s) that src/ annotates and "
                 f"{progress.FUNCS.name} lists, first 0x{min(lost):08x}. Rebuild the project: make ghidra-import")
    with open(progress.FUNCS) as f:
        header = f.readline()
    progress.FUNCS.write_text(header + "".join(rows))


@lru_cache(maxsize=None)
def sources():
    """[(repo path, text)] of every src/ file."""
    return [(f.relative_to(progress.ROOT).as_posix(), f.read_text(errors="ignore"))
            for ext in ("c", "cpp") for f in progress.ROOT.glob(f"src/**/*.{ext}")]


@lru_cache(maxsize=None)
def marks():
    """[(kind, address, repo path of the file, name or None)] of every function src/ has: its annotations and, in a game
    that keeps one, the rows of its symbol file (annotated/symbols.py). Those that its matching.json has as not exact are
    STUBs (annotated/results.py)."""
    from annotated import results, symbols
    out = [(kind, int(a, 16), path, None) for path, text in sources() for kind, a in ANNOT.findall(text)]
    if symbols.kept_file():
        out += [("STUB" if a in results.unfinished() else "FUNCTION", a, path, msvc_short(name) or name) for a, (path, name) in symbols.placed().items()]
    return out


def read_funcs():
    """{addr: (size, ghidra name)} of FUNCS. A game without it has a symbol file: that has every function, and the
    libraries' without a file."""
    if not progress.FUNCS.exists():
        from annotated import symbols
        return {r["address"]: (r["size"], f"FUN_{r['address']:08x}" if symbols.unit_of_row(r) else r["symbol"])
                for r in symbols.in_use().rows if r["size"] and in_game(r["address"])}
    funcs = {}
    for line in open(progress.FUNCS):
        if line.startswith("#"):
            continue
        a, s, n = line.rstrip("\n").split("\t")
        funcs[int(a, 16)] = (int(s), n)
    return funcs


def read_sizes():
    """{addr: size} of SIZES. It is merge=union (.gitattributes), so an address
    can appear twice after a merge; the smaller size is taken, which never
    counts too much."""
    sized = {}
    if progress.SIZES.exists():
        for line in progress.SIZES.read_text().splitlines():
            if line and not line.startswith("#"):
                a, s = line.split("\t")
                a, s = int(a, 16), int(s)
                sized[a] = min(s, sized.get(a, s))
    return sized


def library(funcs):
    return {a for a, (_, n) in funcs.items() if a in progress.LIBRARY or not n.startswith(("FUN_", "thunk_"))}


def unmatched(state):
    """The game functions the tracked tables list that src/ does not match.
    From the tables, not load(): that drops a function only SIZES knows once
    its annotation is gone."""
    funcs = read_funcs()
    sizes = {a: n for a, (n, _) in funcs.items()} | read_sizes()
    lib = library(funcs)
    return sorted(a for a, n in sizes.items() if n and a not in lib and state.get(a) != MATCHED)


def load(refresh=False):
    """refresh: rewrite SIZES from the exe and the compile (make refresh).
    Everything else reads SIZES, with or without an exe, so every run counts
    the same bytes."""
    funcs = read_funcs()  # addr -> (size, ghidra name)
    lib = library(funcs)

    names = progress.read_names()
    state = {}
    for kind, a, *_ in marks():
        if state.get(a) != MATCHED:
            state[a] = STUB if kind == "STUB" else MATCHED
    # SIZES corrects FUNCS, from the exe (make refresh):
    #  - a matched function is exactly as long as it compiles to. Ghidra's
    #    size stops early for hundreds of them and is absent for the ones it
    #    never found.
    #  - a stub ghidra never found is measured: linear disassembly up to the
    #    first int3 or the next known start.
    #  - size 0: a start of ghidra's that lies inside a matched function, so
    #    it is no function.
    annotated = sorted(a for a in state if in_game(a))
    man = manifest_sizes()
    sized = {}
    if refresh:
        import pefile
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        import match
        exact = match.matched_sizes()
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        pe = pefile.PE(str(progress.EXE), fast_load=True)
        base = pe.OPTIONAL_HEADER.ImageBase
        starts = sorted(set(funcs) | set(state))
        for a in annotated:
            i = bisect.bisect_right(starts, a)
            if a in exact:
                n = exact[a]
                while i < len(starts) and starts[i] < a + n:
                    if starts[i] in state:
                        print(f"progress: {starts[i]:08x} is annotated inside matched {a:08x} "
                              f"({n} B): it is no function of its own, delete it")
                    else:
                        sized[starts[i]] = 0
                    i += 1
            elif a in funcs:
                continue
            else:
                end = next(hi for lo, hi in progress.GAME if lo <= a < hi)
                if i < len(starts):
                    end = min(end, starts[i])
                body = pe.get_data(a - base, min(end - a, 0x4000))
                n = len(body)
                for ins in md.disasm(body, a):
                    if ins.mnemonic == "int3":
                        n = ins.address - a
                        break
                while n and body[n - 1] in (0xCC, 0x90):
                    n -= 1
            if a not in funcs or funcs[a][0] != n:
                sized[a] = n
        progress.SIZES.write_text("# addr\tsize  (annotated functions whose size ghidra lacks or has wrong; 0: a start of "
                                  "ghidra's inside a matched function. make refresh writes this with the original at hand)\n" +
                                  "".join(f"{a:08x}\t{sized[a]}\n" for a in sorted(sized)))
    else:
        sized = read_sizes()
        # annotated since the last refresh and unknown to ghidra: the manifest
        # has every function of the original, generated from the exe, so PRs
        # can't fake it
        recorded = set(sized)
        missing = [a for a in annotated if a not in funcs and not sized.get(a)]
        unsized = [a for a in missing if a not in man]
        if unsized:
            sys.exit(f"progress: {len(unsized)} annotated functions have no size in "
                     f"{progress.SIZES.relative_to(progress.ROOT)} or the manifest (first {unsized[0]:08x}); "
                     "run make refresh with the original at hand and commit it")
        sized.update((a, man[a]) for a in missing)
        # matched since the last refresh: it is at least as long as its
        # shortest manifest entry, and a start of ghidra's inside that is no
        # function
        order = sorted(funcs)
        for a in annotated:
            if state[a] != MATCHED or a in recorded or a not in man:
                continue
            if a not in funcs or man[a] > funcs[a][0]:
                sized[a] = man[a]
            for s in order[bisect.bisect_right(order, a):bisect.bisect_left(order, a + man[a])]:
                if s not in state:
                    sized[s] = 0
    for a, n in sized.items():
        if n:
            if a in state:
                funcs[a] = (n, funcs[a][1] if a in funcs else "FUN_%08x" % a)
        elif a not in state:
            funcs.pop(a, None)
    # ghidra's size can also stop short on a function nobody has matched (a
    # switch's jump table, code its analysis missed): it is at least as long as
    # its shortest manifest entry
    for a, (n, name) in funcs.items():
        if state.get(a) != MATCHED and man.get(a, 0) > n:
            funcs[a] = (man[a], name)
    # ghidra sometimes merged two functions into one entry: cut every function
    # at the next known start (ghidra's or an annotation) so no byte counts twice
    order = sorted(set(funcs) | {a for a in state if in_game(a)})
    for i, a in enumerate(order[:-1]):
        if a in funcs and a + funcs[a][0] > order[i + 1]:
            funcs[a] = (order[i + 1] - a, funcs[a][1])
    for a in funcs:
        if a not in state:
            state[a] = NAMED if a in names else UNKNOWN
    return funcs, lib, names, state


def saga_bodies():
    root = reference.SAGA / "src"
    defs = {}
    if not root.is_dir():
        return defs
    pat = re.compile(r"^[A-Za-z_][\w\s\*&:<>,]*?\b((?:\w+::)?~?\w+)\s*\([^;{]*\)\s*(?:const\s*)?\{", re.M)
    for f in list(root.rglob("*.c")) + list(root.rglob("*.cpp")):
        # saga marks some definitions `static __attribute__((noinline)) void F(`
        text = re.sub(r"__attribute__\s*\(\(.*?\)\)\s*", "", f.read_text(errors="ignore"))
        rel = f.relative_to(root).as_posix()  # not per match: relative_to is slow
        for m in pat.finditer(text):
            defs.setdefault(m.group(1), rel)
    if not defs:
        sys.exit(f"progress: {root} exists but no saga definitions were found: check out saga there again")
    return defs


def manifest_sizes():
    """{addr: length} from MANIFEST: the one that the symbol file has too, else the shortest entry per
    address. A function's real size is always one of its address's manifest
    lengths, and nearly always the shortest; a nop that aligns a loop can look like its end. Without a row
    this undercounts, never inflates."""
    from annotated import symbols
    from compare import recorded
    known = {row["address"]: row["size"] for row in symbols.in_use().rows if row["size"]} if symbols.kept_file() else {}
    return {address: known[address] if known.get(address) in sizes else min(sizes)
            for address, sizes in recorded.lengths(progress.MANIFEST).items()}


def msvc_short(sym):
    """An MSVC symbol as our names read: '?Set@Cls@@QAEXH@Z' -> 'Cls::Set',
    '??1Cls@@QAE@XZ' -> 'Cls::~Cls', '_NuStrLen' -> 'NuStrLen'. None for
    operators and other special names."""
    if not sym.startswith("?"):
        return sym.lstrip("_")
    parts = sym[1:].split("@@")[0].split("@")
    if parts[0][:2] in ("?0", "?1"):
        cls = parts[0][2:]
        scope = "::".join(reversed([cls] + parts[1:]))
        return f"{scope}::{'~' if parts[0][1] == '1' else ''}{cls}"
    if parts[0].startswith("?"):
        return None
    return "::".join(reversed(parts))


def saga_pc():
    """{short name: (unit, status, size)} from opensagadev/saga-pc, the TCS PC
    decomp built with our compiler (VC8 SP1, same flags): its matching.json
    lists every function with its source unit and whether it's byte-exact
    there. An exact one is VC8 source for the same engine, often a drop-in."""
    p = reference.SAGA_PC / "matching.json"
    if not p.exists():
        return {}
    out = {}
    for f in json.loads(p.read_text())["functions"]:
        s = msvc_short(f["name"])
        if not s or not f.get("units"):
            continue
        if s not in out or (f["status"] == "exact" and out[s][1] != "exact"):
            out[s] = (f["units"][0], f["status"], f.get("target_size"))
    return out


def anchors():
    out = []
    if progress.LINKMAP.exists():
        for m in re.finditer(r"^\| `([0-9a-f]{8})` \| `([^`]+)`", progress.LINKMAP.read_text(), re.M):
            out.append((int(m.group(1), 16), m.group(2).split("/")[-1]))
    return sorted(out)


def summary(funcs, lib, state):
    game = {a: s for a, (s, _) in funcs.items() if a not in lib}
    total = sum(game.values())
    by = defaultdict(lambda: [0, 0])
    for a, s in game.items():
        by[state[a]][0] += 1
        by[state[a]][1] += s
    pct = 100 * by[MATCHED][1] / total if total else 0.0
    if by[MATCHED][1] < total:
        pct = min(pct, 99.99)  # 100 means nothing is left
    return total, by, pct


def group_of(name):
    base = name.split("(")[0].strip()
    base = base.split(" ")[-1] if " " in base and "operator" not in base else base
    if "::" in base:
        return base.split("::")[0]
    base = base.lstrip("_")
    if "_" in base:
        return base.split("_")[0]
    m = re.match(r"(Nu[A-Z][a-z0-9]+)", base)
    return m.group(1) if m else None


def todo(funcs, state, names, saga):
    """{group: [(size, addr, name, state, saga body)]}: named functions not done,
    and every stub."""
    groups = defaultdict(list)
    anc = anchors()
    for a, (s, _) in funcs.items():
        if state[a] == STUB or state[a] == NAMED and a in names:
            n = names.get(a) or f"FUN_{a:08x}"
            short = n.split("(")[0].lstrip("_")
            g = group_of(n) if a in names else None
            if g is None:
                prev = [f for x, f in anc if x <= a]
                g = f"near {prev[-1]}" if prev else "start of .text"
            groups[g].append((s, a, n, state[a], saga.get(short)))
    return groups


def write_todo(path, intro, funcs, state, names):
    """The todo list as Markdown: the lines of `intro`, then todo()'s groups, most ready code first."""
    groups, pc = todo(funcs, state, names, saga_bodies()), saga_pc()

    def pc_of(n):
        return pc.get(n.split("(")[0].lstrip("_"))

    def exact(items):
        return sum(1 for x in items if (pc_of(x[2]) or (0, ""))[1] == "exact")
    lines = [*intro, ""]
    order = sorted(groups.items(), key=lambda kv: (-exact(kv[1]), -sum(1 for x in kv[1] if x[4]), kv[0].lower()))
    lines.append("| group | todo | exact in saga-pc | with saga body |")
    lines.append("|---|---|---|---|")
    for g, items in order:
        slug = re.sub(r"[^a-z0-9 _-]", "", g.lower()).replace(" ", "-")
        lines.append(f"| [{g}](#{slug}) | {len(items)} | {exact(items)} | {sum(1 for x in items if x[4])} |")
    lines.append("")
    for g, items in order:
        lines.append(f"## {g}")
        lines.append("")
        for s, a, n, st, sg in sorted(items):
            tags = []
            if st == STUB:
                tags.append("**stub**")
            if progress.METHOD.get(a) in progress.WEAK:
                tags.append(f"**hint** name ({progress.METHOD[a]})")
            p = pc_of(n)
            if p:
                tags.append(f"**saga-pc** {'*exact*' if p[1] == 'exact' else p[1]} `{p[0]}`")
            if sg:
                tags.append(f"**saga** `{sg}`")
            lines.append(f"- [ ] `{a:08x}` {s} B `{n}`" + ("  " + " · ".join(tags) if tags else ""))
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))


# --- how close each stub is (annotated/fuzzy.py) ---------------------------------
# Computing it needs the original and VC8, so --refresh records it in FUZZY with the sha1 of the stub's source file;
# every other run only trusts a score whose file is unchanged. FUZZY is merge=union like SIZES.
def stub_files():
    return {a: f for kind, a, f, _ in marks() if kind == "STUB"}


def refresh_fuzzy(funcs):
    import decomp  # noqa: F401  (tells the shared tools which game this is)
    from annotated.fuzzy import stub_scores
    scores = stub_scores(lambda a: funcs[a][0] if a in funcs else None)
    files, sha = stub_files(), {}
    rows = []
    for a in sorted(scores):
        if a in files:
            f = files[a]
            sha.setdefault(f, hashlib.sha1((progress.ROOT / f).read_bytes()).hexdigest())
            rows.append(f"{a:08x}\t{scores[a]}\t{f}\t{sha[f]}\n")
    progress.FUZZY.write_text("# addr\tpct\tfile\tsha1 of file  (stub scores; make refresh writes this "
                              "with the original and VC8 at hand)\n" + "".join(rows))


def fuzzy_scores(stale=False):
    """{addr: %} for stubs whose source file is as it was when they were
    scored. stale=True: {addr: (%, fresh)}, also the scores whose file has
    changed since (another function in it, usually: still a fair guess).
    Those in a matching.json are from its last writing, which every commit has."""
    from annotated import results
    if rows := results.rows():
        return {int(row["address"], 16): (row["objdiff_percent"], True) if stale else row["objdiff_percent"]
                for row in rows if row["status"] == "different"}
    if not progress.FUZZY.exists():
        return {}
    files, sha, out = stub_files(), {}, {}
    for line in progress.FUZZY.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        a, p, f, h = line.split("\t")
        a = int(a, 16)
        if files.get(a) != f:
            continue
        if f not in sha:
            sha[f] = hashlib.sha1((progress.ROOT / f).read_bytes()).hexdigest()
        if stale:
            if a not in out or sha[f] == h:
                out[a] = (float(p), sha[f] == h)
        elif sha[f] == h:
            out[a] = float(p)
    return out


def start(argv, files):
    """What every call does: --functions DUMP rewrites the list of functions and ends; --refresh measures the original.
    Then print the numbers. files(funcs, lib, by) gives [(name, bytes that come out of src/, size)] of each exe.
    Returns (funcs, lib, names, state, total, by, pct), as load() and summary() give them."""
    if "--functions" in argv:
        refresh_functions(argv[argv.index("--functions") + 1])
        sys.exit()
    refresh = "--refresh" in argv
    if refresh and not progress.EXE.exists():
        sys.exit(f"progress: --refresh measures the original; {progress.EXE} is missing")
    funcs, lib, names, state = load(refresh=refresh)
    total, by, pct = summary(funcs, lib, state)
    print(f"{by[MATCHED][0]} functions matched, {by[MATCHED][1]:,} / {total:,} bytes of game code "
          f"({pct:.2f}%); {by[STUB][0]} stubs; {by[NAMED][0]} named todo; {by[UNKNOWN][0]} unnamed todo.")
    for name, done, size in files(funcs, lib, by):
        print(f"{name}: {done:,} / {size:,} bytes come out of src/ ({100 * done / size:.2f}%).")
    outside = sorted(a for a in state if a not in funcs)
    if outside:
        print(f"NOT COUNTED: {len(outside)} annotated functions outside the game code this counts "
              f"(CODE in tools/settings.py), first {outside[0]:08x}.")
    if (progress.ROOT / "matching.json").exists():  # that has the scores
        return funcs, lib, names, state, total, by, pct
    if refresh:
        refresh_fuzzy(funcs)
    if stubs := [a for a, s in state.items() if s == STUB]:
        scored = fuzzy_scores(stale=True)
        current = sum(1 for a in stubs if scored.get(a, (0, False))[1])
        never = sum(1 for a in stubs if a not in scored)
        print(f"stub scores: {current} current, {len(stubs) - current - never} from before their file last "
              f"changed, {never} never scored (make refresh, with the original at hand).")
    return funcs, lib, names, state, total, by, pct
