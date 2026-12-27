"""Tag a function's differing spots with the VC8 idioms of notes/idioms.md.

    idiomscan 0xADDRESS|NAME            the differing spots with their tags, and what each tag means
    idiomscan [0xADDRESS|NAME ...]      one line per function: address, class, tags; then a histogram of the tags.
                                        No name: every function that does not match yet

Every differing spot (`whyline.spots`: difflib blocks of the register- and
stack-normalised instructions, plus register/stack-only differences inside equal
blocks) gets the tags whose shape it shows:

  C    same instructions, a constant, address or callee differs (check for a port bug)
  I3   one `cmp` with the memory operand on the other side
  I4   instructions moved: a deleted block reappears as an inserted block
  I5   `cmp dword ptr [m], 0` vs a load into a register and `test` (cached local)
  I8   frame size differs (an extra or a missing local)
  I10  `fadd st(0), ...` (x * 2.0f) on one side only
  I11  `add word ptr [...], 0xffff` where the original has -1 (field signedness)
  I16  in-place `and dword ptr [...], 0x7fffffff` (NuFabs into a second variable)
  I17  a `ret` on one side only (early return guard vs one shared epilogue)
  I18  original `rep movsd` missing on our side (struct assignment)
  I20  branchless `sbb`/`setcc` on one side only (ternary vs if/return)
  I22  one conditional jump with the opposite sense (block order of an if/else)
  I23  comparison spelling: `cmp x, N; ja` vs `cmp x, N+1; jae` (`<= N` vs
       `< N + 1`), or one jump with another condition (`<= 0` vs `== 0`)
  I24  x87 compare flags tested differently (float comparison spelling)
  I25  `fld a; fadd b` vs `fld b; fadd a` (float operand order follows source)
  I26  field width: `xor; and; xor` bitfield store, or a byte access where
       we use a dword (or the reverse): the field or bitfield has another type
  I27  a moved store that the original does before the post-loop `cmp` and we do after it
       (the result stored inside the search loop before `break`)
  I28  runs of same-register stores to absolute addresses (or `rep stosd`) on
       one side only: one loop clearing two arrays vs two `memset`s
  I29  a conditional jump to an inline `return constant` on one side, the inverted
       jump on the other (two guards vs one `||` guard)
  I30  a `sub r, N`/`dec r` + jcc decrement chain or a jump table on one side
       only (a small `switch` vs an if chain)
  I31  the same x87 memory operands loaded in another order (parenthesised terms)
  U1   `[a+b]` vs `[b+a]` with the same registers
  U3   register choice only, or a spill / an extra saved register
  U7   stack slot only
  U8   an immediate where the original uses a register known to hold it
       (`or r, -1` vs `or r, r`, `mov r, 1` vs `lea r, [r + 1]`, `push 0` vs `push r`)
  U9   commutative x87 operands swapped
  U16  only x87 stack positions differ (`fstp st(0)` vs `fstp st(1)` for dead values)
  ?    nothing recognised

Spots made only of alignment filler (`lea r, [r]`, `nop`, `mov edi, edi`) are
a consequence of other spots and get no tag. A tag says the idiom *may* be
present; it does not prove the cause.
"""
import collections
from pathlib import Path
import re
import sys

from . import compilers, diffclass, project, whyline

CARD = Path(__file__).resolve().parents[1] / "notes/idioms.md"
UNKNOWN = "?"
INVERSE = {"je": "jne", "jne": "je", "ja": "jbe", "jbe": "ja", "jb": "jae", "jae": "jb", "jg": "jle",
           "jle": "jg", "jl": "jge", "jge": "jl", "js": "jns", "jns": "js", "jp": "jnp", "jnp": "jp",
           "jo": "jno", "jno": "jo"}
SETCC = re.compile(r"^set[a-z]+$")
FRAME = re.compile(r"^esp, (0x[0-9a-f]+|\d+)$")
MEMORY = re.compile(r"\[([^\]]+)\]")
COMMUTATIVE = {"fadd", "fmul", "faddp", "fmulp"}
BINARY = {"fadd", "fmul", "add", "imul", "and", "or", "xor"}  # commutative with one operand loaded first
OPERAND_ORDER = {"U1", "U9", "I25", "I31"}  # tags that `c2trace.py operands` explains
FILLER = re.compile(r"^(nop|int3|mov edi, edi|lea (\w+), \[\2\]|lea (\w+), \[\3 \+ 0\])$")
NUMBER = re.compile(r"(?<!st\()\b(0x[0-9a-f]+|\d+)\b")
X87 = re.compile(r"st\(\d\)")
PAIRS = {("ja", "jae"), ("jbe", "jb"), ("jg", "jge"), ("jle", "jl")}


def _text(instruction):
    return f"{instruction[0]} {instruction[1]}".strip()


def _branchless(instructions):
    return sum(m == "sbb" or bool(SETCC.match(m)) for m, _ in instructions)


def _cmp_swapped(left, right):
    if len(left) != 1 or len(right) != 1 or left[0][0] != "cmp" or right[0][0] != "cmp":
        return False
    a = [s.strip() for s in left[0][1].split(",")]
    b = [s.strip() for s in right[0][1].split(",")]
    return (len(a) == 2 and len(b) == 2 and "ptr" in left[0][1] and "ptr" in right[0][1]
            and ("ptr" in a[0]) != ("ptr" in b[0]))


def _inverted_branch(left, right):
    return (len(left) == len(right) and left
            and any(INVERSE.get(m) == n for (m, _), (n, _) in zip(left, right))
            and all(m == n or INVERSE.get(m) == n for (m, _), (n, _) in zip(left, right)))


def _sib_swapped(left, right):
    if len(left) != len(right):
        return False
    swapped = False
    for (m, a), (n, b) in zip(left, right):
        if m != n:
            return False
        if a == b:
            continue
        ma, mb = MEMORY.search(a), MEMORY.search(b)
        if not ma or not mb or MEMORY.sub("", a) != MEMORY.sub("", b):
            return False
        pa, pb = [p.strip() for p in ma.group(1).split("+")], [p.strip() for p in mb.group(1).split("+")]
        if sorted(pa) != sorted(pb):
            return False
        swapped = True
    return swapped


def _constant_only(left, right):
    return (len(left) == len(right) and [m for m, _ in left] == [m for m, _ in right]
            and [NUMBER.sub("N", o) for _, o in left] == [NUMBER.sub("N", o) for _, o in right])


def _off_by_one_compare(left, right):
    numbers = []
    jumps = []
    for (m, a), (n, b) in zip(left, right):
        if m == n == "cmp":
            na, nb = NUMBER.findall(a), NUMBER.findall(b)
            if na and nb:
                numbers.append(int(nb[-1], 0) - int(na[-1], 0))
        elif m != n:
            jumps.append((m, n))
    return (len(left) == len(right) and numbers and all(abs(d) == 1 for d in numbers) and jumps
            and all((m, n) in PAIRS or (n, m) in PAIRS for m, n in jumps))


def _float_compare(left, right):
    tests = [(m, a, n, b) for (m, a), (n, b) in zip(left, right) if m == n == "test" and a != b]
    return (len(left) == len(right) and tests and all(re.match(r"a?h?l?\w*, 0x?[0-9a-f]+$", a) for _, a, _, _ in tests)
            and all(m == n or m.startswith("j") and n.startswith("j") for (m, _), (n, _) in zip(left, right)))


def _cached_compare(left, right):
    def shape(one, other):
        return (len(one) == 1 and one[0][0] == "cmp" and one[0][1].endswith(", 0") and len(other) == 2
                and other[0][0] == "mov" and other[1][0] == "test")
    return shape(left, right) or shape(right, left)


def _known_register(left, right):
    if len(left) != len(right):
        return False
    found = False
    for (m, a), (n, b) in zip(left, right):
        if (m, a) == (n, b):
            continue
        if m == "lea" and n == "mov" and re.match(r"\w+, \[\w+ [+-] (0x[0-9a-f]+|\d+)\]$", a) \
                and re.match(r"\w+, (0x[0-9a-f]+|\d+)$", b):
            found = True
        elif m == n and NUMBER.fullmatch(b.split(", ")[-1]) and re.fullmatch(r"e?[a-ds][xilp]|e?[sd]i|ebp",
                                                                             a.split(", ")[-1]):
            found = True
        else:
            return False
    return found


def _spill(left, right):
    """Only register saves/restores or stack spills on the one side that has instructions."""
    one = left or right
    if left and right:
        return False
    return all(m == "mov" and re.fullmatch(r"e[a-ds][xip], e[a-ds][xip]|e[sd]i, e\w+|e\w+, e[sd]i|ebp, e\w+|e\w+, ebp", o)
               or m in ("push", "pop") and re.fullmatch(r"e[a-ds][xip]|e[sd]i", o) or
               m == "mov" and re.fullmatch(r"(dword ptr \[esp( \+ \w+)?\], e\w+|e\w+, dword ptr \[esp( \+ \w+)?\])", o)
               for m, o in one)


def _float_order(left, right):
    if len(left) != 2 or len(right) != 2 or left[0][0] != "fld" or right[0][0] != "fld":
        return False
    if left[1][0] != right[1][0] or left[1][0] not in COMMUTATIVE:
        return False
    return {left[0][1], left[1][1]} == {right[0][1], right[1][1]} or (
        "st(" in left[1][1] + right[1][1] + left[0][1] + right[0][1])


def _bitfield(left, right):
    mnemonics = [m for m, _ in left]
    return any(mnemonics[k:k + 3] == ["xor", "and", "xor"] for k in range(len(mnemonics))) and \
        [m for m, _ in right][:3] != ["xor", "and", "xor"]


def _width(left, right):
    widths = re.compile(r"\b(byte|word|dword) ptr")
    return (len(left) == len(right) == 1 and left[0][0] == right[0][0]
            and widths.findall(left[0][1]) != widths.findall(right[0][1])
            and widths.findall(left[0][1]) and widths.findall(right[0][1]))


def _jump_condition(left, right):
    return (len(left) == len(right) == 1 and left[0][0].startswith("j") and right[0][0].startswith("j")
            and left[0][0] != right[0][0] and "jmp" not in (left[0][0], right[0][0]))


def _sources_swapped(left, right):
    """U9: `load a; op b` against `load b; op a` for a commutative `op`."""
    if len(left) != 2 or len(right) != 2:
        return False
    (load, a), (op, b) = left
    (load_r, c), (op_r, d) = right
    if load != load_r or load not in ("mov", "fld") or op != op_r or op not in BINARY:
        return False
    a, b, c, d = (operand.split(", ", 1)[-1] for operand in (a, b, c, d))
    return a != b and a == d and b == c


def _commutative_swapped(left, right):
    if len(left) != len(right) or not left:
        return False
    found = False
    for (m, a), (n, b) in zip(left, right):
        if (m, a) == (n, b):
            continue
        if m == "fxch" or n == "fxch":
            found = True
            continue
        if m.rstrip("p") not in ("fadd", "fmul") or n.rstrip("p") not in ("fadd", "fmul"):
            return False
        found = True
    return found


STORE = re.compile(r"^(byte|word|dword) ptr \[[^\]]+\], \w+$")
ABSOLUTE_STORE = re.compile(r"^dword ptr \[0x[0-9a-f]+\], (e[a-ds][xip]|e[sd]i|0)$")
RETURN_CONSTANT = re.compile(r"^(xor eax, eax|mov eax, (0x[0-9a-f]+|\d+)|or eax, 0xffffffff|mov al, \w+|xor al, al)$")


def _is_store(instruction):
    return instruction[0] == "mov" and bool(STORE.match(instruction[1]))


def _loop_result_store(spot, target, base, full_t, full_b):
    """I27: a moved single store that retail does right before a `cmp` and we do after that `cmp`."""
    tag, i1, i2, j1, j2 = spot
    if tag == "delete" and i2 - i1 == 1 and _is_store(target[i1]) and i2 < len(target) and target[i2][0] == "cmp":
        return any(text == full_t[i1] and full_t[i2] in full_b[max(0, k - 4):k] for k, text in enumerate(full_b))
    if tag == "insert" and j2 - j1 == 1 and _is_store(base[j1]):
        before = full_b[max(0, j1 - 4):j1]
        return any(text == full_b[j1] and target[k + 1][0] == "cmp" and full_t[k + 1] in before
                   for k, text in enumerate(full_t[:-1]))
    return False


def _window(one, i, j, width):
    return one[max(0, i - width):j + width]


def _run(one, i, j, keep):
    """The spot `one[i:j]` widened to the run of neighbouring instructions that satisfy `keep`."""
    while i > 0 and keep(one[i - 1]):
        i -= 1
    while j < len(one) and keep(one[j]):
        j += 1
    return one[i:j]


def _absolute_store(instruction):
    return instruction[0] == "mov" and bool(ABSOLUTE_STORE.match(instruction[1]))


def _x87(instruction):
    return instruction[0].startswith("f")


def _two_array_clear(left, right):
    """I28: stores of one register to absolute addresses, or `rep stosd`, on one side only."""
    def stores(one):
        return [o for m, o in one if m == "mov" and ABSOLUTE_STORE.match(o)]
    def stosd(one):
        return any("rep stosd" in _text(i) for i in one)
    if stosd(left) != stosd(right):
        return True
    both = left + right
    return (len(both) >= 3 and all(m == "mov" and ABSOLUTE_STORE.match(o) for m, o in both)
            and len({o.rsplit(", ", 1)[1] for _, o in both}) == 1 and stores(left) != stores(right))


def _inline_return(one):
    """Index of a jcc followed by a `return constant` and `ret`, or None."""
    for k in range(len(one) - 2):
        if (one[k][0] in INVERSE and RETURN_CONSTANT.match(_text(one[k + 1]))
                and one[k + 2][0] == "ret"):
            return k
    return None


def _guard_split(left, right):
    """I29: one side returns a constant inline after a jcc; the other has the inverted jcc."""
    for one, other in ((left, right), (right, left)):
        k = _inline_return(one)
        if k is not None and _inline_return(other) is None and \
                any(m == INVERSE[one[k][0]] for m, _ in other):
            return True
    return False


def _switch_shape(one):
    """Decrement-chain steps and jump-table jumps of a switch."""
    steps = sum(1 for (m, o), (n, _) in zip(one, one[1:])
                if (m == "sub" and re.fullmatch(r"\w+, (0x[0-9a-f]+|\d+)", o) or m == "dec") and n in INVERSE)
    tables = sum(1 for m, o in one if m == "jmp" and re.search(r"\*4 \+ 0x[0-9a-f]+\]", o))
    return steps, tables


def _switch_chain(left, right):
    """I30: a switch lowering on one side, compares on the other."""
    sl, sr = _switch_shape(left), _switch_shape(right)
    if sl == sr:
        return False
    other = right if sum(sl) > sum(sr) else left
    return any(m in ("cmp", "test") for m, _ in other) or sum(sl) and sum(sr)


def _x87_reordered(left, right):
    """I31: the same x87 memory operands in another order (three or more x87 instructions)."""
    if len(left) < 3 or len(right) < 3 or [_text(i) for i in left] == [_text(i) for i in right]:
        return False
    if not all(m.startswith("f") for m, _ in left + right):
        return False
    memory = [collections.Counter(o for _, o in one if "ptr" in o) for one in (left, right)]
    return bool(memory[0]) and memory[0] == memory[1] and \
        [o for _, o in left if "ptr" in o] != [o for _, o in right if "ptr" in o]


def spot_tags(target, base):
    """[(spot, tags)] for two [(mnemonic, operands)] lists; tags is a sorted list."""
    found = whyline.spots(target, base, registers=True)
    full_t = diffclass.normalize(target, True, True)
    full_b = diffclass.normalize(base, True, True)
    deleted = collections.Counter()
    inserted = collections.Counter()
    for tag, i1, i2, j1, j2 in found:
        if tag in ("delete", "replace"):
            deleted.update(full_t[i1:i2])
        if tag in ("insert", "replace"):
            inserted.update(full_b[j1:j2])
    result = []
    for spot in found:
        tag, i1, i2, j1, j2 = spot
        left, right = target[i1:i2], base[j1:j2]
        text_l, text_r = [_text(i) for i in left], [_text(i) for i in right]
        tags = set()
        if all(FILLER.match(x) for x in text_l + text_r):
            continue
        if tag == "regstack":
            regs = diffclass.normalize(left, True, False) == diffclass.normalize(right, True, False)
            stack = diffclass.normalize(left, False, True) == diffclass.normalize(right, False, True)
            frame = any(m in ("sub", "add") and FRAME.match(o) for m, o in left + right)
            if _sib_swapped(left, right):
                tags.add("U1")
            elif _sources_swapped(left, right):
                tags.add("U9")
            elif frame:
                tags.add("I8")
            elif regs:
                tags.add("U3")
            elif stack:
                tags.add("U7")
            else:
                tags.update(("U3", "U7"))
            result.append((spot, sorted(tags)))
            continue
        if _cmp_swapped(left, right):
            tags.add("I3")
        if sum(m == "ret" for m, _ in right) != sum(m == "ret" for m, _ in left):
            tags.add("I17")
        if _off_by_one_compare(left, right) or _jump_condition(left, right) and not _inverted_branch(left, right):
            tags.add("I23")
        if _float_compare(left, right):
            tags.add("I24")
        if _cached_compare(left, right):
            tags.add("I5")
        if _branchless(left) != _branchless(right):
            tags.add("I20")
        if any(x.startswith("fadd st(0)") for x in text_l) != any(x.startswith("fadd st(0)") for x in text_r):
            tags.add("I10")
        if (any(re.match(r"add word ptr .*, -1$", x) for x in text_l)
                and any(re.match(r"add word ptr .*, 0xffff$", x) for x in text_r)):
            tags.add("I11")
        fabs = re.compile(r"and dword ptr \[.*\], 0x7fffffff")
        if any(fabs.match(x) for x in text_r) and not any(fabs.match(x) for x in text_l):
            tags.add("I16")
        if any("rep movsd" in x for x in text_l) and not any("rep movsd" in x for x in text_r):
            tags.add("I18")
        if (any(re.match(r"or (\w+), \1$", x) for x in text_l)
                and any(re.match(r"or \w+, 0xffffffff$", x) for x in text_r)):
            tags.add("U8")
        if _inverted_branch(left, right):
            tags.add("I22")
        if _float_order(left, right):
            tags.add("I25")
        elif _commutative_swapped(left, right) or _sources_swapped(left, right):
            tags.add("U9")
        if (len(left) == len(right) and [m for m, _ in left] == [m for m, _ in right]
                and [X87.sub("st", o) for _, o in left] == [X87.sub("st", o) for _, o in right]):
            tags.add("U16")
        if _bitfield(left, right) or _width(left, right):
            tags.add("I26")
        if _loop_result_store(spot, target, base, full_t, full_b):
            tags.add("I27")
        wide_l, wide_r = _window(target, i1, i2, 3), _window(base, j1, j2, 3)
        if _two_array_clear(_run(target, i1, i2, _absolute_store), _run(base, j1, j2, _absolute_store)):
            tags.add("I28")
        if _guard_split(wide_l, wide_r):
            tags.add("I29")
        if any(m in ("sub", "dec", "cmp", "test", "jmp") for m, _ in left + right) and _switch_chain(wide_l, wide_r):
            tags.add("I30")
        if _x87_reordered(_run(target, i1, i2, _x87), _run(base, j1, j2, _x87)):
            tags.add("I31")
        if _known_register(left, right):
            tags.add("U8")
        if _spill(left, right):
            tags.add("U3")
        if tag == "delete" and not (collections.Counter(full_t[i1:i2]) - inserted):
            tags.add("I4")
        if tag == "insert" and not (collections.Counter(full_b[j1:j2]) - deleted):
            tags.add("I4")
        if not tags and _constant_only(left, right):
            tags.add("C")
        result.append((spot, sorted(tags) or [UNKNOWN]))
    return result


def _order(tag):
    if tag == UNKNOWN:
        return (2, 0)
    if tag == "C":
        return (0, -1)
    return (0 if tag[0] == "I" else 1, int(tag[1:]))


BUILTIN = {"C": ("a constant, address or callee differs",
                 "Same instructions; only a constant, address or callee differs (a port bug, or a constant that looks "
                 "like an address to the masking)."),
           UNKNOWN: ("nothing recognised", "No signature of notes/idioms.md matches this spot.")}


def entries():
    """{tag: (title, text)} from the card: `**I<n>: title.** ...` paragraphs and `- U<n> ...` bullets."""
    found, tag, lines = {}, None, []

    def close():
        if tag:
            text = "\n".join(lines).strip()
            title = re.match(r"\*\*I\d+: (.*?)\*\*", text)
            title = title.group(1).rstrip(".") if title else re.split(r"[:;]| \(|\. ", re.sub(r"^- U\d+ ", "", " ".join(lines)))[0]
            found[tag] = (title, text)
    for line in CARD.read_text().splitlines():
        start = re.match(r"\*\*(I\d+):|- (U\d+) ", line)
        if start or line.startswith("## "):
            close()
            tag, lines = start and (start.group(1) or start.group(2)), []
        if tag:
            lines.append(line)
    close()
    return found


def tag_text(tag):
    """(title, entry text) of a tag."""
    return BUILTIN.get(tag) or entries().get(tag, ("not in the card", ""))


def signatures(target, base):
    """Sorted idiom tags of two differing functions, each a [(mnemonic, operands)] list."""
    return sorted({tag for _, spot in spot_tags(target, base) for tag in spot}, key=_order)


TIERS = ("I", "mixed", "unexplained", "U")


def tier(tags):
    """Queue tier of a tag list: I (all I), mixed, unexplained (no I, some ?) or U (all U)."""
    kinds = {"I" if t == "C" else t[0] for t in tags}
    if not tags:
        return "U"
    if kinds == {"I"}:
        return "I"
    if "I" in kinds:
        return "mixed"
    if UNKNOWN in kinds:
        return "unexplained"
    return "U"


def compared(function):
    """The Comparison of `function` in the normal build. LookupError when there is none."""
    obj = project.game.object(function)
    if obj is None:
        raise LookupError("no object: build it first")
    return project.game.compare(function, obj)


def scan(selector):
    """[(tag, title, entry text)] of one function, the first spot's tags first; [] when exact."""
    both = compared(project.one_function(selector))
    tags = [] if both.exact else [t for _, spot in spot_tags(diffclass.plain(both.target), diffclass.plain(both.base))
                                  for t in spot]
    return [(t, *tag_text(t)) for t in dict.fromkeys(tags)]


def explain(function):
    both = compared(function)
    tagged = [] if both.exact else spot_tags(diffclass.plain(both.target), diffclass.plain(both.base))
    found = sorted({t for _, spot in tagged for t in spot}, key=_order)
    print(f"{function.name}: " + ("exact" if both.exact else f"{len(tagged)} spots; idioms {' '.join(found) or 'none'}"))
    for (tag, i1, i2, j1, j2), tags in tagged:
        left, right = ("; ".join(i.text for i in side) for side in (both.target[i1:i2], both.base[j1:j2]))
        print(f"  {' '.join(tags):8} {tag:8} original[{i1}] {left[:70]}\n{'':20}ours[{j1}]     {right[:70]}")
    for tag in found:
        print(f"{tag}: {tag_text(tag)[0]}")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if any(a.startswith("-") for a in argv):
        sys.exit(__doc__)
    found = project.game.functions(argv)
    if argv and not found:
        sys.exit("no function matches " + " ".join(argv))
    if project.game.compiler_name != compilers.DEFAULT:
        print(f"The entries were measured on {compilers.get(compilers.DEFAULT).title}; "
              f"{project.game.built_with.title} may differ.")
    if len(argv) == len(found) == 1:
        try:
            explain(found[0])
        except LookupError as error:
            sys.exit(f"{found[0].name}: {error}")
        return 0
    histogram, tagged_count = collections.Counter(), 0
    for function in found:
        try:
            both = compared(function)
        except LookupError as error:
            print(f"{function.address:08x}  {'not compiled':16} {function.name}: {error}")
            continue
        target, base = diffclass.plain(both.target), diffclass.plain(both.base)
        tags = [] if both.exact else signatures(target, base)
        kind = "exact" if both.exact else diffclass.classify_instructions(target, base)
        histogram.update(tags)
        tagged_count += bool(tags)
        print(f"{function.address:08x}  {kind:16} {' '.join(tags) or '-' if not both.exact else ''}  {function.name}")
    print(f"\n{tagged_count} of {len(found)} functions have at least one tag")
    for tag in sorted(histogram, key=_order):
        print(f"{tag:4} {histogram[tag]:6} functions")
    return 0
