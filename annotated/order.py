"""Which functions VC8 emits out of address order, and what to move in the source so that it does not.

    order FILE...                        the functions out of order, and why each is where it is
    order FILE... --moves                the moves that repair it, and why what is left stays
    order FILE --rounds R1,R2,...        where each function of the waiting rounds may be written
    order FILE --rounds R1 --range LO HI     ... only those at these addresses

The rule (notes/function-order.md): VC8 takes the functions of a unit in written order and emits one at once if everything
of the unit that it calls or takes the address of is out already, inlined calls too. The others wait, and come in rounds
at the end of the unit, each round in written order again. Templates and compiler-made members are born at the end.

FILE is a source file that is compiled; a file that another one includes stands for that one. What a function calls is
read from the source with libclang and from the relocations of the object. A move is one function put before or behind
another: the search applies the single move that helps, for as long as one does, and finds few moves, not provably the
fewest. Nothing in src/ is changed. A function in a header is not moved.

R1, R2, ... are the addresses in the original where the waiting rounds start: where functions of ours begin again behind
a run of templates and compiler-made ones.
"""
import argparse
import bisect
from pathlib import Path
from typing import NamedTuple

import match
import reloccheck

# symbols of the object that are parts of a function, or made for a variable
NOT_FUNCTIONS = ("__unwind", "__ehhandler", "??__", "__catch")


class Unit(NamedTuple):
    """The functions of one compiled file, by mangled name."""
    emitted: list    # in the order of the object
    written: list    # those the source defines, in written order
    late: list       # templates and compiler-made ones, in the order of the object
    calls: dict      # {name: {callee: None}}: what of the unit it calls or takes the address of, itself left out
    addresses: dict  # {name: address in the original} of the annotated ones
    places: dict     # {name: (Path of the file that defines it, line)} of the written ones
    names: dict      # {mangled: demangled}


class Plan(NamedTuple):
    before: int  # functions the rule puts out of address order, as the source is
    after: int   # ... and with the moves made
    order: list  # the written order with the moves made
    moves: dict  # {name: (the function it goes next to, True if behind it)}
    left: list   # the functions still out of order


# --- reading the source and the object ---

def definitions(source):
    """([name] in written order, {name: {referenced function: None}}, {name: (file, line)}) of what libclang finds
    defined in the unit, headers included. Templates are left out: they are born at the end of the unit."""
    from source import declscan  # noqa: PLC0415 (it needs a project at import)
    ci = declscan.cindex()
    kind = ci.CursorKind
    functions = (kind.FUNCTION_DECL, kind.CXX_METHOD, kind.CONSTRUCTOR, kind.DESTRUCTOR, kind.CONVERSION_FUNCTION)
    uses = (kind.DECL_REF_EXPR, kind.MEMBER_REF_EXPR, kind.CALL_EXPR, kind.CXX_NEW_EXPR, kind.CXX_DELETE_EXPR)
    holders = (kind.LINKAGE_SPEC, kind.UNEXPOSED_DECL, kind.NAMESPACE, kind.CLASS_DECL, kind.STRUCT_DECL,
               kind.UNION_DECL, kind.VAR_DECL, kind.TYPEDEF_DECL, kind.FIELD_DECL)
    project = declscan.GAME
    unit = declscan.parse(source, declscan.unit_flags(source, project.analysis_flags()))
    written, calls, places = {}, {}, {}

    def referenced(function, found):
        for node in function.walk_preorder():
            if node.kind in uses:
                target = node.referenced
                if target is not None and target.kind in functions and target.mangled_name:
                    found[target.mangled_name] = None
            elif node.kind == kind.VAR_DECL:  # a local object calls its destructor without naming it
                of = node.type.get_canonical()
                while of.kind == ci.TypeKind.CONSTANTARRAY:
                    of = of.element_type.get_canonical()
                if of.kind == ci.TypeKind.RECORD:
                    for member in of.get_declaration().get_children():
                        if member.kind == kind.DESTRUCTOR and member.mangled_name:
                            found[member.mangled_name] = None

    def visit(cursor):
        for child in cursor.get_children():
            if child.kind in holders:
                visit(child)
            elif child.kind in functions and child.is_definition() and (name := child.mangled_name):
                written[name] = None
                places[name] = Path(str(child.location.file)), child.location.line
                referenced(child, calls.setdefault(name, {}))

    visit(unit.cursor)
    return list(written), calls, places


def object_functions(symbols):
    """The names of the functions among an object's symbols, in the order of their code."""
    found = sorted((s.section_idx, s.value, s.name) for s in symbols
                   if s.type == 32 and s.section_idx > 0 and not s.name.startswith(NOT_FUNCTIONS))
    return [name for _, _, name in found]


def relocated(obj):
    """{function: [symbols its code refers to]}: the calls that the object shows and the source may not."""
    first = {}
    for symbol in obj.symbols:
        if symbol.type == 32 and symbol.section_idx > 0:
            first.setdefault(symbol.section_idx, symbol.name)
    return {name: [r.symbol.name for r in obj.sections[index - 1].relocations] for index, name in first.items()}


def read_unit(source):
    """The Unit of a compiled source file, None if none of its functions is annotated."""
    built = reloccheck.TU(source, match.compile_tu(source))
    addresses = {symbol: address for address, _, symbol in built.mangled()}
    if not addresses:
        return None
    emitted = object_functions(built.obj.symbols)
    defined, referenced, places = definitions(source)
    present = set(emitted)
    written = [name for name in defined if name in present]
    in_source = set(written)
    seen = relocated(built.obj)
    calls = {name: dict.fromkeys(c for c in (*referenced.get(name, ()), *seen.get(name, ()))
                                 if c in present and c != name)
             for name in emitted}
    return Unit(emitted, written, [name for name in emitted if name not in in_source], calls, addresses, places,
                built.dem)


# --- the rule ---

def simulate(written, late, calls):
    """The order VC8 emits the functions in: `written` in written order, then `late`, born at the end of the unit."""
    done, seen, out, waiting = set(), set(), [], []

    def reaches(start, goal):
        stack, visited = [start], set()
        while stack:
            name = stack.pop()
            if name == goal:
                return True
            if name not in visited and name not in done:
                visited.add(name)
                stack += calls[name]
        return False

    def ready(function):
        """Everything it calls is out, or waits for nothing but a circle through this function."""
        missing = [c for c in calls[function] if c not in done]
        stack, checked = list(missing), set()
        while stack:
            name = stack.pop()
            if name in checked or name == function:
                continue
            if name not in seen:
                return False
            checked.add(name)
            further = [c for c in calls[name] if c not in done]
            if not further:
                return False
            stack += further
        return all(reaches(name, function) for name in missing)

    def emit(function):
        done.add(function)
        out.append(function)

    for function in (*written, *late):
        seen.add(function)
        if ready(function):
            emit(function)
        else:
            waiting.append(function)
    while waiting:
        rest = []
        for function in waiting:
            if ready(function):
                emit(function)
            else:
                rest.append(function)
        if len(rest) == len(waiting):
            return out + rest
        waiting = rest
    return out


def longest_ascending(values):
    """The indexes of a longest strictly ascending subsequence."""
    ends, at, previous = [], [], []
    for index, value in enumerate(values):
        length = bisect.bisect_left(ends, value)
        previous.append(at[length - 1] if length else -1)
        if length == len(ends):
            ends.append(value)
            at.append(index)
        else:
            ends[length], at[length] = value, index
    kept, index = set(), at[-1] if at else -1
    while index >= 0:
        kept.add(index)
        index = previous[index]
    return kept


def out_of_order(order, addresses):
    """The annotated functions of `order` that are not in the longest run of ascending addresses."""
    names = [name for name in order if name in addresses]
    kept = longest_ascending([addresses[name] for name in names])
    return [name for index, name in enumerate(names) if index not in kept]


def plan(unit):
    """The moves in the written order that bring the most functions into address order, one at a time."""
    order, moves = list(unit.written), {}
    written = set(order)
    movable = {name for name in written if unit.places[name][0].suffix in (".c", ".cpp")}
    ascending = sorted(unit.addresses, key=unit.addresses.get)
    position = {name: index for index, name in enumerate(ascending)}

    def wrong(tried):
        return out_of_order(simulate(tried, unit.late, unit.calls), unit.addresses)

    left = wrong(order)
    before = score = len(left)
    better = True
    while better and score:
        better = False
        left = wrong(order)
        candidates = []
        for name in left:
            candidates.append(name)
            candidates += [c for c in unit.calls[name] if c not in candidates]
        for name in candidates:
            if name not in movable:
                continue
            # next to its neighbours in the original, to what it calls, or before a misplaced caller
            near = []
            if (index := position.get(name)) is not None:
                lower = [n for n in reversed(ascending[max(0, index - 5):index]) if n in written]
                higher = [n for n in ascending[index + 1:index + 6] if n in written]
                near = [(n, True) for n in lower[:2]] + [(n, False) for n in higher[:2]]
            near += [(c, False) for c in unit.calls[name] if c in written]
            near += [(c, False) for c in left if name in unit.calls[c] and c in written]
            rest = [n for n in order if n != name]
            best = None
            for anchor, behind in near:
                if anchor == name or anchor not in movable:
                    continue
                cut = rest.index(anchor) + behind
                tried = [*rest[:cut], name, *rest[cut:]]
                found = len(wrong(tried))
                if found < score and (best is None or found < best[0]):
                    best = found, tried, anchor, behind
            if best:
                score, order, anchor, behind = best
                moves[name] = anchor, behind
                better = True
    return Plan(before, score, order, moves, wrong(order))


# --- reports ---

def short(unit, name):
    text = unit.names.get(name, name)
    for word in ("public: ", "private: ", "protected: ", "__thiscall ", "__cdecl ", "struct ", "class "):
        text = text.replace(word, "")
    return text[:80]


def label(unit, name):
    address = unit.addresses.get(name)
    return ("" if address is None else f"{address:x} ") + short(unit, name)


def reason(unit, name):
    """Why no order of the source puts this function at its address, as far as its calls tell."""
    if name in unit.late:
        return "template or compiler-made"
    address = unit.addresses[name]
    later = [c for c in unit.calls[name] if unit.addresses.get(c, 0) > address and name not in unit.calls[c]]
    if later:
        return "calls what comes after it: " + "; ".join(label(unit, c) for c in later[:3])
    if not unit.calls[name]:
        return "calls nothing of this unit: an inlined call is missing in ours, or it is a member or a template"
    return "calls " + "; ".join(label(unit, c) for c in list(unit.calls[name])[:4])


def move_lines(unit, found):
    at = {name: index for index, name in enumerate(found.order)}
    return [f"  move {label(unit, name)} | {'behind' if behind else 'before'} {label(unit, anchor)}"
            for name, (anchor, behind) in sorted(found.moves.items(), key=lambda item: at[item[0]])]


def round_report(unit, starts, low=0, high=0xffffffff):
    """One line for every function of ours that the original has in a waiting round: before which function it was
    written, or why it cannot be in that round."""
    def round_of(name):
        return bisect.bisect_right(starts, unit.addresses[name])

    lines, shown, skipped = [], 0, 0
    late = set(unit.late)
    for name in sorted(unit.addresses, key=unit.addresses.get):
        if name in late:
            skipped += 1
            continue
        address, turn = unit.addresses[name], round_of(name)
        callees = [c for c in unit.calls[name] if name not in unit.calls[c]]
        placed = [c for c in callees if c in unit.addresses]

        def listed(chosen):
            return " ".join(f"{unit.addresses[c]:x}{'t' if c in late else ''}" for c in chosen[:6])

        after = [c for c in placed if (round_of(c), unit.addresses[c]) > (turn, address)]
        previous = [c for c in placed if round_of(c) == turn - 1]
        unplaced = [short(unit, c)[:30] for c in callees if c not in unit.addresses]
        if after:
            verdict = f"PROBLEM: calls {listed(after)}, which the original has later"
        elif turn == 0:
            verdict = ""
        elif templates := [c for c in previous if c in late]:
            verdict = f"ok anywhere: waits for template {listed(templates)}"
        elif previous:
            verdict = "write BEFORE " + " or ".join(f"{unit.addresses[c]:x}" for c in previous)
        elif unplaced and turn == 1:
            verdict = "maybe waits for a helper without address: " + ", ".join(unplaced[:3])
        else:
            verdict = (f"PROBLEM: calls nothing of round {turn - 1} ({listed(placed) or 'no calls'}): "
                       "template, or an inlined call is missing in ours")
        if low <= address < high and (verdict or skipped):
            if skipped:
                lines.append(f"        ... {skipped} templates/compiler-made")
            if turn != shown:
                lines.append(f"---- round {turn}")
            if verdict:
                file, line = unit.places.get(name, (Path(), ""))
                lines.append(f"{address:x} {f'{file.name}:{line}':<24} {short(unit, name)[:62]:<62} {verdict}")
            shown = turn
        skipped = 0
    return lines


def report(source, unit):
    """The functions the object has out of address order, each with why."""
    wrong = out_of_order(unit.emitted, unit.addresses)
    return [f"{source}: {len(wrong)} of {len(unit.addresses)} functions out of address order",
            *(f"  out {label(unit, name)} | {reason(unit, name)}" for name in wrong)]


def moves_report(source, unit, found):
    """The moves, and what stays out of order with them. The counts are the rule's, not the object's."""
    return [f"{source}: out of order {found.before} -> {found.after} with {len(found.moves)} moves",
            *move_lines(unit, found),
            *(f"  left {label(unit, name)} | {reason(unit, name)}" for name in found.left)]


def main(argv):
    parser = argparse.ArgumentParser(prog="order", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="+", metavar="FILE")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--moves", action="store_true", help="search for the moves that repair the order, and print them")
    mode.add_argument("--rounds", type=lambda text: [int(a, 16) for a in text.split(",")])
    parser.add_argument("--range", nargs=2, type=lambda text: int(text, 16), metavar=("LO", "HI"))
    args = parser.parse_args(argv)
    if args.range and not args.rounds:
        parser.error("--range goes with --rounds")

    totals = [0, 0, 0]
    sources = dict.fromkeys(match.unit(Path(name).resolve()) for name in args.files)
    for source in sources:
        shown = source.relative_to(match.ROOT).as_posix()
        unit = read_unit(source)
        if unit is None:
            print(f"{shown}: no annotated function")
        elif args.rounds:
            print("\n".join([f"{shown}:", *round_report(unit, args.rounds, *(args.range or ()))]))
        elif args.moves:
            found = plan(unit)
            print("\n".join(moves_report(shown, unit, found)))
            totals = [a + b for a, b in zip(totals, (found.before, found.after, len(found.moves)))]
        else:
            print("\n".join(report(shown, unit)))
    if len(sources) > 1 and args.moves:
        print(f"total: {totals[0]} -> {totals[1]} with {totals[2]} moves")
    return 0
