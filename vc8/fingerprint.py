"""Structural differences of a function: the facts register allocation and instruction order cannot change.

    fingerprint 0xADDRESS|NAME ...           each function's differences
    fingerprint                              every function that does not match yet, then a table by group

A match score can fall when one of several defects is fixed, because registers shift. These facts do not, so
they say better what is still wrong:

  calls     direct calls and tail jumps that leave the function, imports, and indirect calls by form
            ("[reg+0x10]", "reg")
  branches  number of conditional branches, number of returns
  fields    accesses through a non-stack base register as (offset, size, read or write); `lea` is counted apart
  globals   accesses to globals as (name, size, read or write)
  frame     the `sub esp, N` of the prologue and the callee-saved registers pushed before they are written

Instruction and x87 instruction counts are shown as information only. Reads and writes come from capstone's
operand access; for x87 stores it says "read", so FPU_STORES names them. Code after the first jump or index
table inside the function is not decoded.

Each function falls in the first group whose rule applies:

  A  calls differ, or the number of conditional branches or returns
  B  same calls and branches, but a field or global access count differs
  C  none of those, but the frame size, the saved registers or the mnemonics differ
  D  the same instructions: only their order or registers differ

The distance adds the calls and accesses one side has more often than the other, |branch delta| + |return delta|,
1 when the frame size differs and the saved registers only one side pushes. It is 0 in group D.
"""
import collections
import re
import sys

from capstone import CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_EBP, X86_REG_ESP

from . import project, whyline
from .diffclass import DISASSEMBLER

GROUPS = "ABCD"
HINTS = 8
SIZES = {1: "byte", 2: "word", 4: "dword", 6: "fword", 8: "qword", 10: "tword", 16: "xmmword"}
FPU_STORES = {"fst", "fstp", "fist", "fistp", "fisttp", "fbstp", "fnstcw", "fstcw", "fnstsw", "fstsw",
              "fnstenv", "fstenv", "fnsave", "fsave"}
SAVED = ("ebx", "esi", "edi", "ebp")
PARTS = {"ebx": "ebx", "bx": "ebx", "bl": "ebx", "bh": "ebx", "esi": "esi", "si": "esi", "edi": "edi",
         "di": "edi", "ebp": "ebp", "bp": "ebp"}


def _form(mem, is_global):
    form = "reg" if mem.base else ""
    if mem.index:
        form += ("+" if form else "") + f"reg*{mem.scale}"
    if is_global:
        form += "+global"
    elif mem.disp:
        form += f"{'+' if mem.disp >= 0 else ''}{hex(mem.disp)}"
    return f"[{form}]"


def features(code, va, refer):
    """Structural facts of one body at `va`. `refer(instruction, at, value, size)`
    is the identity named by the 4-byte field at offset `at` of an instruction,
    None for a plain number, ("local", address) inside the function."""
    instructions = list(DISASSEMBLER.disasm(bytes(code), va))

    def operand(i, op):
        return refer(i, i.disp_offset, op.mem.disp & 0xffffffff, op.size) if i.disp_size == 4 else None

    def local(identity):
        return isinstance(identity, tuple) and identity[0] == "local"

    # jump and index tables follow the code: decode nothing from the first one on
    tables = [found[1] for i in instructions for op in i.operands
              if op.type == X86_OP_MEM and local(found := operand(i, op))]
    end = min(tables, default=va + len(code))
    calls, fields, globals_ = collections.Counter(), collections.Counter(), collections.Counter()
    facts = {"calls": calls, "branches": 0, "returns": 0, "fields": fields, "globals": globals_,
             "frame": 0, "saved": [], "instructions": 0, "x87": 0, "mix": collections.Counter()}
    frame_pointer, prologue, written = False, True, set()
    for i in instructions:
        if i.address + i.size > end:
            break
        mnemonic, operands = i.mnemonic, i.operands
        facts["instructions"] += 1
        facts["mix"][mnemonic] += 1
        if mnemonic in ("call", "jmp") and len(operands) == 1:
            prologue = False
            op = operands[0]
            if op.type == X86_OP_IMM:
                target = refer(i, i.imm_offset, op.imm & 0xffffffff, 0)
                if local(target):
                    target = target[1] if mnemonic == "call" else None
                if target is not None:
                    calls[target] += 1
                continue
            target = None
            if op.type == X86_OP_MEM and i.disp_size == 4:
                target = refer(i, i.disp_offset, op.mem.disp & 0xffffffff, 0)
            if op.type == X86_OP_MEM and not op.mem.base and not op.mem.index:
                if target is not None:
                    imported = isinstance(target, tuple) and target[0] == "import"
                    calls[target if imported else ("through", target)] += 1
            elif op.type == X86_OP_MEM and not op.mem.base:
                pass  # switch through a jump table
            else:
                form = "reg" if op.type == X86_OP_REG else _form(op.mem, target is not None)
                calls[("indirect", form if mnemonic == "call" else "jmp " + form)] += 1
            continue
        if mnemonic.startswith(("j", "loop")):
            prologue = False
            facts["branches"] += 1
            continue
        if mnemonic.startswith("ret"):
            facts["returns"] += 1
            continue
        if mnemonic.startswith("f"):
            facts["x87"] += 1
        if prologue:
            if (mnemonic == "push" and operands[0].type == X86_OP_REG
                    and PARTS.get(i.reg_name(operands[0].reg)) in SAVED
                    and PARTS[i.reg_name(operands[0].reg)] not in written):
                facts["saved"].append(PARTS[i.reg_name(operands[0].reg)])
            elif (mnemonic == "sub" and operands[0].type == X86_OP_REG and operands[0].reg == X86_REG_ESP
                    and operands[1].type == X86_OP_IMM and not facts["frame"]):
                facts["frame"] = operands[1].imm
            if mnemonic == "mov" and [op.reg for op in operands] == [X86_REG_EBP, X86_REG_ESP]:
                frame_pointer = True
            written.update(PARTS[i.reg_name(r)] for r in i.regs_access()[1] if i.reg_name(r) in PARTS)
        for op in operands:
            if op.type != X86_OP_MEM or i.reg_name(op.mem.segment) in ("fs", "gs"):
                continue
            mem = op.mem
            if mem.base == X86_REG_ESP or (mem.base == X86_REG_EBP and frame_pointer):
                continue
            target = operand(i, op)
            if local(target):
                continue
            if mnemonic == "lea":
                if mem.base and target is None:
                    fields[("lea", mem.disp)] += 1
                continue
            access = "write" if op.access & CS_AC_WRITE or mnemonic in FPU_STORES else "read"
            if target is None and mem.base:
                fields[(mem.disp, op.size, access)] += 1
            else:
                key = mem.disp & 0xffffffff if target is None else target
                globals_[(key, op.size, access, bool(mem.base or mem.index))] += 1
    return facts


def unpaired(original, ours, identity, shape, show):
    """(original - ours, ours - original), after pairing what of ours has no address
    with the original's leftovers of the same shape, those of its name first."""
    only, extra = original - ours, ours - original
    for key in extra:
        target = identity(key)
        if not (isinstance(target, tuple) and target[0] == "?"):
            continue

        def rank(other):
            theirs = show(identity(other)).split(" (0x")[0]
            return not re.search(rf"(?<!\w){re.escape(theirs)}(?!\w)", target[1]), repr(other)

        for other in sorted(only, key=rank):
            if shape(other) == shape(key):
                n = min(extra[key], only[other])
                extra[key] -= n
                only[other] -= n
    return +only, +extra


def _call_target(key):
    return key[1] if isinstance(key, tuple) and key[0] == "through" else key


def compare(original, ours, show):
    """(group, distance, difference lines) of two features()."""
    lines, distance = [], 0
    calls = unpaired(original["calls"], ours["calls"], _call_target,
                     lambda k: isinstance(k, tuple) and k[0] == "through", show)
    for side, counter in zip(("original", "ours"), calls):
        for key, count in sorted(counter.items(), key=lambda item: (-item[1], show(item[0]))):
            lines.append(f"only {side} calls {show(key)}" + (f" x{count}" if count > 1 else ""))
            distance += count
    for key, label in (("branches", "conditional branches"), ("returns", "returns")):
        if original[key] != ours[key]:
            lines.append(f"{label}: original {original[key]}, ours {ours[key]}")
            distance += abs(original[key] - ours[key])
    group = "A" if lines else None

    accesses = []
    only, extra = unpaired(original["globals"], ours["globals"],
                           lambda k: k[0], lambda k: k[1:], show)
    for side, counter in (("original", only), ("ours", extra)):
        for (target, size, access, indexed), count in counter.items():
            accesses.append((count, f"only {side} {access}s global {show(target)}{'[]' if indexed else ''} "
                                    f"{SIZES.get(size, size)}"))
    for side, counter in (("original", original["fields"] - ours["fields"]),
                          ("ours", ours["fields"] - original["fields"])):
        for key, count in counter.items():
            offset = key[1] if key[0] == "lea" else key[0]
            offset = f"-0x{-offset:x}" if offset < 0 else f"+0x{offset:x}"
            what = f"takes &field {offset}" if key[0] == "lea" else f"{key[2]}s field {offset} {SIZES.get(key[1], key[1])}"
            accesses.append((count, f"only {side} {what}"))
    for count, text in sorted(accesses, key=lambda row: (-row[0], row[1])):
        lines.append(text + (f" x{count}" if count > 1 else ""))
        distance += count
    group = group or ("B" if accesses else None)

    before = len(lines)
    if original["frame"] != ours["frame"]:
        lines.append(f"frame: original 0x{original['frame']:x}, ours 0x{ours['frame']:x}")
        distance += 1
    saved = collections.Counter(original["saved"]), collections.Counter(ours["saved"])
    for side, counter in (("original", saved[0] - saved[1]), ("ours", saved[1] - saved[0])):
        if counter:
            lines.append(f"only {side} saves {' '.join(sorted(counter.elements()))}")
            distance += sum(counter.values())
    if original["mix"] != ours["mix"]:
        parts = []
        for side, counter in (("original", original["mix"] - ours["mix"]), ("ours", ours["mix"] - original["mix"])):
            if counter:
                top = sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:6]
                parts.append(f"only {side} " + " ".join(f"{m} x{n}" if n > 1 else m for m, n in top)
                             + (" ..." if len(counter) > 6 else ""))
        lines.append("mnemonics: " + "; ".join(parts))
    return group or ("C" if len(lines) > before else "D"), distance, lines


def linked(code, address, image):
    """features() of code that has every address filled in, as in the program: each identity is the address itself.
    image: the range of addresses the program has."""
    def refer(instruction, at, value, size):
        if address <= value < address + len(code):
            return "local", value
        return value if value in image else None
    return features(code, address, refer)


def shower(names):
    """The `show` of compare() for the identities of linked(). names(address) is the name of one."""
    def show(key):
        if isinstance(key, int):
            return names(key)
        kind, value = key
        return f"{kind} {show(value) if kind == 'through' else value}"
    return show


def fields(original, ours, show):
    """What a matching.json row keeps of two features(): "structure" and "hints"."""
    group, distance, lines = compare(original, ours, show)
    return {"structure": {"group": group, "distance": distance}, "hints": lines[:HINTS]}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if any(a.startswith("-") for a in argv):
        sys.exit(__doc__)
    found = project.game.functions(argv)
    if not found:
        sys.exit("no function matches " + " ".join(argv) if argv else "every written function matches")
    counts, sizes, objects = collections.Counter(), collections.Counter(), {}
    for function in found:
        label = f"{function.address:08x}"
        try:
            if function.unit not in objects:
                objects[function.unit] = whyline.compile_listing(function.unit)[0]
            facts = project.game.facts(function, objects[function.unit])
        except (LookupError, SystemExit) as error:
            counts["not compiled"] += 1
            print(f"{label}  -  {function.name}: {error}")
            continue
        if facts.exact:
            counts["exact"] += 1
            print(f"{label}  exact  {function.name}   [{project.shown(function.unit)}]")
            continue
        original, ours = facts.original, facts.ours
        group, distance, lines = compare(original, ours, facts.show)
        counts[group] += 1
        sizes[group] += facts.size
        print(f"{label}  group {group}  distance {distance:3}  {function.name}  (instructions "
              f"{original['instructions']}/{ours['instructions']}, x87 {original['x87']}/{ours['x87']} "
              f"original/ours)   [{project.shown(function.unit)}]")
        if argv:
            for line in lines:
                print(f"  {line}")
    if len(found) > 1:
        print()
        for group in GROUPS:
            print(f"{group} {counts[group]:6} functions {sizes[group]:9} bytes")
        for key in ("exact", "not compiled"):
            if counts[key]:
                print(f"{key} {counts[key]}")
    return 0
