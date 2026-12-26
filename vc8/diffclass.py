"""Classify why a compiled function differs from the original.

    diffclass [0xADDRESS|NAME ...]      one line per function; no name: every function that does not match yet

Both sides are disassembled and compared at increasing levels of
normalisation; the first level at which they agree names the class:

  operands        equal text: only branch displacements or encodings differ
  registers       equal after renaming general registers (register allocation)
  stack           equal after hiding esp/ebp offsets and frame sizes
  registers+stack equal after both
  operand-shape   same mnemonic sequence, operand forms differ
  reordered       the same normalised instructions in another order
  structural      anything else

`hunks` counts the differing spots: the non-equal blocks of a difflib
alignment of the fully normalised instruction lists.
"""
import collections
import difflib
import re
import sys
from typing import NamedTuple

import capstone

from . import project

GENERAL_REGISTER = re.compile(r"\b(e?(?:ax|bx|cx|dx|si|di)|[abcd][lh])\b")
STACK_OFFSET = re.compile(r"\[(esp|ebp) ([+-]) (?:0x[0-9a-f]+|\d+)\]")
BRANCH_TARGET = re.compile(r"0x[0-9a-f]+")
CLASSES = ("operands", "registers", "stack", "registers+stack", "operand-shape", "reordered", "structural")
DISASSEMBLER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
DISASSEMBLER.detail = True


class Instruction(NamedTuple):
    offset: int     # from the start of the function
    mnemonic: str
    operands: str   # what the comparison reads
    text: str       # what the reports print


def disassemble(code, address):
    """[Instruction] of a linear sweep over `code`."""
    return [Instruction(i.address - address, i.mnemonic, i.op_str, f"{i.mnemonic} {i.op_str}".strip())
            for i in DISASSEMBLER.disasm(bytes(code), address)]


def plain(instructions):
    """[(mnemonic, operands)] of an Instruction list."""
    return [(i[1], i[2]) for i in instructions]


def _register_class(name):
    if len(name) == 2 and name[1] in "lh":
        return "R8"
    return "R32" if name.startswith("e") else "R16"


def normalize(instructions, registers=False, stack=False):
    """Text form of each (mnemonic, operands); branch targets are always position-free."""
    result = []
    for mnemonic, operands in instructions:
        if mnemonic.startswith("j"):
            operands = BRANCH_TARGET.sub("T", operands)
        if stack:
            operands = STACK_OFFSET.sub(lambda m: f"[{m.group(1)} S]", operands)
            if mnemonic in ("sub", "add") and operands.startswith("esp,"):
                operands = "esp, F"
        if registers:
            operands = GENERAL_REGISTER.sub(lambda m: _register_class(m.group(1)), operands)
        result.append(f"{mnemonic} {operands}")
    return result


def classify_instructions(target, base):
    if normalize(target) == normalize(base):
        return "operands"
    for name, registers, stack in (("registers", True, False), ("stack", False, True),
                                   ("registers+stack", True, True)):
        if normalize(target, registers, stack) == normalize(base, registers, stack):
            return name
    if [m for m, _ in target] == [m for m, _ in base]:
        return "operand-shape"
    if collections.Counter(normalize(target, True, True)) == collections.Counter(normalize(base, True, True)):
        return "reordered"
    return "structural"


def count_hunks(target, base):
    left, right = normalize(target, True, True), normalize(base, True, True)
    matcher = difflib.SequenceMatcher(None, left, right, autojunk=False)
    return sum(tag != "equal" for tag, *_ in matcher.get_opcodes())


def describe(target, base):
    """{"diff_class", "diff_hunks"} for two Instruction lists."""
    target, base = plain(target), plain(base)
    return {"diff_class": classify_instructions(target, base), "diff_hunks": count_hunks(target, base)}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if any(a.startswith("-") for a in argv):
        sys.exit(__doc__)
    found = project.game.functions(argv)
    if argv and not found:
        sys.exit("no function matches " + " ".join(argv))
    counts, sizes = collections.Counter(), collections.Counter()
    for function in found:
        unit = project.shown(function.unit)
        try:
            obj = project.game.object(function)
            if obj is None:
                raise LookupError("no object: build it first")
            both = project.game.compare(function, obj)
        except LookupError as error:
            counts["not compiled"] += 1
            print(f"{function.address:08x}  {'-':16} {'':9}  {function.name}: {error}   [{unit}]")
            continue
        result = {"diff_class": "exact", "diff_hunks": 0} if both.exact else describe(both.target, both.base)
        counts[result["diff_class"]] += 1
        sizes[result["diff_class"]] += both.size
        print(f"{function.address:08x}  {result['diff_class']:16} {result['diff_hunks']:3} hunks  {function.name}  "
              f"(original {len(both.target)} instructions, ours {len(both.base)})   [{unit}]")
    if len(found) > 1:
        print()
        for name in ("exact", *CLASSES, "not compiled"):
            if counts[name]:
                print(f"{name:16} {counts[name]:6} functions {sizes[name]:9} bytes")
    return 0
