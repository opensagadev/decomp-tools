"""The virtual function tables of a class, or those that hold a function.

    tools/decomp-tools/decomp.py vtable GizmoBlowup        the tables of a class that the original has type information for
    tools/decomp-tools/decomp.py vtable 0x005d0ab0         every table with this function in it

Each table with its slots: the offset a virtual call uses, the function's address and our name for it. Jumps that an
incremental link puts between are followed. Without type information two tables that touch are shown as one.
"""
import struct
import sys

from vc8 import project

WORD = struct.Struct("<I")


class Program:
    def __init__(self, sections, text):
        """sections: [(address, bytes)] with the code among them; text: its (start, end)."""
        self.sections, self.text = sections, text
        self.code = next(data for start, data in sections if start == text[0])

    def words(self, value):
        """The addresses of every aligned `value` outside the code."""
        for start, data in self.sections:
            at = -1 if start == self.text[0] else data.find(WORD.pack(value))
            while at != -1:
                if at % 4 == 0:
                    yield start + at
                at = data.find(WORD.pack(value), at + 1)

    def word(self, address):
        return next((WORD.unpack_from(data, address - start)[0] for start, data in self.sections
                     if 0 <= address - start <= len(data) - 4), None)

    def function(self, address):
        """Where the code at `address` starts, behind a jump of the incremental link; None outside the code."""
        if address is None or not self.text[0] <= address < self.text[1]:
            return None
        at = address - self.text[0]
        if self.code[at:at + 1] == b"\xe9" and at + 5 <= len(self.code):
            to = address + 5 + struct.unpack_from("<i", self.code, at + 1)[0]
            return to if self.text[0] <= to < self.text[1] else address
        return address

    def jumps(self, address):
        """The jumps to `address` in the code."""
        at = self.code.find(b"\xe9")
        while at != -1:
            if self.function(self.text[0] + at) == address and self.text[0] + at != address:
                yield self.text[0] + at
            at = self.code.find(b"\xe9", at + 1)

    def slots(self, table):
        out = []
        while (to := self.function(self.word(table + 4 * len(out)))) is not None:
            out.append(to)
        return out

    def of_class(self, name):
        """The tables of a class: its type descriptor, the locators that name it, and the word behind each pointer to one."""
        text = f"{name}@@\0".encode()
        for start, data in self.sections:
            for kind in (b".?AV", b".?AU"):
                at = data.find(kind + text)
                while at != -1:
                    for named in self.words(start + at - 8):
                        if self.word(named - 12) == 0:  # a complete object locator, whose signature is 0
                            yield from (pointer + 4 for pointer in self.words(named - 12))
                    at = data.find(kind + text, at + 1)

    def holding(self, address):
        found = set()
        for entry in (address, *self.jumps(address)):
            for at in self.words(entry):
                while self.function(self.word(at - 4)) is not None:
                    at -= 4
                found.add(at)
        return sorted(found)


def main(argv):
    if not argv or argv[0].startswith("-"):
        sys.exit(__doc__)
    pe = project.game.program()
    program = Program([(pe.image_base + s["virtual_address"], pe.data[s["raw_offset"]:s["raw_offset"] + s["raw_size"]])
                       for s in pe.sections], project.game.text_range())
    names = project.game.known()[1]
    missing = 0
    for asked in argv:
        tables = program.holding(int(asked, 16)) if asked.lower().startswith("0x") else list(program.of_class(asked))
        if not tables:
            print(f"{asked}: no table")
            missing = 1
        for table in tables:
            slots = program.slots(table)
            print(f"{asked}: table {table:#010x}, {len(slots)} slots")
            for n, to in enumerate(slots):
                print(f"  +{4 * n:#05x}  {to:#010x}  {names.get(to, '')}".rstrip())
    return missing
