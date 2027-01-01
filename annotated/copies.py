"""Groups of functions with the same code, the ones with the most unwritten bytes first.

    tools/decomp-tools/decomp.py copies [--addresses] [--top N]

The compiler puts a copy of a static function or an inline function of a header into every file that uses it. One source
body writes all of them. What a call or a jump goes to may differ; with --addresses also every global and constant, and
then the copies may be different functions that only look alike.
"""
import argparse
import collections
import re

import match
from vc8 import project

SMALLEST, LARGEST = 8, 400
ADDRESS = re.compile(r"0x[0-9a-f]{6,8}\b")


def shape(code, address, addresses=False):
    """The code without what calls and jumps out of it go to."""
    out = []
    for i in match.MD.disasm(bytes(code), address):
        text = i.op_str
        if (i.mnemonic == "call" or i.mnemonic.startswith("j")) and re.fullmatch(r"0x[0-9a-f]+", text):
            to = int(text, 16) - address
            text = f"+{to:x}" if 0 <= to < len(code) else "out"
        elif addresses:
            text = ADDRESS.sub("address", text)
        out.append((i.mnemonic, text))
    return tuple(out)


def groups(functions, written, addresses=False):
    """[(unwritten bytes, size, [address])] of `functions`, {address: code}, that have copies and are not all written."""
    alike = collections.defaultdict(list)
    for address, code in sorted(functions.items()):
        alike[len(code), shape(code, address, addresses)].append(address)
    found = [(size * sum(a not in written for a in same), size, same) for (size, _), same in alike.items() if len(same) > 1]
    return sorted((row for row in found if row[0]), key=lambda row: (-row[0], row[2]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--addresses", action="store_true", help="let globals and constants differ too")
    parser.add_argument("--top", type=int, default=40, metavar="N", help="how many groups (default 40)")
    args = parser.parse_args(argv)
    written = {address: (name, path.relative_to(match.ROOT)) for path in match.sources() for address, name in match.annotations(path)}
    pe, (start, end), names = match.open_exe(), project.game.text_range(), project.game.known()[1]
    code = {}
    for address, size in match.orig_sizes().items():
        if size and start <= address < end:
            body = pe.get_data(address - pe.OPTIONAL_HEADER.ImageBase, size).rstrip(b"\xcc\x90")
            if SMALLEST <= len(body) <= LARGEST:
                code[address] = body
    rows = groups(code, written, args.addresses)
    for left, size, same in rows[:args.top]:
        todo = [address for address in same if address not in written]
        print(f"{left:6d} bytes unwritten: {len(todo)} of {len(same)} copies of {size} bytes")
        if done := next((written[address] for address in same if address in written), None):
            print(f"        written as {done[0]} in {done[1]}")
        for address in todo[:8]:
            print(f"        {address:#010x}  {names.get(address, '')}".rstrip())
        if len(todo) > 8:
            print(f"        and {len(todo) - 8} more")
    print(f"{len(rows)} groups, {sum(row[0] for row in rows)} bytes unwritten")
