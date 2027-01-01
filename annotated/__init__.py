"""Tools for games whose source marks each function with its address (`// FUNCTION: MODULE 0x...`).

The modules match, reloccheck, manifest, progress and decomp hold what a game sets. They are in commands/ and read the game's
tools/settings.py; a game can have its own file in tools/ in the place of one. matching.py, relocations.py and verifying.py
say what the first three set, and decomp has the game's game.Game. progress counts what is matched and says what is known
about each address. counting.py does the counting, and the tools here read from it:

    ROOT, FUNCS, EXE            the checkout, Ghidra's list of the game's functions, and the original. FUNCS need not exist
                                in a game with SYMBOL_FILE whose every function is written
    SYMBOL_FILE                 may be missing: the committed symbol file (symbols.py) of a game that has no address
                                comments in its source
    SYMBOLS_BY_HAND             may be missing: True if `symbols` must not write SYMBOL_FILE, because it has more than src/ tells
    BESIDE_BADGES               may be missing: Markdown that README.md has behind the badges of the numbers
    MODULE                      the name in `// FUNCTION: MODULE 0x...`
    GAME                        the address ranges of the game's own code
    THUNKS                      the range of the incremental-link jmp thunks
    DATA_LO                     where the data starts: past the end of .text
    BUILT_AT                    the folder the original was built in, as its __FILE__ strings start
    SYMBOLS                     the folder of confirmed.txt, rejected.txt, skip.txt, link.tsv and data.tsv
    LINKMAP                     where `linkmap`'s table is kept
    NOTES                       the folder with a note per function, named ADDRESS.md
    COMPILER_NOTES              the folder with what the game's repository knows about the compiler, as people read it
    UNPROVEN                    what a source file's name ends with while nothing proves the name; may be empty
    GAME_FOLDER                 the folder in src/ for a function that nothing places
    HEADER                      may be missing: the header in src/ that a new source file includes, else nu2api/nucore/common.h
    AFTERWARDS                  what is left to do when every function matches; may be empty
    REFERENCE                   may be missing: the folder with the checkouts of saga-pc and saga (reference.py), else ref/
    COMPILER                    may be missing: what the original was built with, a name in vc8/compilers.py, else vc8-sp1
    TOOLCHAIN                   may be missing: the folder with the compiler, from the checkout, else toolchain
    DXSDK                       may be missing: its DirectX SDK, a part in vc8/toolchain.json, else dxsdk
    METHOD, FOUND_BY, WEAK      {address: how its name was found}, {how: that in words}, and the ways that only hint
"""
import importlib
import sys

import mapped
import source
import vc8

TOOLS = ("brief", "committed", "copies", "disasm", "flags", "fuzzy", "ghidra_known", "ghidra_status", "libmatch", "like", "link", "linkmap", "linkstat", "mac",
         "namecheck", "new", "order", "permute", "port", "protos", "results", "retail", "saga", "sagapc_match", "selfcheck", "shaders", "short", "siblings",
         "spell", "statics", "symbols", "targets", "tiny", "twindiff", "twinmap", "units", "vtable")

# modules that are commands: commands/, or a game's own file of the name in tools/
COMMANDS = ("match", "manifest", "progress", "reloccheck")


def command(name, argv):
    sys.argv = [f"{sys.argv[0]} {name}", *argv]
    if name == "func":
        import progress
        from . import func
        func.run(progress.EXE.relative_to(progress.ROOT).as_posix())
    elif name == "progress":
        importlib.import_module(name).main(argv)
    else:
        importlib.import_module(name).run()


def run(game, argv=None):
    """`TOOL ARGUMENTS...` for `game`, a game.Game: what a game's own command calls. It runs the tools of `mapped`,
    `vc8` and `source` too."""
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in (*COMMANDS, "func"):
        importlib.import_module("vc8.project").setup(game)
        return command(argv[0], argv[1:])
    if argv and argv[0] in TOOLS:
        importlib.import_module("vc8.project").setup(game)
        return source.start(__name__, argv[0], argv[1:])
    if argv and argv[0] in mapped.TOOLS:  # for a game with a symbol file
        return mapped.run(game, argv)
    if not argv or argv[0] not in vc8.TOOLS + source.TOOLS:
        sys.exit("tools: " + " ".join((*COMMANDS, "func") + TOOLS + mapped.TOOLS + vc8.TOOLS + source.TOOLS))
    return vc8.run(game, argv)
