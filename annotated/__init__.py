"""Tools for games whose source marks each function with its address (`// FUNCTION: MODULE 0x...`)."""
import importlib
import sys

import source
import vc8

TOOLS = ("committed", "disasm", "fuzzy", "like", "permute", "short", "siblings", "spell", "statics", "targets", "twindiff")


def run(game, argv=None):
    """`TOOL ARGUMENTS...` for `game`, a game.Game: what a game's own command calls. It runs the tools of `vc8` and
    `source` too."""
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in TOOLS:
        importlib.import_module("vc8.project").setup(game)
        return source.start(__name__, argv[0], argv[1:])
    if not argv or argv[0] not in vc8.TOOLS + source.TOOLS:
        sys.exit("tools: " + " ".join(TOOLS + vc8.TOOLS + source.TOOLS))
    return vc8.run(game, argv)
