"""Tools for games that keep their addresses in one file, `config/symbols.csv` (symbols.py reads it).

A game's tools/decomp-tools/decomp.py derives its class from game.Game and calls `mapped.run`.
"""
import importlib
import sys

import source
import vc8

TOOLS = ("datadiff", "linkorder", "unitmap", "unmapped")


def run(game, argv=None):
    """`TOOL ARGUMENTS...` for `game`, a game.Game: what a game's own command calls. It runs the tools of `vc8` and
    `source` too."""
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in TOOLS:
        importlib.import_module("vc8.project").setup(game)
        try:
            return source.start(__name__, argv[0], argv[1:])
        except (OSError, ValueError) as error:
            sys.exit(f"{argv[0]}: {error}")
    if not argv or argv[0] not in vc8.TOOLS + source.TOOLS:
        sys.exit("tools: " + " ".join(TOOLS + vc8.TOOLS + source.TOOLS))
    return vc8.run(game, argv)
