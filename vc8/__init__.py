"""Tools for games built with Visual C++ 2005."""
import importlib
import sys

TOOLS = ("c2trace", "diffclass", "idiomscan", "whyline")


def run(game, argv=None):
    """`TOOL ARGUMENTS...` for `game`, a project.Game: what a game's own command calls."""
    from . import project
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in TOOLS:
        sys.exit("tools: " + " ".join(TOOLS))
    project.setup(game)
    return importlib.import_module(f"{__name__}.{argv[0]}").main(argv[1:])
