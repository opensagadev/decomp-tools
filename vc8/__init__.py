"""Tools for games built with Visual C++ 2005."""
import sys

import source

TOOLS = ("c2trace", "diffclass", "fingerprint", "idiomscan", "permute", "whyline")


def run(game, argv=None):
    """`TOOL ARGUMENTS...` for `game`, a project.Game: what a game's own command calls. It runs the tools of `source` too."""
    from . import project
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in TOOLS + source.TOOLS:
        sys.exit("tools: " + " ".join(TOOLS + source.TOOLS))
    project.setup(game)
    return source.start(__name__ if argv[0] in TOOLS else "source", argv[0], argv[1:])
