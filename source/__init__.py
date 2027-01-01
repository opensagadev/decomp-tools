"""Tools that read and clean up the C and C++ source of a decompilation."""
import importlib
import sys

TOOLS = ("budget", "castscan", "declscan", "duplicates", "editor", "floatlit", "hints", "layoutcheck",
         "literalscan", "magicnames", "oddscan", "refsyms", "rename", "sizeofnames", "standalone", "tidy")


def start(package, tool, argv):
    """Run a tool's main(); its usage text shows the command the user typed."""
    sys.argv[0] += " " + tool
    return importlib.import_module(f"{package}.{tool}").main(argv)


def run(value, argv=None):
    """`TOOL ARGUMENTS...` for `value`, a project.Project: what a repository's own command calls."""
    from . import project
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in TOOLS:
        sys.exit("tools: " + " ".join(TOOLS))
    project.setup(value)
    return start(__name__, argv[0], argv[1:])
