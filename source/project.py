"""What a repository tells the source tools about itself.

    from source import project
    project.setup(MyProject())      # once, before any other module of this package is imported

The tools read their paths, names and options from `project.current` when they are imported. The sources are in
`src/`. What a repository allows is in its own files: config/TOOL-budget.json (see budget) and config/TOOL-keep.csv.
"""
import os
from pathlib import Path
import shutil


class Project:
    root = Path()                       # the checkout
    build = Path("build")               # for scratch files, ignored by git
    run = "python3 tools/decomp-tools/decomp.py"     # how a message tells the reader to run a tool
    pages = {}                          # {tool: the page that explains its rules}
    environment_prefix = "DECOMP_"      # of the variables that setting() reads

    # the source tree
    include_folders = ("src",)          # what a quoted include is searched in, after the folder of its file
    analysis_defines = ()               # macros clang gets besides those every game needs: "NAME" or "NAME=VALUE"
    vendored = ()                       # folders with other people's source, in src/ or not: read, never changed or limited
    header_list = "config/headers.txt"  # the headers that must compile on their own, one per line, without src/
    scaffold_header = "src/decomp.h"    # the one header with what only a decompilation needs

    # names in the source
    debug_define = None                 # the macro a Debug build defines, None when there is no such build
    debug_macros = None                 # regex of the macros whose arguments only a Debug build expands
    exception_mark = "MATCH-EXCEPTION"  # a comment that keeps an odd form on purpose
    own_names = ("static_assert_",)     # prefixes of the names that the macros of scaffold_header make
    type_annotations = ()               # macros the source writes between struct and its name
    other_platforms = None              # regex of platforms this game is not for, see oddscan
    worklists = {}                      # {CSV file: column with one of our names}, which rename clears up
    budgets = {}                        # {name: (budget file, section or None)} of the repository's own tools

    def setting(self, name, default=None):
        """An environment variable: CLANG_JOBS, CACHE_DIR, CACHE_MAX_MB, SCAN_LOCK or FILE_CACHE."""
        return os.environ.get(self.environment_prefix + name, default)

    def analysis_flags(self):
        """The libclang arguments every unit shares: target, include folders, SDK."""
        raise SystemExit("this tool needs libclang arguments, which this repository does not describe (analysis_flags)")

    def analysis_language(self, unit):
        """The libclang arguments for the language of `unit`, a path relative to the checkout."""
        return ["-x", "c", "-std=c89"] if str(unit).endswith(".c") else ["-x", "c++", "-std=c++98"]

    def vendored_units(self):
        """The units below `vendored` that the game links, absolute."""
        return []

    def clang_format(self):
        """The clang-format that formats the source."""
        tool = shutil.which("clang-format-18") or shutil.which("clang-format")
        if tool is None:
            raise SystemExit("clang-format 18 is required")
        return tool

    def clang_tidy(self):
        """The clang-tidy that checks the source."""
        tool = shutil.which("clang-tidy")
        if tool is None:
            raise SystemExit("clang-tidy is required")
        return tool

    def nm(self):
        """The nm that reads this game's objects, None when there is none."""
        return shutil.which("llvm-nm") or shutil.which("nm")

    def original_sections(self):
        """{name: (start, end)} of the original's sections; {} without the original."""
        return {}

    def compile_errors(self, unit):
        """The errors the game's own compiler reports for `unit`, an absolute path: a list of lines."""
        raise NotImplementedError


current = None


def setup(value):
    global current
    current = value


def jobs(requested=None):
    """How many units are parsed at a time. Each may take about 1 GB, so the default is 4 whatever the core count."""
    return requested or int(current.setting("CLANG_JOBS", "4"))


def source_files(root, suffixes):
    """Every file of the game's own source in src/ with one of the suffixes, absolute. `vendored` may be a folder in src/."""
    others = [root / folder for folder in current.vendored]
    return sorted(p for p in (root / "src").rglob("*") if p.suffix in suffixes and p.is_file()
                  and not any(p.is_relative_to(folder) for folder in others))


def units():
    """Every unit of the game's own source in src/, relative to the checkout."""
    return [p.relative_to(current.root).as_posix() for p in source_files(current.root, (".c", ".cpp"))]


def page(tool):
    """" (docs/PAGE.md)", or nothing when the repository has no page for the tool."""
    return f" ({current.pages[tool]})" if tool in current.pages else ""


def command(tool, *arguments):
    return " ".join([current.run, tool, *arguments])
