"""What a game tells the shared tools about itself.

    from vc8 import project
    project.setup(MyGame())      # once, before any tool runs

A game subclasses `Game`. Its methods are the only place that knows how the game names its functions, where
it keeps its objects and how it starts the compiler. source/project.py has the part that the source tools need.
"""
import functools
import os
from pathlib import Path
import subprocess
from typing import NamedTuple

import source.project

from . import compilers


class Function(NamedTuple):
    unit: Path      # the source file, absolute
    address: int    # in the original
    symbol: str     # the linker's name
    name: str       # as the source writes it, with its class


class Comparison(NamedTuple):
    """One function on both sides, as diffclass.Instruction lists without trailing padding."""
    target: list        # the original's
    base: list          # ours, in the same notation: both sides name an address, or both hide it
    exact: bool         # as the game judges a match
    size: int           # of the original
    relocated: tuple    # offsets of the addresses in our code


class Frame(NamedTuple):
    """The bytes c2trace.py reads stack operands from, with calls and jump tables bound."""
    ours: bytes
    theirs: bytes
    our_names: object    # address -> linker name of what is called there, or None
    their_names: object


class Facts(NamedTuple):
    """One function on both sides, as fingerprint.features() reads them."""
    original: dict
    ours: dict
    show: object        # the text for what an access or a call names
    exact: bool
    size: int           # of the original


class Game(source.project.Project):
    source_folders = ("src",)       # what a listing's file names are looked up in
    compiler_name = compilers.DEFAULT   # what the original was built with, one of compilers.COMPILERS

    @property
    def built_with(self):
        """The compilers.Compiler of the original."""
        return compilers.get(self.compiler_name)

    def analysis_args(self, unit):
        """The libclang arguments for `unit`."""
        return [*self.analysis_flags(), *self.analysis_language(unit)]

    def compile_errors(self, unit):
        found = compile_unit(unit, "/Zs")
        lines = [line for line in (found.stdout + found.stderr).splitlines() if " error " in line]
        return lines or [f"the compiler returned {found.returncode}"] * bool(found.returncode)

    def functions(self, selectors, unit=None):
        """[Function] that the selectors (0xADDRESS, source or linker names) name. No selector: every function that
        is written but does not match. unit: the source file to look in, for names the game's map does not have."""
        raise NotImplementedError

    def compiler(self, unit):
        """The folder of the cl.exe that builds `unit`."""
        raise NotImplementedError

    def command(self, unit, *options, compiler=None):
        """The command line that compiles `unit` as the build does, with `options` added. The first word starts Wine or
        wibo, the second is cl.exe and the last is the source file. compiler: another folder to run cl.exe from."""
        raise NotImplementedError

    def environment(self):
        """The environment `command` runs in."""
        raise NotImplementedError

    def windows(self, path):
        """How cl.exe spells an absolute path."""
        return "Z:" + str(path).replace("/", "\\")

    def object(self, function):
        """The up to date object of the normal build that has `function`; None when there is none."""
        raise NotImplementedError

    def compiled(self, function):
        """An object of `function` as its source is now. A game whose build knows that overrides this, to compile less.
        SystemExit with the compiler's errors."""
        from . import whyline
        return whyline.compile_listing(function.unit)[0]

    def compare(self, function, obj):
        """The Comparison of `function` as `obj` has it. LookupError when it does not."""
        raise NotImplementedError

    def frame(self, function, obj):
        """The Frame of `function`. LookupError with the reason when the original cannot be read."""
        raise NotImplementedError

    def facts(self, function, obj):
        """The Facts of `function`. LookupError when `obj` does not have it."""
        raise NotImplementedError

    def hints(self, function, obj):
        """[(text, offset in our code or None)]: what whyline.py should say first, such as a wrong constant."""
        return []

    def variants(self, function, given):
        """[(label, source text, score)] for c2trace.py --variants: the spellings that `given` stands for, the first
        as it is now. score(obj) says how close the text comes; `obj` is a path it may write to."""
        raise NotImplementedError


game = None


def setup(value):
    global game
    game = value
    source.project.setup(value)


def one_function(selector, unit=None):
    """The one Function that `selector` names; LookupError otherwise."""
    found = game.functions([selector], unit)
    if len(found) == 1:
        return found[0]
    raise LookupError(f"{selector}: " + ("no such function" if not found else "several functions, give the address: "
                                         + ", ".join(f"0x{f.address:08x} {f.name}" for f in found)))


@functools.lru_cache(maxsize=None)
def on_disk(path):
    """Where a path cl reports really is: cl lowercases some paths and wibo
    opens them case-insensitively, so match each component that way and
    resolve symlinks as we go. None if it can't be found."""
    cur = "/"
    for c in Path(path).parts[1:]:
        nxt = os.path.join(cur, c)
        if c not in (".", "..") and not os.path.lexists(nxt):
            try:
                hits = [e for e in os.listdir(cur) if e.lower() == c.lower()]
            except OSError:
                hits = []
            if len(hits) != 1:
                return None
            nxt = os.path.join(cur, hits[0])
        cur = os.path.realpath(nxt)
    return cur if os.path.exists(cur) else None


def shown(path):
    """`path` relative to the checkout when it is inside."""
    path = Path(path)
    return path.relative_to(game.root) if path.is_relative_to(game.root) else path


def compile_unit(unit, *options):
    """Run the compiler on `unit`; return the finished process."""
    return subprocess.run(game.command(unit, *options), cwd=game.root, env=game.environment(), capture_output=True,
                          text=True, errors="replace")
