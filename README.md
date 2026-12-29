# decomp-tools

Tools that several opensaga decompilations use. Each game keeps its own tools and its
own symbol map in its own repository; only what does the same job everywhere lives here.

| folder | for | what |
|---|---|---|
| `vc8/` | games built with Visual C++ 2005 or 2003 | tools that look at one function and change it |
| `annotated/` | games built with one of them whose source marks each function with its address | tools that show the original's code, say how close ours is, and search for a source text that matches |
| `mapped/` | games built with one of them that keep their addresses in one file, `config/symbols.csv` | tools that look at the whole program: its data, its link, and the bytes nobody has named |
| `source/` | every game with C and C++ source in `src/` | checks and cleanup of the source text |
| `notes/` | games built with Visual C++ 2005 | what is known about that compiler, and the catalogue `idiomscan` reads |
| `compare/` | games of which only the finished program is left | `binary.py`: reads PE programs and COFF objects, and places our code at the original's address to compare it byte for byte. `coverage.py`: counts how much of the original that covers. `libmatch.py`: finds the functions of static libraries in the original; `archive.py` reads those libraries. `recorded.py`: hashes of the original, so that matches can be checked where it is missing, as in CI. `units.py`: where the original's source files start in its code. `layout.py`: how much of a linked program is the original's, byte by byte. `share.py`: how much of the original's code and data is matched, the numbers in `matching.json`. `resources.py`: the icons and other resources, read, and written as the original's build did. `elf.py`: which functions of an i386 Android library are byte for byte the original's, and for one that only uses the wrong variable, string or call, what each side uses. `samples.py`: small synthetic objects and programs for tests |
| `report/` | every game | `matching_diff.py`: a pull request comment from two `matching.json` files. `badges.py`: the badges of a README, in one style; `readme.py`: the numbers of `matching.json` in it, and what they mean. `matching.py`: writes `matching.json` |
| `templates/` | every game | files to copy into a game's `.github/`: the matching report on pull requests, and the updates of decomp-tools and the CI actions |

| `vc8/` tool | says |
|---|---|
| `diffclass` | what kind of difference a function has: registers, stack, order, structure |
| `fingerprint` | what registers and order cannot change: calls, branches, field and global accesses, the frame |
| `whyline` | each differing spot with the source line behind it |
| `idiomscan` | the entries of `notes/idioms.md` that may explain each spot |
| `c2trace` | how the compiler chose registers, stack slots and operand order |
| `permute` | random source variations of a function, scored against the original; prints a patch, changes nothing in the source |
| `mutate`, `rewrite` | source variants of one function; other tools import them |
| `reduced` | compiles one function of a file without the rest, for tools that try many texts |
| `coff` | reads object files and the types in their debug info; quick, for tools that open every object of a game |
| `casefold` | lets an editor find the Windows headers in any spelling |
| `setup` | downloads the compiler, its SDKs, wibo and objdiff-cli, each checked against `vc8/toolchain.json` |

| `annotated/` tool | does |
|---|---|
| `brief` | what is known about a function before you write it, and the functions most ready to match |
| `new`, `tiny` | starts a function in its file, with saga-pc's or saga's body; writes the one-line functions itself |
| `sagapc_match`, `twinmap`, `saga` | the functions saga-pc has byte for byte, or nearly; prints saga-pc's or saga's body |
| `linkmap`, `namecheck`, `protos` | which source file an address belongs to; names and prototypes that contradict each other |
| `order` | which functions of a file the compiler emits out of address order, the moves in the source that repair it, and why the rest stays ([notes/function-order.md](notes/function-order.md)) |
| `link` | links the source into a program that Windows can start, with a stand-in for each function and variable that is still missing |
| `linkstat` | how much of the whole program the source produces, data included |
| `units` | where each original source file starts in the code, and which of our files hold functions of more than one |
| `libmatch` | which function of the C runtime or the DirectX SDK stands at which address, and the code that no library explains; `--write` gives them rows in the symbol file, with the library and the object in the column `unit` |
| `disasm`, `short` | the original's code of a function, with the names, strings and constants it uses; in full, or compact |
| `targets` | calls, globals and constants of an unfinished function that are not the original's |
| `fuzzy` | how close each unfinished function is, in percent |
| `spell` | scores many spellings of a function in one call |
| `permute` | the same as in `vc8/`, plus searches for one kind of change (`--each`, `--shift`, `--params`, ...) |
| `statics` | tries the globals of a file as `static` |
| `symbols` | writes the game's symbol file from the address comments in its source; in a game without such comments it brings the file up to date after a rename, a new signature or a move. Says which rows are out of date and which names a link would refuse |
| `results` | writes `matching.json` for a game with a symbol file: which functions and variables are exact, which are written but differ, and which are not written, those of the libraries included; and the numbers in the README. Refuses when one that was exact no longer is |
| `retail` | writes `retail-hashes.csv` for a game with a symbol file: the hash of each function and variable of the original, those of the libraries included. With it `make check` needs no original, and a function is exact only if every address in it is right too |
| `selfcheck` | whether this version of decomp-tools works in a game: for the game's CI, without the original |
| `like`, `siblings` | our matched functions that have the same instructions at a differing spot, or are the most similar |
| `twindiff` | where saga-pc's compiled version of a function differs from this game's original |
| `committed` | how close the committed text of a function comes |

| `mapped/` tool | does |
|---|---|
| `datadiff` | why a table or a global differs, slot by slot: a missing callback, another pointer, a number, too few entries |
| `unmapped` | what kind of byte each one is that the symbol map does not cover; writes the rows that the original proves; checks the names of strings and constants |
| `unitmap` | one row per source file of the original, and how much of its code is in the right file of ours |
| `linkorder` | our objects in the original's link order, and the members of each static library |

`mapped/symbols.py` reads `config/symbols.csv` and counts what it covers.

| `source/` tool | does |
|---|---|
| `oddscan` | counts forms a hand-written source would not have: pragmas, `goto`, casts through integers, magic numbers |
| `castscan`, `sizeofnames` | why each cast is there, and removes the needless ones; sizes written as numbers |
| `declscan` | declarations in a unit that belong in a header |
| `duplicates`, `hints` | types defined twice; branch hints and optimization attributes |
| `layoutcheck` | struct layout comments against the compiler's layout |
| `standalone` | headers that do not compile on their own |
| `literalscan`, `floatlit` | constants that only name their literal; floats with more digits than they need |
| `magicnames`, `rename` | writes named constants at their literals; renames identifiers from a list |
| `editor` | writes `build/compile_commands.json`, so that clangd and other editors read each file as these tools do |
| `tidy` | clang-tidy over the game's own source, with the checks in its `.clang-tidy` |
| `budget` | the counts and limits of the last checks |

A scan with `--check` fails when a count is above the game's limit in `config/TOOL-budget.json`; the list of allowed
findings is `config/TOOL-keep.csv`. `unitcache` and `lintcache` keep results per file, so a second run is fast.

## Use

A game pins this repository as a submodule, `tools/decomp-tools`, and describes itself in one file, `tools/decomp.py`:

```python
import vc8
from vc8 import project

class MyGame(project.Game):    # vc8/project.py says what each method returns
    ...

sys.exit(vc8.run(MyGame()))
```

A game that writes `// FUNCTION: MODULE 0xADDRESS` above its functions derives from `annotated.game.Game` instead, which
has all these methods, and calls `annotated.run`. `annotated/game.py` lists the modules it needs from the game.

A game with a symbol map derives from `mapped.game.Game` and calls `mapped.run`. `mapped/game.py` lists the files it
keeps and what it has to say about the original's link.

The `make match` of a game with annotations is `annotated/matching.py`, which compiles the source and compares each function, and
`annotated/relocations.py`, which checks every address, constant and initial value that a byte comparison has to leave
out. The game's own `tools/match.py` and `tools/reloccheck.py` are the settings for them. With the
variable `SYMBOLS` set to a symbol file, they and the check below take names and addresses from it instead of from the
comments. `annotated/func.py` puts the steps of matching one function behind one command, and the game's
`tools/progress.py` holds what the tools need to know about its files (`annotated/__init__.py` lists it).
`annotated/counting.py` does its counting.

A game with a symbol file has three numbers. **Fuzzy** and **exact** count the code and the data of the original's file by size,
library functions like any other: a function that differs counts for its equal part in the first and for nothing in the second.
Only the padding between functions and variables and the tables that the linker makes are left out (`compare/share.py`). **Whole exe** compares the linked program with the
original byte by byte and leaves out four fields: the time stamp and the checksum in the PE header, the time stamp of the debug
directory, and the identity of the PDB file (`compare/layout.py`). The first two are checked in CI, with the hashes; the last
needs the original.

`annotated/hooks/` has the git hooks such a game runs from its own: they format the staged source, refuse a commit that
loses a match, and write the message of a commit that adds functions.

`annotated/ghidra/` has the scripts that build a game's Ghidra project from what the source knows, and a plugin that
colours what is matched. The game's Makefile includes `annotated/ghidra/ghidra.mk`.

`annotated/verifying.py` is the same check for a machine without the original, such as GitHub's: it compares with hashes
that `annotated/hashes.py` wrote from it, and refuses source that nothing would compare (`annotated/surface.py`). The
game's `tools/manifest.py` has its settings.

A game names the compiler that built the original once: `compiler_name` in its class, or `COMPILER` in the
`tools/progress.py` of a game with annotations. `vc8/compilers.py` has the names and what differs; without one it is
`vc8-sp1`. For another one, `make setup` has to install that compiler's part of `vc8/toolchain.json`, and
`tools/match.py` has to point `VC8` and `WINSDK6` at its folders. `c2trace` works with Visual C++ 2005 SP1 only, and
`notes/` was measured on it.

A game that none of these compilers built uses `source.run` with a `source.project.Project`.

After that every game runs a tool the same way:

    python3 tools/decomp.py whyline SomeFunction
    python3 tools/decomp.py c2trace registers SomeFunction
    python3 tools/decomp.py oddscan --check

`vc8/setup.py` needs no such file either, nor any Python package: `python3 vc8/setup.py FOLDER`.

The modules in `compare/` have no command; a game's own compare and report scripts import them.

`report/matching_diff.py` needs no such file: `python3 report/matching_diff.py OLD.json NEW.json`.
On GitHub, `.github/workflows/matching-report.yml` runs it for every game that has a `matching.json`: copy
`templates/matching-report.yml` to the game's `.github/workflows/`, and `templates/dependabot.yml` to its `.github/`.

Needs Python 3.10 with `capstone`, `pefile` and `libclang`. `c2trace` also needs `gdb` and a 32-bit Wine or
[wibo](https://github.com/decompals/wibo). The compiler and the original game are not part of this repository.

## New versions

A game pins a tag, and moves to the newest one soon after it is out:

1. The Tag workflow (Actions, Run workflow) tests main, makes the next tag and moves the branch `latest` to it.
2. A game's `.gitmodules` names that branch, so within a day Dependabot opens a pull request there, or moves the one that
   is open. That needs `templates/dependabot.yml`: without its `cooldown`, Dependabot holds each new tag back for days.
3. The game's CI runs its own checks, and `tools/decomp.py selfcheck` for the tools that need the original. That command
   builds a stand-in for the original from the exact functions, and fails when a tool breaks off, misses an exact function,
   or accepts one with a wrong byte or a wrong callee.
4. Green: merge it. Red: the game stays on its version until decomp-tools is fixed, or until a pull request of the game
   changes what the new version needs changed.

## Test

    python3 -m unittest discover -s tests -t .

The tests need neither the compiler nor a game.

## Credit

Written for [saga-pc](https://github.com/opensagadev/saga-pc) and extended in
[lb1](https://github.com/opensagadev/lb1). GPL-3.0, like both.
