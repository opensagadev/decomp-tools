# decomp-tools

The tools that opensaga's decompilations share. A game's own repository has its source, its two CSV files and a few settings;
everything that does the same job for every game is here.

The goal of a game is source code that the original's compiler turns into the original's bytes. So all of this answers three
questions: what is in the original, does our source compile to the same bytes, and if not, why.

## What goes in

| input | what it is |
|---|---|
| the original | the game's `.exe` as it was sold, in `res/orig/`. Everyone brings their own copy; it is never committed, and CI does not have it |
| `src/` | the C and C++ source we write |
| `tools/settings.py` | what the tools have to know about the game: its name, its compiler, its flags, the libraries it was built with, a few addresses, and the exceptions of the checks, each with its reason |
| `config/symbols.csv` | what we call things: address, symbol, size, type and unit of every function and variable. The unit is the source file, or for library code the library and its object, `libcmt.lib:exit.obj` |
| `config/retail-hashes.csv` | what the original contains: address, size and hash of every function and variable. Written from the original, and never changed after that. With it, anyone can check the source without owning the game |
| the compiler | the one that built the original, Visual C++ 2005 or 2003, with its SDKs. `make setup` downloads them, and wibo to run them on Linux. `vc8/toolchain.json` has every version and the hash of every file |
| other sources | Ogg and Vorbis, where a game was built with them. `LIBRARIES` in `tools/settings.py` names the releases; they come from Xiph's own repositories into the ignored `src/lib/` |
| the original's libraries | the C runtime and DirectX, as Microsoft shipped them. They come with the compiler. Their functions are checked and counted like the game's own |
| sister games | the source of saga-pc and saga, where a game shares their engine. `make reference` downloads them |

## How source is checked

`make check` compiles `src/`, puts in the address that `symbols.csv` has for every call, variable and string, and hashes each
function and variable. If the hash is the one in `retail-hashes.csv`, it is **exact**. Library objects go the same way.
`make match` compares with the original itself, and shows the instructions that differ.

The result is `matching.json`, one row per function and variable, and the numbers in the game's README:

| number | what it counts |
|---|---|
| fuzzy | code and data by size, libraries included. A function that differs counts for its equal part |
| exact | the same, but a function that differs counts for nothing |
| whole exe | the linked program against the original, byte by byte. Only four fields are left out: the time stamp and the checksum in the PE header, the time stamp of the debug directory, and the identity of the PDB file. It needs the original. `results` links the program for it, unfinished or not; what is missing moves everything behind it, so the number stays low until the end |

Padding between functions and variables and the tables that the linker makes are not in the first two (`compare/share.py`).

Every game has these three with this meaning, in `matching.json`, its README and its badges. saga, an Android library built by GCC, gets
them through `compare/elf.py`, which takes functions and variables from the object files in the same way.

## The tools

Each runs as `python3 tools/decomp-tools/decomp.py TOOL` in a game. `--help` says more.

**Find out what is in the original**

| tool | does |
|---|---|
| `retail` | writes `retail-hashes.csv`; with `--base`, refuses a changed hash |
| `libmatch` | finds the functions of the C runtime and DirectX; `--write` gives them their rows in `symbols.csv` |
| `symbols` | brings `symbols.csv` up to date after a rename, a new signature or a move, and says which rows are wrong |
| `disasm`, `short` | the original's code of a function, with the names, strings and constants it uses; in full, or compact |
| `linkmap`, `units` | which source file an address belongs to, and where each original file starts |
| `namecheck`, `protos` | names and prototypes that contradict each other |
| `unmapped` | what the bytes are that no row covers |
| `sagapc_match`, `twinmap`, `saga` | functions that saga-pc has byte for byte, or nearly; prints saga-pc's or saga's source of one |
| `ghidra_known`, `ghidra_status` | give a Ghidra project the names and the matching state; `make ghidra-import`, `ghidra-sync` and `fid` run them |

**Write a function**

| tool | does |
|---|---|
| `brief` | what is known about a function before you write it, and which ones are ready |
| `new`, `tiny` | starts a function in its file, with the sister game's source; writes the one-line functions itself |
| `siblings`, `like` | our matched functions that are the most similar, or have the same instructions at a differing spot |
| `copies`, `vtable` | functions that the compiler made more than once from one source body; the virtual functions of a class |
| `fuzzy`, `committed` | how close the unfinished functions are, in percent; how close the committed text of one is |

**Find out why it differs**

| tool | does |
|---|---|
| `whyline` | each differing spot with the source line behind it |
| `diffclass` | what kind of difference it is: registers, stack, order or structure |
| `fingerprint` | the calls, branches, fields and globals that differ, whatever the registers |
| `targets` | calls, globals and constants that are not the original's |
| `idiomscan` | the entries of `notes/idioms.md` that may explain a spot |
| `c2trace` | how the compiler chose registers, stack slots and operand order |
| `datadiff` | why a table or a variable differs, slot by slot |
| `twindiff` | where saga-pc's compiled version differs from this game's original |

**Try other source**

| tool | does |
|---|---|
| `permute` | random variations of a function, scored against the original; prints the best as a patch |
| `spell` | scores many spellings of a function in one call |
| `statics` | tries the globals of a file as `static` |
| `order` | the moves that bring a file's functions into the original's order ([notes/function-order.md](notes/function-order.md)) |

**Link and count**

| tool | does |
|---|---|
| `link` | links a program that starts, with a stand-in for everything still missing |
| `shaders` | compiles the Direct3D shaders with Microsoft's compiler of the time, and compares them |
| `linkorder`, `linkstat`, `unitmap` | our objects in the original's order; how much of the program the source makes; how much of each original file is in the right file of ours |
| `results` | writes `matching.json`, the README numbers and the badges. Refuses when an exact function is lost |
| `selfcheck` | whether this version of decomp-tools works in this game, without the original |

**Keep the source clean**

| tool | finds or does |
|---|---|
| `oddscan` | forms a person would not have written: `goto`, pragmas, casts through integers, magic numbers |
| `castscan`, `sizeofnames` | casts that nothing needs; sizes written as numbers |
| `declscan`, `duplicates`, `standalone` | declarations that belong in a header; types defined twice; headers that do not compile alone |
| `template` | files that should be the same in every game, and are not |
| `hints`, `layoutcheck` | branch hints and optimization attributes; struct comments that the compiler's layout contradicts |
| `literalscan`, `floatlit` | constants that only name their literal; floats with needless digits |
| `magicnames`, `rename` | writes named constants at their literals; renames from a list |
| `tidy`, `budget` | clang-tidy with the game's settings; the counts and limits of all checks |
| `editor` | writes `build/compile_commands.json` for clangd and other editors |

A scan with `--check` fails when a count is above the game's limit in `config/TOOL-budget.json`; the list of allowed
findings is `config/TOOL-keep.csv`. `unitcache` and `lintcache` keep results per file, so a second run is fast.

## CI of a game

It runs on every pull request, without the original:

1. **Source**: format, clang-tidy and the scans.
2. **`retail --base`**: no hash of the original has changed.
3. **`make check`**: every function that `matching.json` calls exact has the original's hash.
4. **`results`**, run again: `matching.json`, the README and the badges come out as they are in the repository.
5. **`selfcheck`**: the tools still notice mistakes. It builds a stand-in for the original from the exact functions, breaks bytes,
   calls and hashes in it, and fails when a tool does not notice. Only when the version of decomp-tools changes.
6. **Link**: the program links.
7. **Matching report**: a comment says which functions the pull request gains and loses.

The game's git hooks do part of this before each commit: they format the source and refuse a commit that loses a match. They also
refuse a new file that is a program or over 1 MB, so that the original never gets into the history.

## Releases

1. A change is merged here, with its tests.
2. The Tag workflow (Actions, Run workflow) runs the tests, makes the next tag and moves the branch `latest` to it.
3. Within a day Dependabot opens a pull request in every game, or moves the one that is open.
4. The game's CI runs with the new version. Green: merge it. Red: the game stays on its version until decomp-tools is fixed, or
   until that pull request also changes what the new version needs changed.

A game needs two things for this: `branch = latest` in its `.gitmodules`, and `templates/.github/dependabot.yml`. Without the `cooldown`
in it, Dependabot holds each new tag back for days.

Every game has the same CI: `templates/.github/workflows/build.yml` calls `.github/actions/check/` from
the submodule, so the CI always has the version of the tools. Three parts run side by side: format and lint; the hashes with
`matching.json` and the link; and `selfcheck`, only when the version of decomp-tools changed. A pull request with documents alone
compiles nothing. The program is linked and not uploaded: it is the game. Only a run on `main` saves a cache. A step that fails prints
an error with a fixed title, listed in the action, for scripts to read. The last job, `build`, is the status to require.
`.github/actions/setup/` gets a game's packages and compiler, for its other jobs too.

## The folders

| folder | has |
|---|---|
| `vc8/` | the tools that look at one function, and the setup of the compiler |
| `annotated/` | the tools for writing and checking functions, the git hooks, and the Ghidra scripts and plugin |
| `mapped/` | the tools that look at the whole program |
| `source/` | the checks of the source text; they work for any game in C or C++ |
| `compare/` | what the tools use to read programs, objects and libraries, to hash them and to count. No commands |
| `report/` | `matching.json`, the badges, the README numbers, the comment on pull requests, and `repos.py`, which lists where a repository's GitHub settings or its files out of `templates/` differ from the others' |
| `notes/` | what is known about the compiler, and the catalogue that `idiomscan` reads |
| `templates/` | the files that every game has a copy of, each at its place. `report/repos.py` compares them |

## Set up a game

A game pins this repository as a submodule, `tools/decomp-tools`, and describes itself in one file, `tools/settings.py`.
What never differs between games is not copied. The commands are `decomp.py` here, `requirements.txt` has the Python packages,
and `make hooks` points Git at `annotated/hooks/`. The Makefile, `.clang-format` and `.clang-tidy` are looked for at the top of a
repository, so they are links into the submodule. The workflows, the Dependabot file and Git's own files have to be real
files. `templates/` has those. A new game starts from
[decomp-template-msvc](https://github.com/opensagadev/decomp-template-msvc), which has all of this.

`tools/extra.mk` is for the `make` targets that only one game has. A module of `annotated/commands/` (`match`, `manifest`,
`progress`, `reloccheck`) that does not fit a game is replaced by its own `tools/` file of the same name.

A game can have its own `tools/decomp.py` too, which derives a class from `annotated.game.Game` and calls `annotated.run`.
`tools/decomp-tools/decomp.py` then runs that one. A game without any of these modules derives from `project.Game`:

```python
import vc8
from vc8 import project

class MyGame(project.Game):    # vc8/project.py says what each method returns
    ...

sys.exit(vc8.run(MyGame()))
```

A game with a symbol map derives from `mapped.game.Game` and calls `mapped.run`. `mapped/game.py` lists the files it
keeps and what it has to say about the original's link.

The `make match` of a game with annotations is `annotated/matching.py`, which compiles the source and compares each function, and
`annotated/relocations.py`, which checks every address, constant and initial value that a byte comparison has to leave
out. With the
variable `SYMBOLS` set to a symbol file, they and the check below take names and addresses from it instead of from the
comments. `annotated/func.py` puts the steps of matching one function behind one command, and
`progress` holds what the tools need to know about a game's files (`annotated/__init__.py` lists it).
`annotated/counting.py` does its counting.

`annotated/hooks/` has the git hooks such a game runs from its own: they format the staged source, refuse a commit that
loses a match, and write the message of a commit that adds functions.

`annotated/ghidra/` has the scripts that build a game's Ghidra project from what the source knows, and a plugin that
colours what is matched. `annotated/ghidra/ghidra.mk` has its commands.

`annotated/game.mk` has the commands of `make`, the Ghidra ones too. A game with a build of its own includes `annotated/commands.mk` instead: the same without the build, the link
and what follows from them. Its `.clang-format` and `.clang-tidy` are links to `source/clang-format` and `source/clang-tidy`.

`annotated/verifying.py` is the same check for a machine without the original, such as GitHub's: it compares with hashes
that `annotated/hashes.py` wrote from it, and refuses source that nothing would compare (`annotated/surface.py`).
`ASM`, `ALLOWED` and `LAYOUT_EXEMPT` in `tools/settings.py` are its exceptions.

A game names the compiler that built the original once, `COMPILER` in `tools/settings.py`, and `make setup` installs it with the
game's `LIBRARIES`. `vc8/compilers.py` has the names and what differs; without one it is `vc8-sp1`. `c2trace` works with Visual C++ 2005 SP1 only, and
`notes/` was measured on it.

A game that none of these compilers built uses `source.run` with a `source.project.Project`.

After that every game runs a tool the same way:

    python3 tools/decomp-tools/decomp.py whyline SomeFunction
    python3 tools/decomp-tools/decomp.py c2trace registers SomeFunction
    python3 tools/decomp-tools/decomp.py oddscan --check

`vc8/setup.py` needs no such file either, nor any Python package: `python3 vc8/setup.py FOLDER`.

The modules in `compare/` have no command; a game's own compare and report scripts import them.

`report/matching_diff.py` needs no such file: `python3 report/matching_diff.py OLD.json NEW.json`.
On GitHub, `.github/actions/matching-report/` runs it for every game that has a `matching.json`.

Needs Python 3.10 with `capstone`, `pefile` and `libclang`. `c2trace` also needs `gdb` and a 32-bit Wine or
[wibo](https://github.com/decompals/wibo). The compiler and the original game are not part of this repository.

## Test

    python3 -m unittest discover -s tests -t .

The tests need neither the compiler nor a game.

## Credit

Written for [saga-pc](https://github.com/opensagadev/saga-pc) and extended in
[lb1](https://github.com/opensagadev/lb1). GPL-3.0, like both.
