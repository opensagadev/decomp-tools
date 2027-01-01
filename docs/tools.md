# Tools

Everything runs from the top of the game's repository.

## Make targets

| target | what |
|---|---|
| `make next [N=15]`, `make todo` | the functions most ready to match; the whole list in `build/todo.md` |
| `make brief FUNC=0x...` | everything known about one function |
| `make new [FUNC=0x...] [NAME=...]` | start a function in its file |
| `make match [FUNC=0x...]`, `make diff FUNC=0x...` | compare with the executable |
| `make check` | compare with the hashes of the original, as CI does |
| `make fmt`, `make fmt-check` | format `src/` |
| `make symbols [SET="0x... NAME"]` | bring `config/symbols.csv` up to date; `SET` gives a new function or variable its address |
| `make proof` | all of the above in one verdict, and the README numbers |
| `make check-source` | the limits on odd forms, and clang-tidy, as CI does |
| `make link` | link `src/` into a program ([workflow.md](workflow.md#the-linked-program)) |
| `make progress` | print the numbers |
| `make refresh` | rebuild the generated files in `config/` ([manifest.md](manifest.md#generated-and-committed)) |
| `make setup` (`make hooks`, `make vc8` and `make editor`), `make verify` | setup ([setup.md](setup.md)) |
| `make reference` | fetch saga-pc and saga, to port from ([setup.md](setup.md#reference-source)) |
| `make ghidra-import`, `make ghidra-sync`, `make ghidra`, `make fid` | the Ghidra project ([setup.md](setup.md#ghidra)) |

A game can have more: `tools/extra.mk`, or a Makefile of its own, and then its `docs/` say so.

## The tools behind them

Run one as `tools/decomp-tools/decomp.py TOOL ARGUMENTS`. `--help` says more. What they have to know about a game is in its
`tools/settings.py`. Those marked * read the original in `res/orig/`. `sagapc_match`, `port`, `twinmap`, `twindiff` and
`saga` are for games on the engine of the LEGO games and need `make reference`.

### One step of the work at a time

| tool | does |
|---|---|
| `func` * | one call per step of matching a function: `row`, `def`, `why`, `asm`, `puzzle`, `end` ([matching.md](matching.md#the-loop)) |
| `match` * | compiles `src/` and compares each function's bytes: `make match` |
| `reloccheck` * | what every relocation of a matched function points at |
| `manifest` | `verify` is `make check`; `allow` rewrites `config/unchecked.tsv` |
| `progress` | the numbers and the todo list: `make progress`, `make todo` |

### Find out what is in the original

| tool | does |
|---|---|
| `retail` * | writes `retail-hashes.csv`; with `--base`, refuses a changed hash |
| `libmatch` * | finds the functions of the C runtime and DirectX; `--write` gives them their rows in `symbols.csv` |
| `symbols` | brings `symbols.csv` up to date after a rename, a new signature or a move, and says which rows are wrong |
| `disasm` *, `short` * | the original's code of a function, with the names, strings and constants it uses; in full, or compact |
| `linkmap` *, `units` * | which source file an address belongs to, and where each original file starts |
| `namecheck`, `protos` | names and prototypes that contradict each other |
| `unmapped` * | what the bytes are that no row covers |
| `sagapc_match` *, `twinmap` *, `saga` | functions that saga-pc has byte for byte, or nearly; prints saga-pc's or saga's source of one |
| `ghidra_known` *, `ghidra_status` * | give a Ghidra project the names and the matching state; `make ghidra-import`, `ghidra-sync` and `fid` run them |

### Write a function

| tool | does |
|---|---|
| `brief` | what is known about a function before you write it, and which ones are ready |
| `new` *, `tiny` * | starts a function in its file, with the sister game's source; writes the one-line functions itself |
| `port` * | writes a whole source file from saga-pc, or from another game with SAGA_PC=FOLDER: every function in it that compiles to this original's bytes; `--list` says what each file would give |
| `siblings` *, `like` * | our matched functions that are the most similar, or have the same instructions at a differing spot |
| `copies` *, `vtable` * | functions that the compiler made more than once from one source body; the virtual functions of a class |
| `fuzzy` *, `committed` * | how close the unfinished functions are, in percent; how close the committed text of one is |

### Find out why it differs

| tool | does |
|---|---|
| `whyline` * | each differing spot with the source line behind it |
| `diffclass` * | what kind of difference it is: registers, stack, order or structure |
| `fingerprint` * | the calls, branches, fields and globals that differ, whatever the registers |
| `targets` * | calls, globals and constants that are not the original's |
| `idiomscan` * | the entries of the [idiom catalogue](../notes/idioms.md) that may explain a spot |
| `c2trace` | how the compiler chose registers, stack slots and operand order |
| `datadiff` * | why a table or a variable differs, slot by slot |
| `twindiff` * | where saga-pc's compiled version differs from this game's original |
| `mac` * | what a Mac build of the same engine, with its symbols, has in common with the original and not with ours |
| `refsyms` | the prototype, locals and struct fields that a dump of debug symbols of another game on the engine has |

### Try other source

| tool | does |
|---|---|
| `permute` * | random variations of a function, scored against the original; prints the best as a patch |
| `spell` * | scores many spellings of a function in one call |
| `statics` * | tries the globals of a file as `static` |
| `flags` * | compiles a file with other compiler options and scores its functions |
| `order` | the moves that bring a file's functions into the original's order ([notes/function-order.md](../notes/function-order.md)) |

### Link and count

| tool | does |
|---|---|
| `link` | links the program, with a stand-in for everything still missing; `--build` makes another build, such as a Debug one; `--report` lists what is missing or defined twice, and how many C and C++ files each side has |
| `shaders` * | compiles the Direct3D shaders with Microsoft's compiler of the time, and compares them |
| `linkorder`, `linkstat` *, `unitmap` | the source files in the original's link order; how much of the program the source makes; how much of each original file is in the right file of ours |
| `results` | writes `matching.json`, the README numbers and the badges. Refuses when an exact function is lost |
| `selfcheck` | whether this version of decomp-tools works in this game, without the original |

### Keep the source clean

| tool | finds or does |
|---|---|
| `oddscan` | forms a person would not have written: `goto`, pragmas, casts through integers, magic numbers |
| `castscan`, `sizeofnames` | casts that nothing needs; sizes written as numbers |
| `declscan`, `duplicates`, `standalone` | declarations that belong in a header; types defined twice; headers that do not compile alone |
| `hints`, `layoutcheck` | branch hints and optimization attributes; struct comments that the compiler's layout contradicts |
| `literalscan`, `floatlit` | constants that only name their literal; floats with needless digits |
| `magicnames`, `rename` | writes named constants at their literals; renames from a list |
| `tidy`, `budget` | clang-tidy with the game's settings; the counts and limits of all checks |
| `editor` | writes `build/compile_commands.json` for clangd and other editors |

A scan with `--check` fails when a count is above the game's limit in `config/TOOL-budget.json`; the list of allowed
findings is `config/TOOL-keep.csv`. `unitcache` and `lintcache` keep results per file, so a second run is fast.
