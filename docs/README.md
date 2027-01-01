# Documentation for every game

These pages hold for every game that has this repository as `tools/decomp-tools`; its clone has them in the version it uses. Paths
such as `config/` and `src/` are those of the game. What is true for one game only is in that game's own `docs/`.

Read the [rules for a contribution](workflow.md#rules-for-a-contribution) first, and
[source-rules.md](source-rules.md), which owns the rules for how source is written, before you edit `src/`.

- [setup.md](setup.md): system packages, the executable you supply, the pinned toolchain and its flags,
  the Ghidra project, and the repository layout.
- [workflow.md](workflow.md): the steps for one function, proving a change with `make proof`, and the rules for a
  contribution.
- [matching.md](matching.md): how to make a function match: the loop, what to fix first, and what to try when it is
  almost there.
- [ci-checks.md](ci-checks.md): what CI enforces, the message each check prints and what to do about it.
- [tools.md](tools.md): the commands of `make` and the tools, what each does and when to use it.
- [manifest.md](manifest.md): how matches are checked without the game, what the README numbers count,
  and which files are generated from what.

Why code matches or not is in the [compiler notes](../notes/README.md): look up what your diff shows, and open that one page. The
addresses in them are from other games: what the compiler does carries over, a layout or a name does not.
