# What CI checks

CI has no copy of the game. A game's `.github/workflows/build.yml` runs these jobs side by side on every pull
request and every push to `main`, the same in every game ([the action](../.github/actions/check/action.yml)). A pull
request that changes only documents compiles nothing. What a game checks besides is in its `docs/`.

| job, step | rule | run locally |
|---|---|---|
| `check (source)` | `src/` follows [.clang-format](../source/clang-format) | `make fmt` fixes it, `make fmt-check` checks |
| `check (source)` | no more pragmas, inline assembly, `noinline` and other odd forms than `config/oddscan-budget.json` allows, float literals in their shortest form, and no clang-tidy finding | `make check-source` |
| `check (matches)` | every function that `matching.json` does not call `different` has the hash of the original's code ([how](manifest.md)), every variable that of its value, and the rules below hold | `make check` |
| `check (matches)`, `matching.json` | compiled and compared anew, it comes out as it is in the repository, and so do the README's numbers and `docs/badges/` | `tools/decomp-tools/decomp.py results` (also part of `make proof`) |
| `check (tools)` | with a stand-in for the original, the tools notice each wrong byte, callee and hash. Runs only when the version of decomp-tools changes | `tools/decomp-tools/decomp.py selfcheck` |
| `check (matches)`, `link` | the files link into one program, with stand-ins for what is missing | `make link` |

On a pull request, `.github/workflows/matching-report.yml` also writes a comment with the functions whose match changed: it compares
the `matching.json` that you committed with the one of `main`.

### Allow the matching report once

Only in a new repository. GitHub blocks `pull_request_target`, the event the report runs on, in public repositories until a policy allows it:
without one, every run ends as "startup failure". Allow it for that workflow only, with the GitHub CLI signed in as an
admin of the repository:

```sh
gh api -X POST repos/{owner}/{repo}/actions/policies --input - <<'EOF'
{
  "name": "Matching report",
  "enforcement": "active",
  "conditions": {"workflow_path": {"include": [".github/workflows/matching-report.yml"], "exclude": []}},
  "rules": [{"type": "restrict_action_events", "parameters": {"allowed_events": ["pull_request_target"]}}]
}
EOF
```

Run in the clone, `gh` fills in `{owner}` and `{repo}` itself. The same setting is on GitHub under Settings > Actions >
Policies. It is safe here because the workflow never runs code from the pull request.

## What `make check-source` prints

Each scan has its limits in `config/SCAN-budget.json`. A count above its value under `ceilings` fails, and a form that the file does
not name has the limit 0. Counts under `report` are only printed.

- `oddscan: ...`: a form with a limit is in more places than `config/oddscan-budget.json` allows.
  `tools/decomp-tools/decomp.py oddscan --list --class CLASS` lists them. Remove the new one. Raise the number only
  where the original has to be that way, and say why in the commit. After removing old ones,
  `tools/decomp-tools/decomp.py oddscan --write-budget`
  lowers it.
- `floatlit: ...`: `tools/decomp-tools/decomp.py floatlit --fix` shortens the literals. The value stays the same.
- `FILE:LINE:COLUMN: error: ... [CHECK]`: a clang-tidy finding. Fix it; when the original has to be that way, write
  `// NOLINTNEXTLINE(CHECK): why` above it.

## What `make check` prints

- `DIFF <addr> <name>: not the original's bytes, ...`: `make match FUNC=0x<addr>` shows the difference; if a new
  function will not match, `make proof` records it as `different`.
- `DIFF ... no address for <name>`: `config/symbols.csv` has no row for something the function uses. `make proof` adds
  it when the rest of the function matches.
- `DIFF ... has no hash there`: nothing knows the function start. Add it to `config/starts.txt` and run `make proof`.
- `DATA <addr> <name>: ...`: a variable in `src/` has another first value, size or address than in the original.
- `LAYOUT ...`: the matched functions of two files interleave. `make brief FUNC=0x<addr>` names the file
  a function belongs in.
- `DUP ...`: the function or address is already defined at the place named. Edit that one; never give one
  address a second function.
- `LINT <file>: ...`: a rule about a file, listed here. The line says the fix.

## What `LINT` refuses

- Inline asm, `_emit`, `naked` and custom code sections in `src/`.
- `#line`, symlinks, odd file names, and includes from outside `src/` and the toolchain.
- A `docs/functions/` note for a function that matches now, unless a `[confirmed]` line in it says so.
