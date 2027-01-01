# The commands that are the same whatever builds the game: checks of the source, downloads, a function's details, Ghidra.
# game.mk includes this file. A game with its own build (saga-pc) includes this one instead, and has its own `link`,
# `clean`, `proof`, `match`, `check-scans` and `refresh`.
#
# The game's own values are in tools/settings.py. Before the include, a Makefile may set
#   PARTS     what `make vc8` downloads besides what tools/settings.py names (tools/decomp-tools/vc8/setup.py)
#   PROGRESS  the options `make progress` gives to tools/decomp-tools/decomp.py progress

# --- inputs ------------------------------------------------------------------
# The exe is the build we match
GAME_NAME   := $(shell sed -n 's/^NAME = "\(.*\)"$$/\1/p' tools/settings.py)
GAME_EXE    := $(shell sed -n 's/^EXE = "\(.*\)"$$/\1/p' tools/settings.py)
EXE         ?= res/orig/$(GAME_EXE)
SHA1SUM     ?= sha1sum

# --- compiler (make vc8) -----------------------------------------------------
TOOLCHAIN ?= build/tools
PARTS     ?= wibo
# the folder of the compiler that tools/settings.py names
VC8       ?= $(TOOLCHAIN)/$(shell python3 tools/decomp-tools/vc8/compilers.py tools/settings.py)

SOURCES = find src -path src/lib -prune -o \( -name "*.c" -o -name "*.cpp" -o -name "*.h" \)

# =============================================================================
# is the exe in res/orig/ the right one?
verify:
	$(SHA1SUM) -c config/checksum.sha1

# check src/ against config/retail-hashes.csv, as CI does (no exe needed): this is the
# judge (tools/decomp-tools/docs/manifest.md). BASE=FILE, an older one: its hashes must be unchanged
check:
	@[ -z "$(BASE)" ] || tools/decomp-tools/decomp.py retail --base "$(BASE)"
	tools/decomp-tools/decomp.py manifest verify -s

# the whole listing of one function, side by side, also when it matches
diff:
	@test -n "$(FUNC)" || { echo 'Usage: make diff FUNC=0x00401060'; exit 2; }
	tools/decomp-tools/decomp.py match -v $(FUNC)

# clang-format every file under src/ (tools/decomp-tools/source/clang-format pins the style)
fmt:
	$(SOURCES) -exec clang-format -i {} +

# fail if anything under src/ is not formatted (CI runs this): quietly on all
# cores, and only a failure is run again for its report, one file after another
fmt-check:
	@$(SOURCES) -print0 | xargs -0 -n 8 -P "$$(nproc)" clang-format --dry-run -Werror 2>/dev/null \
	  || $(SOURCES) -exec clang-format --dry-run -Werror {} +

# the checks of the source: format, clang-tidy (tools/decomp-tools/source/clang-tidy), and no more of the forms
# tools/decomp-tools/docs/source-rules.md bans than config/oddscan-budget.json allows. CI runs this one too. A game whose
# src/ clang can't read yet has no .clang-tidy
check-source: lint check-scans

lint: fmt-check
	$(if $(wildcard .clang-tidy),tools/decomp-tools/decomp.py tidy)

# start a function (FUNC=0x... or a random easy todo): pick its file, insert
# saga's body (or a TODO), try to match
new:
	tools/decomp-tools/decomp.py new $(or $(FUNC),random) $(NAME)

# the todo functions most ready to match, and why (N=15; PLAYED=1: only those a play session reached)
next:
	tools/decomp-tools/decomp.py brief --next $(N) $(if $(PLAYED),--played)

# everything known about one function before you start (FUNC=0x...)
brief:
	tools/decomp-tools/decomp.py brief $(FUNC)

# fetch + verify the compiler and the libraries that tools/settings.py names, and wibo, which runs the compiler, into
# $(TOOLCHAIN)/. The sources among the libraries go into src/lib/
vc8:
	python3 tools/decomp-tools/vc8/setup.py $(TOOLCHAIN) --game . $(PARTS)
	python3 tools/decomp-tools/vc8/casefold.py $(TOOLCHAIN) src

# print progress. Reads tracked files only: the same numbers with or without
# an exe
progress:
	tools/decomp-tools/decomp.py progress $(PROGRESS)

# build/todo.md: every named function that is not matched yet, by subsystem
todo:
	tools/decomp-tools/decomp.py progress --todo

SHARED_HOOKS := $(dir $(lastword $(MAKEFILE_LIST)))hooks

# once per clone: pre-commit hook (format + match check) and a submodule that
# follows pull/checkout
hooks:
	git config core.hooksPath $(if $(wildcard tools/hooks/pre-commit),tools/hooks,$(SHARED_HOOKS))
	git config submodule.recurse true

# only for a game on the engine of the LEGO games: $(REFERENCES), to port from.
# Fetches their newest source, again on every run
REFERENCES ?= saga-pc saga
reference:
	@for name in $(REFERENCES); do \
	   dir=build/reference/$$name; \
	   [ -d $$dir/.git ] || git init -q $$dir || exit 1; \
	   git -C $$dir fetch -q --depth 1 https://github.com/opensagadev/$$name HEAD && \
	   git -C $$dir checkout -q --detach FETCH_HEAD && \
	   echo "$$dir: $$(git -C $$dir log -1 --format='%h %s')" || exit 1; \
	 done

# how clangd and other editors read src/, into build/compile_commands.json
editor:
	tools/decomp-tools/decomp.py editor

# once per clone: the hooks, the compiler, the libraries and wibo, and the Python packages of
# tools/decomp-tools/requirements.txt, into .venv/ unless a virtual environment is active
setup: hooks vc8
	[ -n "$$VIRTUAL_ENV" ] || python3 -m venv .venv
	$${VIRTUAL_ENV:-.venv}/bin/python3 -m pip install -q -r tools/decomp-tools/requirements.txt
	$${VIRTUAL_ENV:-.venv}/bin/python3 tools/decomp-tools/decomp.py editor
	@[ -n "$$VIRTUAL_ENV" ] || echo "setup: now run: . .venv/bin/activate"

# --- ghidra: make ghidra-import, ghidra-sync, ghidra and fid -----------------
GAME_MODULE := $(GAME_NAME)
GAME_VERIFY := verify
include $(dir $(lastword $(MAKEFILE_LIST)))ghidra/ghidra.mk

.PHONY: verify check progress todo hooks new next brief diff fmt fmt-check check-source lint vc8 setup reference editor
