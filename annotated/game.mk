# The commands of every game. What only one needs is in its tools/extra.mk.
#
# The game's own values are in tools/settings.py. commands.mk says what a Makefile may set.
SHARED_ANNOTATED := $(dir $(lastword $(MAKEFILE_LIST)))

all: build

include $(SHARED_ANNOTATED)commands.mk

build: link

# link src/ into build/$(GAME_EXE). What src/ still lacks gets a stand-in, so it starts but does not play
link:
	tools/decomp-tools/decomp.py link

# what `make link` made and compiled; the compiler and the downloads stay
clean:
	rm -f build/*.obj build/*.d build/*.lib build/*.pch $(addprefix build/$(basename $(GAME_EXE)),.exe .map .pdb)

# before every commit: format, update config/symbols.csv, check against the hashes
# as CI does (matching.json), compare with the exe, and write the numbers into
# README.md and docs/badges/
proof: hooks
	@$(MAKE) --no-print-directory fmt
	@if [ -f "$(EXE)" ]; then set -ex; tools/decomp-tools/decomp.py symbols; tools/decomp-tools/decomp.py retail; \
	 else echo "proof: no $(EXE), which symbols and retail read: config/symbols.csv is left as it is"; fi
	tools/decomp-tools/decomp.py results
	@if [ ! -f "$(EXE)" ]; then echo "proof: no $(EXE), so nothing was compared with it"; \
	 elif tools/decomp-tools/decomp.py match > build/match.log 2>&1; then tail -1 build/match.log; \
	 else grep -E "^(DIFF|MISS|  wrong)" build/match.log || tail -20 build/match.log; exit 1; fi

# compile every function in src/ and diff it against the original (FUNC=0x... for one)
match:
	tools/decomp-tools/decomp.py match $(FUNC)

# after a rename, a move or a new function: bring config/symbols.csv up to date from
# src/. SET="0x... name" gives a new function or variable its address
symbols:
	tools/decomp-tools/decomp.py symbols $(if $(SET),--set $(SET))

check-scans:
	tools/decomp-tools/decomp.py oddscan --check
	tools/decomp-tools/decomp.py floatlit --check

# with the exe: regenerate every tracked file that is derived from it, from
# ghidra's dump or from src/ (tools/decomp-tools/docs/manifest.md has the list). No change
# afterwards = nothing was stale; otherwise commit what changed. REFRESH_NAMES in
# tools/extra.mk: a target there that writes a list of NAME_LISTS, from functions.tsv
refresh: verify
	@mkdir -p build
	@if [ -f "$(STATS)" ]; then tools/decomp-tools/decomp.py progress --functions "$(STATS)"; \
	 else echo "refresh: no $(STATS) (make ghidra-import), config/functions.tsv left as it is"; fi
	$(if $(REFRESH_NAMES),@$(MAKE) --no-print-directory $(REFRESH_NAMES))
	tools/decomp-tools/decomp.py retail
	@if [ -z "$$(git ls-files config/sagapc-names.csv)" ]; then :; \
	 elif [ -d build/reference/saga-pc ]; then tools/decomp-tools/decomp.py sagapc_match --names; \
	 else echo "refresh: no build/reference/saga-pc (make reference), its names left as they are"; fi
	tools/decomp-tools/decomp.py linkmap > build/linkmap.md && mv build/linkmap.md docs/mapping/linkmap.md
	tools/decomp-tools/decomp.py progress --refresh
	@[ ! -f config/link.tsv ] || tools/decomp-tools/decomp.py linkstat
	tools/decomp-tools/decomp.py results
	@git status --short -- config docs README.md matching.json

# once, in a new repository from the template: EXE is the original program, NAME a short
# name for the project, TITLE the game's full name (README.md). COMPILER=vc71 or another name in
# tools/decomp-tools/vc8/compilers.py, where the exe does not say it right
init:
	@[ -f tools/init.py ] || { echo 'init: this repository has its game already'; exit 1; }
	@[ -n "$(NAME)" ] && [ "$(EXE)" != "res/orig/$(GAME_EXE)" ] || { echo 'Usage: make init EXE=/path/to/Game.exe NAME=SHORTNAME TITLE="Full name" [COMPILER=NAME]'; exit 2; }
	env -u EXE python3 tools/init.py "$(EXE)" "$(NAME)" --title "$(TITLE)" $(if $(COMPILER),--compiler "$(COMPILER)")

.PHONY: all build link clean init proof match symbols check-scans refresh
