# The Ghidra targets of a game's Makefile, which includes this after it has set
#
#   GAME_NAME      what the game calls itself; in lower case it is the Ghidra project's name
#   GAME_MODULE    the name in // FUNCTION: NAME 0x...
#   GAME_EXE       the file name of the program src/ matches, in orig/
#   GAME_VERIFY    the target that checks that file
#   EXE, VC8       the program to import, and the compiler
#
# and which gives `make ghidra-import`, `ghidra-sync`, `ghidra` and `fid`.

# Manual installs: set GHIDRA_INSTALL_DIR to the dir containing ghidraRun and
# support/. A devshell may export ANALYZE_HEADLESS and GHIDRA_RUN directly.
GHIDRA_PROJ      ?= ghidra
GHIDRA_NAME      ?= $(shell echo $(GAME_NAME) | tr A-Z a-z)
ANALYZE_HEADLESS ?= $(GHIDRA_INSTALL_DIR)/support/analyzeHeadless
GHIDRA_RUN       ?= $(GHIDRA_INSTALL_DIR)/ghidraRun
SHARED_GHIDRA    := $(dir $(lastword $(MAKEFILE_LIST)))
SCRIPTS          := $(SHARED_GHIDRA)
STATS             = $(GHIDRA_PROJ)/$(notdir $(EXE)).stats.tsv
# what the repo knows, for the scripts (ghidra_known.py), and the
# pseudo-C ghidra-sync writes of every unmatched function
KNOWN_DIR        := $(abspath build/ghidra)
KNOWN            := $(KNOWN_DIR)/known.tsv
GHIDRA_C         := $(abspath build/ghidra-c)
# the plugin make ghidra loads. Ghidra only searches <module>/lib/<module>*.jar
JAVAC            ?= javac
PLUGIN           := $(abspath build/ghidra-plugin/DecompMatch)
PLUGIN_SRC       := $(wildcard $(SHARED_GHIDRA)plugin/*.java)
PLUGIN_THEME     := $(SHARED_GHIDRA)plugin/decomp.theme.properties
# rewritten only when the Ghidra, the javac or the list of sources changes
PLUGIN_STAMP     := build/ghidra-plugin/inputs
PLUGIN_INPUTS     = $(GHIDRA_INSTALL_DIR) $(JAVAC) $(PLUGIN_SRC)

VC8_VER := 8.0.50727.762
FID_DIR := /fid/vc8/$(VC8_VER)/mt
FIDB    := $(GHIDRA_PROJ)/vc8.fidb
LANG_ID := x86:LE:32:default

# build the project from scratch (read-only on the exe; GUI closed): import and
# auto-analyze $(EXE) with every start src/ knows, FID, then ghidra-sync.
# EXE=<path> imports that program instead (e.g. a donor binary).
ghidra-import: $(GAME_VERIFY) ghidra-check
ifeq ($(notdir $(EXE)),$(GAME_EXE))
	tools/decomp-tools/decomp.py ghidra_known $(KNOWN_DIR)
	$(ANALYZE_HEADLESS) $(GHIDRA_PROJ) $(GHIDRA_NAME) \
		-import $(EXE) -overwrite \
		-scriptPath $(SCRIPTS) -preScript PreAnalysis.java $(KNOWN) \
		-postScript FixBounds.java $(KNOWN)
	[ -f "$(FIDB)" ] || $(MAKE) fid-import fid-build
	$(MAKE) fid-apply
	$(MAKE) ghidra-sync
else
	$(ANALYZE_HEADLESS) $(GHIDRA_PROJ) $(GHIDRA_NAME) \
		-import $(EXE) -overwrite \
		-scriptPath $(SCRIPTS) -preScript PreAnalysis.java \
		-postScript DumpStats.java $(STATS)
endif

# bring the imported project up to date with src/ and the name tables (after a
# pull; GUI closed), and write $(GHIDRA_C)
ghidra-sync: $(GAME_VERIFY) ghidra-check
	tools/decomp-tools/decomp.py ghidra_known $(KNOWN_DIR)
	$(ANALYZE_HEADLESS) $(GHIDRA_PROJ) $(GHIDRA_NAME)/types \
		-import $(KNOWN_DIR)/types.dll -overwrite -noanalysis \
		-scriptPath $(SCRIPTS) -postScript ApplyPdb.java $(abspath $(KNOWN_DIR))/types.pdb
	$(ANALYZE_HEADLESS) $(GHIDRA_PROJ) $(GHIDRA_NAME) \
		-process $(GAME_EXE) -noanalysis \
		-scriptPath $(SCRIPTS) \
		-preScript FixBounds.java $(KNOWN) \
		-preScript ApplyKnown.java $(KNOWN) /types/types.dll \
		-postScript ExportC.java $(KNOWN) $(GHIDRA_C) \
		-postScript DumpStats.java $(STATS)

# open the project in the GUI, with the plugin that colours what src/ matches
# and shows its code (tools/decomp-tools/docs/setup.md)
ghidra: ghidra-check $(PLUGIN)/lib/DecompMatch.jar
	tools/decomp-tools/decomp.py ghidra_status $(PLUGIN)/status.tsv
	GHIDRA_GUI_JAVA_OPTIONS="$$GHIDRA_GUI_JAVA_OPTIONS -Dghidra.external.modules=$(PLUGIN) -Ddecomp.root=$(CURDIR) -Ddecomp.status=$(PLUGIN)/status.tsv \
		-Ddecomp.name=$(GAME_NAME) -Ddecomp.module=$(GAME_MODULE) -Ddecomp.exe=$(GAME_EXE)" \
		$(GHIDRA_RUN) $(abspath $(GHIDRA_PROJ)/$(GHIDRA_NAME).gpr)

$(PLUGIN_STAMP): ghidra-inputs
	@mkdir -p $(@D)
	@echo '$(PLUGIN_INPUTS)' | cmp -s - $@ || echo '$(PLUGIN_INPUTS)' > $@

$(PLUGIN)/lib/DecompMatch.jar: $(PLUGIN_SRC) $(PLUGIN_THEME) $(PLUGIN_STAMP)
	@case "$(CURDIR)" in *" "*) echo "ghidra: the repo's path must not contain spaces" >&2; exit 1;; esac
	@[ -d "$(GHIDRA_INSTALL_DIR)/Ghidra" ] && command -v "$(JAVAC)" >/dev/null \
		|| { echo "ghidra: GHIDRA_INSTALL_DIR or javac is missing: see tools/decomp-tools/docs/setup.md" >&2; exit 1; }
	rm -rf $(PLUGIN)
	mkdir -p $(PLUGIN)/lib $(PLUGIN)/data $(PLUGIN)/classes
	touch $(PLUGIN)/Module.manifest
	cp $(PLUGIN_THEME) $(PLUGIN)/data/
	$(JAVAC) -d $(PLUGIN)/classes \
		-cp "$$(find "$(GHIDRA_INSTALL_DIR)/Ghidra" -name '*.jar' | paste -sd:)" $(PLUGIN_SRC)
	$(patsubst %javac,%jar,$(JAVAC)) --create --file $@ -C $(PLUGIN)/classes .

ghidra-check:
	@command -v "$(ANALYZE_HEADLESS)" >/dev/null && command -v "$(GHIDRA_RUN)" >/dev/null \
		|| { echo "ghidra not found: set GHIDRA_INSTALL_DIR (see tools/decomp-tools/docs/setup.md)" >&2; exit 1; }

# --- Function ID: name the statically linked CRT in the game so it is skipped
fid: fid-import fid-build fid-apply

# 1. every .obj of the static CRT libs becomes a program under $(FID_DIR)
fid-import: ghidra-check
	$(ANALYZE_HEADLESS) $(GHIDRA_PROJ) $(GHIDRA_NAME)$(FID_DIR) \
		-import $(VC8)/lib/libcmt.lib $(VC8)/lib/libcpmt.lib -recursive \
		-preScript FunctionIDHeadlessPrescript.java \
		-postScript FunctionIDHeadlessPostscript.java

# 2. hash them into $(FIDB) and attach it for the analyzer
fid-build: ghidra-check
	$(ANALYZE_HEADLESS) $(GHIDRA_PROJ) $(GHIDRA_NAME) \
		-process $(notdir $(EXE)) -noanalysis -readOnly \
		-scriptPath $(SCRIPTS) \
		-preScript BuildFid.java $(FIDB) $(FID_DIR) vc8 $(VC8_VER) mt $(LANG_ID)

# 3. run only the Function ID analyzer on $(EXE), dump stats again
fid-apply: ghidra-check
	$(ANALYZE_HEADLESS) $(GHIDRA_PROJ) $(GHIDRA_NAME) \
		-process $(notdir $(EXE)) -noanalysis \
		-scriptPath $(SCRIPTS) \
		-preScript ApplyFid.java $(FIDB) \
		-postScript DumpStats.java $(STATS)

.PHONY: ghidra-import ghidra-sync ghidra ghidra-check ghidra-inputs fid fid-import fid-build fid-apply
