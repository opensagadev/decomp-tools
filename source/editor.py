"""Write build/compile_commands.json, from which clangd and other editors read how each file is compiled.

    python3 tools/decomp-tools/decomp.py editor

Each file gets the flags the other tools here parse it with (Project.analysis_flags). clangd finds the file by itself.
"""
import argparse
import json

from . import project

GAME = project.current
ROOT = GAME.root


def commands():
    return [{"directory": str(ROOT), "file": str(ROOT / name),
             "arguments": ["clang", *GAME.analysis_flags(), *GAME.analysis_language(name), "--", str(ROOT / name)]}
            for name in (path.relative_to(ROOT).as_posix() for path in project.source_files(ROOT, (".c", ".cpp", ".h")))]


def main(argv=None):
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args(argv)
    path = ROOT / "build/compile_commands.json"
    path.parent.mkdir(exist_ok=True)
    found = commands()
    path.write_text(json.dumps(found, indent=1) + "\n")
    print(f"editor: {len(found)} files -> {path.relative_to(ROOT)}")
    return 0
