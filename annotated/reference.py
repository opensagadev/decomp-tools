"""Where the checkouts of saga-pc and saga are that the tools read bodies, names and scores from.

SAGA_PC (TCS PC, our compiler) and SAGA (TCS Android) are the environment variables of these names, or the folders
saga-pc and saga in the game's REFERENCE. In a git worktree without them, those of the main checkout.
"""
import os
from pathlib import Path
import subprocess

import progress

ROOT = progress.ROOT
FOLDER = getattr(progress, "REFERENCE", ROOT / "ref").relative_to(ROOT)
MAIN = Path(subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=ROOT,
                           capture_output=True, text=True).stdout.strip() or ROOT / ".git").parent


def find(variable, name):
    if os.environ.get(variable):
        return Path(os.environ[variable]).resolve()
    return next((path for path in (ROOT / FOLDER / name, MAIN / FOLDER / name) if (path / "src").is_dir()), ROOT / FOLDER / name)


def shown(path):
    """`path` as a message names it: from the checkout."""
    return Path(os.path.relpath(path, ROOT))


SAGA_PC = find("SAGA_PC", "saga-pc")
SAGA = find("SAGA", "saga")
