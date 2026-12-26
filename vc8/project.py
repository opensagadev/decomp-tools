"""What a repository tells the shared tools about itself.

    from vc8 import project
    project.setup(root, analysis_args)

`root` is the checkout. `analysis_args(unit)` returns the libclang arguments for one
source file, given as an absolute path. Call it once, before any tool runs.
"""
from pathlib import Path

ROOT = None
analysis_args = None


def setup(root, args):
    global ROOT, analysis_args
    ROOT, analysis_args = Path(root), args
