"""The variables of src/ that no C or C++ file defines, such as the tables of compiled shaders.

A game's match.py that has made() names them: [(address, name, unit, data)], with the linker's name, the file under src/ that
the variable is made of, and its bytes as made from it, or None where what makes them is not installed. The symbol file has
their size and file, `retail` writes their hashes, and `verify` compares them like the variables that src/ defines, but only
where they can be made.
"""
from functools import lru_cache
from typing import NamedTuple


class Made(NamedTuple):
    address: int
    symbol: str
    unit: str
    data: bytes | None


@lru_cache(maxsize=1)
def items():
    import match
    return [Made(*item) for item in getattr(match, "made", list)()]


def why_not(item, hashes):
    """None if the bytes are the original's, or can't be made here, else why not. hashes: compare/recorded.py's"""
    from compare import recorded
    if item.data is None:
        return None
    wanted = hashes.get((item.address, len(item.data)))
    if not wanted:
        return f"{len(item.data)} B; the original's has no hash of that length (tools/decomp-tools/decomp.py retail)"
    return None if recorded.digest(item.data) == wanted else "not the original's bytes"
