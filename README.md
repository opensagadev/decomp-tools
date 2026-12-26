# decomp-tools

Tools that several opensaga decompilations use. Each game keeps its own tools and its
own symbol map in its own repository; only what does the same job everywhere lives here.

| folder | for | what |
|---|---|---|
| `vc8/` | games built with Visual C++ 2005 | tools that look at one function and change it |
| `notes/` | the same games | what is known about that compiler, and the catalogue `idiomscan` reads |
| `report/` | every game | `matching_diff.py`: a pull request comment from two `matching.json` files |

| `vc8/` tool | says |
|---|---|
| `diffclass` | what kind of difference a function has: registers, stack, order, structure |
| `whyline` | each differing spot with the source line behind it |
| `idiomscan` | the entries of `notes/idioms.md` that may explain each spot |
| `c2trace` | how the compiler chose registers, stack slots and operand order |
| `mutate`, `rewrite` | source variants of one function; other tools import them |

## Use

A game pins this repository as a submodule, `tools/decomp-tools`, and describes itself in one file, `tools/decomp.py`:

```python
import vc8
from vc8 import project

class MyGame(project.Game):    # vc8/project.py says what each method returns
    ...

sys.exit(vc8.run(MyGame()))
```

After that every game runs a tool the same way:

    python3 tools/decomp.py whyline SomeFunction
    python3 tools/decomp.py c2trace registers SomeFunction

`report/matching_diff.py` needs no such file: `python3 report/matching_diff.py OLD.json NEW.json`.

Needs Python 3.10 with `capstone` and `libclang`. `c2trace` also needs `gdb` and a 32-bit Wine or
[wibo](https://github.com/decompals/wibo). The compiler and the original game are not part of this repository.

## Test

    python3 -m unittest discover -s tests -t .

The tests need neither the compiler nor a game.

## Credit

Written for [saga-pc](https://github.com/opensagadev/saga-pc) and extended in
[lb1](https://github.com/wasdhjklxyz/lb1). GPL-3.0, like both.
