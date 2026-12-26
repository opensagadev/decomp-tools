# decomp-tools

Tools that several opensaga decompilations use. Each game keeps its own tools and its
own symbol map in its own repository; only what does the same job everywhere lives here.

| folder | for | tools |
|---|---|---|
| `vc8/` | games built with Visual C++ 2005 | `mutate`, `rewrite`: source variants of one function, found with libclang |

## Use

A repository pins this one as a submodule and tells it about itself once:

```python
from vc8 import mutate, project

project.setup(ROOT, analysis_args)  # vc8/project.py says what the two are
```

Needs Python 3.10 and `libclang`.

## Test

    python3 -m unittest discover -s tests -t .

## Credit

Written for [saga-pc](https://github.com/opensagadev/saga-pc) and extended in
[lb1](https://github.com/wasdhjklxyz/lb1). GPL-3.0, like both.
