# Function order

The order in which VC8 puts the functions of one unit into its object, and so into the program. It follows from the
source and from nothing else, so the addresses in the original say where each function was written. Measured on LEGO
Batman (lb1) and on small test files.

## The rule

The compiler takes the functions of a unit in written order. A body in a class counts where the class closes.

- **Round 0.** A function is emitted at once if every function of this unit that it calls, or takes the address of, is
  emitted already. Calls that are inlined count too, and so do calls of `__declspec(noinline)` functions. Otherwise the
  function waits.
- At the end of round 0 come the templates and compiler-made members that call nothing that is still missing.
- **Rounds 1, 2, ...** The waiting functions are gone through again in written order, and each is emitted if all it
  calls is out now. The waiting templates come behind them. Then the next round.
- **At the very end of the unit** are born: templates, compiler-made members (implicit constructors and destructors,
  `scalar deleting destructor`), and bodies in a class that nobody calls directly.
- **Circles.** Where `A` and `B` call each other, the one written last is emitted at once and the other waits.
- **Headers come first.** A helper defined in a header is written where the header is included, above everything in the
  file, so calling it never makes a function wait.

A body is only inlined into functions that are emitted after it. So a call inside a unit goes to an earlier address,
except in a circle, or where what we take for one unit is not one.

## Reading a file from its addresses

- Within one round the addresses ascend in written order.
- A function in round k was written **above** some function of round k-1 that it calls, or it calls a template or
  compiler-made member of round k-1.
- Callers were written above their callees: the original files read from the top down. A file sorted by address is wrong
  for every function that waits.
- A **leaf** (a function that calls nothing of the unit) in a late round is a template member (two classes of the same
  shape are one `template <class T> struct Pool`), or a body in a class, or it calls something in the original that our
  source writes out by hand. Find the small function with that body and call it.
- A compiler-made member or a template among the plain functions before round 1 is, in ours, a function written there or
  a body in a class.
- A function that waits although everything it calls is out in time: the split is wrong, and what we take for one unit
  is two, or two are one.

Moving a function up needs the types and prototypes it uses above it. A changed place can change what gets inlined, so
every function of the file has to be compared again.

## Functions nobody calls

An object also holds functions that nothing refers to, and the linker keeps them (lb1 was linked without `/OPT:REF`).

- Every function that is inlined into a function of the object leaves a copy of its own: a `static` one always, an
  `inline` one or a body in a class once per program, in the first object that has it.
- A constructor in the original that no code calls: a `static T x(1.0f, 0.0f);` with constant arguments that nobody
  reads. VC8 drops the variable and its start-up code and keeps the constructor's copy (lb1 0x528d70, the 16-float
  constructor of `D3DXMATRIX`). A function that nobody calls (`static`, `inline` or in a class) leaves nothing behind,
  the functions it calls included.

## The tool

    python3 tools/decomp.py order src/x.cpp                    the functions out of address order, and why
    python3 tools/decomp.py order src/x.cpp --moves            moves that repair it, and what is left
    python3 tools/decomp.py order src/x.cpp --rounds R1,R2     where each function of the waiting rounds may be written

`R1`, `R2` are the addresses where the rounds start: where functions of ours begin again behind a run of templates and
compiler-made ones. `--rounds` prints `write BEFORE x or y` for a function that can be placed, `ok anywhere` for one that
waits for a template, and `PROBLEM` for one that the rule cannot put into that round with the calls our source has.

## Evidence

Small files compiled with `/O2 /Gy`; each body not shown calls only an external function. `big` is a body too large to be
inlined. [confirmed]

| written | what calls what | emitted |
|---|---|---|
| `b1 b2 b3 b4 z(big)` | `b1`→`b4`→`b2`→`b3`→`z` | `z`, `b3`, `b2 b4`, `b1` |
| `e1 e2 e3 z(big)` | `e1`→`e3`, `e2`; `e2`→`z`; `e3`→`z` | `z`, `e2 e3`, `e1` |
| `r1 m0 r2 rs rc` | `r1`↔`r2`; `rs`→`rs`; `rc`→`r1` | `m0 r2 rs`, `r1 rc` |
| `fp m1 n1 m2 ni z(big)` | `fp` takes `&z`; `n1`→`ni` (`noinline`) | `m1 m2 ni z`, `fp n1` |
| `user m1 small` | `user`→`small`, which is inlined | `m1 small`, `user` |
| `user m1 z`, and a template `twice` | `user`→`twice<int>` | `m1 z`, `twice`, `user` |
| `struct C { C(); ~C(); q() }; m4 C() ~C() m1 z(big)` | `q`→`z`; `m4`→`C`, `~C`, `q` | `C ~C m1 z`, `q m4` |
| `#include` of `helper` (`noinline inline`), then `m1 user m2` | `user`→`helper` | `helper m1 user m2` |

Each group between commas is one round (`twice` ends round 0, and the last row has one group only). In the first row `b2` and `b4` wait twice: in round 1
`b3` comes out, which lets `b2` out in round 2, and `b4` is written below `b2`, so it follows in the same round.

On real code the rule explains 634 of 634 places in four files of lb1, and 922 of 942 in a unit of about 940 functions.
[likely]
