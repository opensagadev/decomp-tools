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
- **Circles.** Where `A` and `B` call each other, one of them is emitted without waiting for the other. See below.
- **Headers come first.** A helper defined in a header is written where the header is included, above everything in the
  file, so calling it never makes a function wait.

A body is only inlined into functions that are emitted after it. So a call inside a unit goes to an earlier address,
except in a circle, or where what we take for one unit is not one.

## Circles

`A` calls `B` and `B` calls `A`. One of the two waits for the other, which comes out first. The one that waits is the
one through which the **last written** function enters the circle: the one it calls, or itself if it is `A` or `B`. So
for `A` before `B`, write every other caller of `A` above `B`, which leaves `B` itself as the last one.

Seen on lb1's 0x6b70e0 (`AIMoveInstruction`) and 0x6b71b0 (`AIFormationFollow`). `B` came out too early, wherever it was
written, for as long as a third function that calls `A` (0x6bc3e0) stood below it. With 0x6bc3e0 above both and `B`
right before 0x6b7330 the order is the original's. [confirmed on this pair, by some 30 trials]

That settles the order of the two only. For both to come out in a later round, `A` also has to stand above a function
outside the circle that it calls.

## Members of templates

Proven on a unit with a list template and six users of it (lb1, 0x590bc0..0x593450, 122 functions in order).
[confirmed]

- The used members of a template that call nothing missing come at the end of round 0, grouped by class: the classes in
  the order in which they were instantiated, the members of one in the order in which the class declares them. Deriving
  from `List<A>` instantiates it, so the order of two such declarations is the order of the two groups.
- A member that only another member's body needs is found in a second pass and comes behind all groups (0x591f00).
- A member that calls something late comes at the end of the round in which that is out (0x592570).
- An implicit `operator=` stands where the first function using it is written, even when that is an inline function that
  is never emitted itself. An implicit constructor does the same with a constructor in a class.

## Units compiled without `/O2`

The rule above is the optimiser's (`/Og`, part of `/O2`). It is the option on the command line that counts:
`#pragma optimize("", off)` changes the code of a function but not the order. Found in five files of lb1
(0x58f650..0x590b90 and 0x73bb90..0x73cad0), where every function already matched with the pragma. [confirmed]

- With `/Od` the compiler streams: functions come out in written order whatever they call, and nothing waits.
- Each function is followed by the inline functions, members and header statics it is the first to use, depth first.
- Start-up functions of globals (`??__E`) come last, in the order of the globals, each followed by what it uses first. A
  file whose only globals come from a header therefore **ends** with the header's helper, where `/O2` puts it first.
- Without `/Gy`, plain functions and statics share one section, and the inline functions and members follow behind it.

How to spot one: functions that match only unoptimised, callees above and below their callers without any rounds, small
inline getters each behind the function that calls them, and start-up functions with a frame (`push ebp`) where those of
other files have none. Several copies of one header helper inside such a range are the ends of several files.

Stack slots follow from the names of the local variables in such code, so a slot that differs is fixed by renaming. An
intrinsic such as `strlen` stays a call under `/Od` unless `#pragma intrinsic` asks for it.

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

## Later rounds were written in between

The functions of a later round stand at higher addresses, but they were not written further down. Each was written above
at least one of the functions it calls, so somewhere among the functions of the rounds before. Putting a round's
functions below everything else, as the addresses suggest, makes them come out in round 0. [confirmed: lb1's
AIBugPit.cpp, 481 functions]

- `--rounds` prints the range each one may stand in. Take them from the last to the first, each as low as its range and
  the one behind it allow.
- An empty or tiny function in a late round has usually lost a call that was inlined and left nothing: look for a
  function further down that does the same thing, or does nothing.
- A symbol list of another build of the game shows the written order too, if its compiler does not hold functions back.
  lb1's Mac build lists the bug pit's functions much as they were written, with their names. [likely]

## Constructors, destructors and virtual functions

Where a class's members come out says how they were written. From small test files with all 72 spellings of a constructor
and a destructor, and the filter classes of lb1 (0x7293a0..0x7294a0, 0x734d90..0x738b20). [confirmed]

- A virtual function, constructor or destructor **that nothing has used yet** when the compiler reaches it waits a round,
  even if it calls nothing. A vtable counts as a use only once a constructor that sets it is compiled.
- An **implicit** constructor or destructor is written at the first function that uses it (`new X`), not at the class.
- `virtual ~D() {}` in the class, or an inline destructor above the constructor: `scalar deleting destructor` comes
  directly behind the constructor and `~D`. With an implicit destructor, or one written out of the class, it comes a
  round later.
- The pattern "constructor and `~D` of each class in turn, then all `scalar deleting destructor`s together": both are
  implicit in the derived class, the base has its destructor in the class, and one function creates all of them.
- A constructor and destructor that wait together, behind later functions, though they call nothing: both are bodies in
  the class, and the class is used later on. So is a virtual function in that place (lb1 0x7080d0, 0x72a110, 0x72a170).
- The compiler puts the `scalar deleting destructor` where the first `delete` stands, so its place names that function.
- Members of a class template with the body in the class come out in round 0, those defined below the class one round
  later.

## Calls that leave nothing behind

`if (0) f();` still counts as a call: it makes the caller wait and gives a `static f` its own copy. The original has
such places (a debug switch, an empty function), and we can only guess where.

- The dead call has to stand in a function written **after** `f`. Written before it, the caller waits a round. Almost
  every small function that was late for no visible reason in lb1's 3D unit had such a guessed call. [confirmed]
- A call to an empty function is dropped if that function is out already, and kept if the caller came out first in
  round 0. [likely]

## Looking for what is wrong

- A round's functions are in written order too. So a function's callees in the round before give the last place where it
  can be written, and its neighbours in its own round give the first.
- If that place drags unrelated functions into the wrong file, the callee is wrong, not the place.
- Functions that change when a declaration or a header is added or removed react to the number of open header files as
  well. Try removing an include that is not used before adding one that might have been. [likely]

## Functions nobody calls

An object also holds functions that nothing refers to, and the linker keeps them (lb1 was linked without `/OPT:REF`).

- Every function that is inlined into a function of the object leaves a copy of its own: a `static` one always, an
  `inline` one or a body in a class once per program, in the first object that has it.
- A constructor in the original that no code calls: a `static T x(1.0f, 0.0f);` with constant arguments that nobody
  reads. VC8 drops the variable and its start-up code and keeps the constructor's copy (lb1 0x528d50, the 16-float
  constructor of `D3DXMATRIX`). A function that nobody calls (`static`, `inline` or in a class) leaves nothing behind,
  the functions it calls included.

## The tool

    python3 tools/decomp-tools/decomp.py order src/x.cpp                    the functions out of address order, and why
    python3 tools/decomp-tools/decomp.py order src/x.cpp --moves            moves that repair it, and what is left
    python3 tools/decomp-tools/decomp.py order src/x.cpp --rounds R1,R2     where each function of the waiting rounds may be written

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

On real code the rule explains every place in a unit of 1,292 functions (lb1 0x6fce40..0x73bb80), and 634 of 634 places
in four smaller files. [confirmed]
