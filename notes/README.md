# How Visual C++ 2005 generates code

How VC8 (Visual C++ 2005 SP1, `c2.dll` 14.00.50727.762, `/O2 /Gy /GS /MT`) chooses registers, operand order,
instruction order, stack slots, inlining and block layout, and which ordinary source differences move each choice.

A difference is rarely arbitrary. It says that a value in our source has another use count, lifetime or kind than in
the original, or that a statement, local or block is shaped differently, usually a little *before* the first
differing instruction.

Two sets of pages answer two questions. The functions and addresses in the first set are from LEGO Star Wars: The
Complete Saga (saga-pc), those in `spots/` from LEGO Batman (lb1), unless an entry names another game. All
games were built with the same compiler, so a rule from one holds in the others; a struct layout or a name does not.

## Why the compiler does it

- [Registers](registers.md): variables and temporaries, register order, address operands, constants in registers
- [Symbol ids and fragile functions](symbol-ids.md)
- [Registers that survive a call, and the empty hooks](calls-and-hooks.md)
- [x87 code](x87.md): operand order and other float differences
- [Instruction order](instruction-order.md)
- [Stack slots and frame size](stack-frames.md)
- [Inlining](inlining.md), with the marks an inlined helper leaves
- [Function order](function-order.md): which function of a file comes at which address, and what that says about the source
- [Data order](data-order.md): which variable of a file comes at which address, and what that says about its name
- [Returns, guards and loops](control-flow.md): return blocks, shrink wrap, merged tails
- [Source idioms](idioms.md): the catalogue of I and U numbers that `idiomscan` prints

Rules marked *read from c2.dll* were read from the compiler's code generator and confirmed by tracing it under a
debugger; the internal routine names are given so that a rule can be found again. The other rules were measured on
small test functions, one property varied at a time, and checked on real functions.

## What closed a difference

| Your diff shows | Read |
|---|---|
| a few instructions off, above 85% | [near-miss](spots/near-miss.md) |
| a value loaded twice or not, store order, `lea` or indexing, registers swapped | [reloads and addressing](spots/reloads-and-addressing.md) |
| different blocks, extra or shared epilogues, `jcc` sense, `sete`/`sbb` | [branches and returns](spots/branches-and-returns.md) |
| anything on the x87 stack, float constants, `test ah` | [x87](spots/x87.md) |
| arguments in other registers or on the stack, `ret N` | [calling conventions](spots/calling-conventions.md) |
| a call only one side has, unit boundaries | [inlining and units](spots/inlining-and-tu.md) |
| frame size or stack slots | [locals and frame](spots/locals-and-frame.md) |
| a `/GS` security cookie | [gs-cookie](spots/gs-cookie.md) |
| flag words, bitfields, globals, struct layouts | [structs, bitfields, globals](spots/structs-bitfields-globals.md) |
| loop shape, switches, search loops | [loops and switch](spots/loops-and-switch.md) |
| constructors, vtables, EH frames | [classes, vtables, EH](spots/classes-vtables-eh.md) |
| parser tables and callbacks to name | [tables and callbacks](spots/tables-and-callbacks.md) |
| vendored code, flags of one file, code C cannot produce | [third party and flags](spots/third-party-and-flags.md) |
| every function exact, but at other places than in the original | [function order](function-order.md) |
| variables at other places than in the original | [data order](data-order.md) |
| a tool or marker behaving oddly | [tooling](spots/tooling.md) |

Open the one section (`##` heading) that fits your diff, not the whole page. For the last few bytes start with the list
"start here" in [near-miss](spots/near-miss.md).

Each entry there says how sure it is: `[confirmed]` seen in a match or a compiler test, `[likely]` strong evidence,
`[guess]` worth checking, `[open]` not answered.

## The engine

[What holds for the engine in every game, and which structs differ](engine/README.md).

## Working method

1. `whyline <function>` lists each differing spot with the source lines behind our side. Read the **first** spot only;
   later spots are usually the same shift carried forward.
2. Look at the diff class (`diffclass <function>`)
   and the idiom tags (`idiomscan <function>`). The class names the section to read:
   - `registers`: [Registers](registers.md) and [Symbol ids and fragile functions](symbol-ids.md). Classify the swap: `EAX`/`ECX`/`EDX` among themselves is a
     rotation out of step ([Temporaries: the rotation EAX, ECX, EDX](registers.md#temporaries-the-rotation-eax-ecx-edx)); `ESI`/`EDI`/`EBX`/`EBP` among themselves is priority or
     interference ([Variables: priority, then a fixed register order](registers.md#variables-priority-then-a-fixed-register-order)); scratch against callee-saved is a value live across a call on one
     side only, or all three scratch registers busy on one side; same registers with base and
     index exchanged is [Base and index order in an address (U1)](registers.md#base-and-index-order-in-an-address-u1).
   - `stack` or `registers` with every instruction equal except stack offsets, two exchanged loads or
     one exchanged base and index: read the offsets first. The same two offsets exchanged in an `fld`
     pair is operand order, not a slot ([x87 code](x87.md)); `[a+b]` against `[b+a]` is
     [Base and index order in an address (U1)](registers.md#base-and-index-order-in-an-address-u1); stores at entry in another order with equal
     slots is assignment order. Only what is left is a slot question.
   - `stack`: [Stack slots and frame size](stack-frames.md). `registers+stack`: often one local too many or too few ([Two kinds of values](registers.md#two-kinds-of-values) and [Stack slots and frame size](stack-frames.md)).
   - `operands`: branch targets and encodings, mostly block layout ([Returns, guards and loops](control-flow.md)) or an immediate
     replaced by a register ([Constants in registers (U8)](registers.md#constants-in-registers-u8)).
   - `operand-shape`: a memory operand folded on one side (I76), signedness or width (I11, I26).
   - `reordered`: [Instruction order (I4)](instruction-order.md). `structural`: source structure; start with the idiom catalogue.
3. Look for a call or a constant that only one side has: a helper inlined on one side ([Inlining](inlining.md)), a
   callee in another unit ([calls](calls-and-hooks.md), I33, I67), a conversion constant (I64).
4. `c2trace registers|slots|operands <function>` prints the compiler's own decision and what would reverse it.
5. Form one hypothesis from the rule, write that spelling, rebuild the one object and compare.

What a game allows in its source is that game's decision.

## Where to read, by the first difference

The kind of the **first**
differing spot of a function points at a rule:

| kind of the first difference | rule |
|---|---|
| x87 operand order of a commutative pair | [x87 code](x87.md), rules 1 to 3 and [the key](x87.md#the-key) |
| scratch register rotation | [Temporaries](registers.md#temporaries-the-rotation-eax-ecx-edx) |
| x87 stack order (`fxch`, `fld st(i)`, `fmul st(0), st(0)`, pops of dead values) | [Other float differences](x87.md#other-float-differences); [the order of the terms of a sum](x87.md#order-of-the-terms-of-a-sum-which-square-is-multiplied-first) |
| branch layout, return blocks, cross-jump targets | [Returns, guards and loops](control-flow.md); [block layout](control-flow.md#block-layout-which-block-follows-which); [which of two equal tails a jump lands on](control-flow.md#which-of-two-equal-tails-a-jump-lands-on) |
| constant held in a register | [Constants in registers (U8)](registers.md#constants-in-registers-u8) |
| frame size and slot layout | [Stack slots and frame size](stack-frames.md) |
| instruction order of one load, store or test | [Instruction order](instruction-order.md) |
| a value loaded once more or once less | I76, `static` globals, pointer locals ([Instruction order](instruction-order.md)) |
| operand, width or offset | types and signedness (I11, I26; bitfield base type and byte widening in I81) |
| base and index order | [Base and index order in an address (U1)](registers.md#base-and-index-order-in-an-address-u1) |
| push and pop placement, a value split between memory and register | [shrink wrap](control-flow.md#where-ebx-ebp-esi-and-edi-are-pushed-shrink-wrap), [where the saves and restores go](control-flow.md#where-the-saves-and-restores-go-read-from-c2dll-traced), [split variables](registers.md#variables-priority-then-a-fixed-register-order) |
| x87 value stored and reloaded another number of times | [Other float differences](x87.md#other-float-differences) |
| callee-saved register choice | [Variables](registers.md#variables-priority-then-a-fixed-register-order); [where a parameter is loaded](registers.md#where-a-parameter-is-loaded-round-75) |
| memory operand folded on one side | I76 |
| calls only one side makes | [Inlining](inlining.md), or the wrong one of two helpers |
| the `/GS` cookie on one side only | [an array that is never read](stack-frames.md#a-cookie-only-retail-has-an-array-that-is-never-read) |
| padding or argument pops only | [Argument pops](calls-and-hooks.md#argument-pops-when-two-add-esp-n-become-one) |

When every later spot is the same instruction with other registers, one early decision renamed everything
behind it: read the first spot only. Two shapes that are single source causes:
[a member loaded again right after it was stored](instruction-order.md#a-member-loaded-again-right-after-it-was-stored)
and [two adjacent words copied as one structure](instruction-order.md#two-adjacent-words-copied-as-one-structure).

## Build environment

Tested on all of saga-pc, so not a cause of any open difference: `/O2 /Gy /GS /MT` hold for every unit (about
170 option and pragma variants per unit gained nothing); the compiler revision (no retail shape asks for
another); link-time code generation (none: the Rich header lists 199 C and 282 C++ objects of build
50727); a precompiled header (any PCH changes the register-argument convention of static functions and
loses exact functions, so that convention depends on front-end state); wrong types and struct layouts
(under 5% of the differing functions); bitfields against masks, bulk `static`, helper macros, folding
single-use locals and declaration counts in headers. A single function that reacts to a pragma
(`strict_gs_check`, `check_stack`) points at a source cause: a character buffer, a frame of a page or
more.

## Adding to these notes

These pages are the only copy: the games link here. What is true of one game only (a layout, a file boundary, what is
left to do) stays in that game's repository.

Write what you learn under the symptom it explains, with the function it was measured on and the game when it is not
the page's usual one: `[confirmed] ... (saga-pc NuRand)`. One rule stands in one place: link to it from the others. When
a note turns out wrong, fix or delete it, and drop an `[open]` question once it is answered.

Without write access here, open a pull request; a game gets the new notes when it moves to the next tag.
