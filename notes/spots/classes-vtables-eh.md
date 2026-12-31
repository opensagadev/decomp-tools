# C++ classes, vtables and EH

Why the compiler does this: [`idioms.md`](../idioms.md).

Constructors, destructors, vtable layout, virtual calls and EH frames.

- [confirmed] **Vtables point at incremental-link `jmp` thunks**: a plain pointer search
  finds nothing; lb1's `vtable ADDR` resolves them. Pair the
  slots with the Mac inline emission order to name a class's inline
  virtuals.
- [confirmed] **Make the class polymorphic**: calls through `void **vtable` casts
  schedule differently from real virtual calls.
- [confirmed] **A constructor gets an EH frame** unless its callees are `extern "C"`
  (or otherwise known not to throw).
- [confirmed] **Overloaded virtuals are laid out in reverse declaration order.**
- [confirmed] **An `align(16)` member** pads the vfptr out to 0x10.
- [confirmed] **A user-defined `operator=`** gives fld/fstp copies and can move a loop's
  base-pointer offset (VuVec).
- [confirmed] **A non-polymorphic base's ctor** stores before the vfptr.
- [confirmed] **Compiler-generated functions** (scalar/vector deleting destructors) have
  no source line: annotate them reccmp-style with the name on the line,
  next to the class's other methods:
  ``// SYNTHETIC: LEGOBATMAN 0x005a3c10 FadeBase::`scalar deleting destructor'``
  (the class needs a `virtual ~X()`; slot 0 of its vtable is the address).
- [confirmed] **Deleting destructors can sit far from their class's dtor** (BaseThing's
  at 0x592380); lb1's `sdd` lists slot 0 of every RTTI vtable.
- [confirmed] **In a ctor, a field store after the vptr** comes from the derived ctor
  body; before the vptr, from a base-ctor initializer.
- [confirmed] **A derived constructor with one parameter fewer than its base** passes a literal
  for the last one: `ret 0x18` and a `push 0` before the base call (0x007a06b0, 0x007a06f0,
  0x005896c0, 0x0058a410). Drop the argument at every `new` site too.
- [confirmed] **A scalar deleting destructor is only emitted in TUs that use the vtable**
  (a ctor or an out-of-line dtor); annotate it in the ctor's file even when
  it sits far away (0x729a80).
- [confirmed] **A state store before a member's destructor runs** (`mov byte [esp+N], 0`, then
  the inlined or called destructor) means that destructor is not `throw()`. Declaring it
  `throw()` drops the store, and drops the whole EH frame when nothing else needs one
  (0x006a05f0: 126 bytes against 70; 0x0079cc50 loses only the store).
