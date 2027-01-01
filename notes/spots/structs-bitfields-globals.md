# structs, bitfields and globals

Why the compiler does this: [`idioms.md`](../idioms.md).

Bitfield insert sequences, flag words, global-vs-static behaviour and struct layouts that differ from saga.

- [confirmed] **An enum is `int`-sized and signed**, in C and in C++: only an `int` field, local or parameter can become enum-typed
  without another code; an unsigned field changes its comparisons. A constant `>= 0x80000000` of an enum is negative: write such a
  mask as a `#define` with `u` (saga-pc).
- [confirmed] **A bitfield is not a mask**: read-modify-writes narrow to the byte that holds the bit, a field of several bits is stored
  with `xor r, [m]; and r, mask; xor [m], r`, and a signed one is read with `shl`/`sar` (saga-pc, I26).
- [confirmed] **`test byte [x+1], 4` on a flags word** means the source tested a byte (or
  bitfield), not `u32 & 0x400`.
- [confirmed] **`static` globals are not reloaded after float stores**; `extern` ones are.
  If a global is re-read in yours but not in the original, make it `static`
  in its file.
- [confirmed] **Adjacent 1-bit bitfields** set from variables merge into one
  and/or/shl sequence.
- [confirmed] **xor/and/xor on a flag word** is a bitfield assignment: use a bitfield
  struct.
- [confirmed] **`static` on file-local globals** (`BT_bolttype`, fade counters) changes
  load scheduling, struct copies included.
- [confirmed] **Neighbouring globals reloaded after pointer stores** are one struct.
- [confirmed] **`volatile` flags** give register loads (`neg/sbb/neg` for `!= 0`).
- [confirmed] **`mov; shr n; not; test al, 1`** is `~(flags >> n) & 1`.
- [confirmed] **Adjacent bools stored as one word** are a `u16`.
- [confirmed] **A static global with an explicit `p = G;` after a call** keeps the
  reload; `static` also lets `buf->addr` be stored once.
- [confirmed] **Assigning a whole byte to a bitfield** gives the add/xor/and insert.
- [confirmed] **`and word [m], imm8` (66 83)** needs an `i16` field; `u16` or bitfields
  give 66 81.
- [confirmed] **`u32 on = x & 1;` assigned to two bitfields** uses different temps than
  repeating `x & 1`.
- [confirmed] **`if (b) x = 1; if (!b) y = 1;`** extracts a bitfield into a register; one
  `if`/`else` gives a plain test.
- [confirmed] **`bitfield |= (u8)v`** gives the or/xor/and/xor insert.
- [confirmed] **Neighbouring globals with rescheduled stores are one struct** (0xade648, 0xf4 bytes); index a global array directly
  (`((T *)g)[i].f`), not through a local pointer.
- [confirmed] **The global is a file static**: many single-store scheduling, base/index
  swap and `add eax, off` diffs vanish once one global is `static`. The Mac
  nm marks those as local `b`/`d` (curr_dat, LEVELOBJECTMAX,
  pCurrentLoadDataMap, the traffic parse globals).
- [confirmed] **`xor reg,reg` then several stores of it is `memset` of a small struct**,
  even for 8 or 12 bytes; per-field zeros store immediates (0x5f0450, 0x504cf0,
  0x4ab260, 0x6aef70).
- [confirmed] **A vector copied through integer registers is a struct copy**, not
  per-element float assignments (0x667b70, 0x6298a0, 0x524100).
- [confirmed] **`shr 23; test 1` on a flags word is a `u32 : 1` bitfield test**, not a
  local `(flags >> 23) & 1`, when nothing else reads the shifted value (0x5a9840).
