# Data order: which variable of a file comes at which address

Code can match in every byte while the variables behind it lie elsewhere. Where VC8 puts a file's variables follows
from the source, so the addresses in the exe say in which order a file defined them, how, and sometimes what they were
called. Measured on small test files and checked on LEGO Batman (Steam build).

## The order inside `.bss`

Three groups, one after the other `[confirmed]`:

1. variables without an initialiser (`int a;`, statics too), sorted by a hash of the name;
2. variables with a zero initialiser (`int a = 0;`, `S s = {0};`), in definition order;
3. variables a constructor fills at run time, sorted by the same hash, the other way round.

Everything is padded to 4 bytes, 8 for a type with a `double` or a 64-bit integer in it. So when the hash of a made-up
name puts a variable at the wrong place, `= 0` and the exe's order fix it. Uninitialised variables of a `.c` file
are common symbols, which the linker places.

`.data` holds the initialised variables in definition order, behind them the constructed ones whose constructor was
folded to constants.

## Float constants: a literal or a named one

A function can match while its constant lies elsewhere. A literal is `__real@xxxxxxxx`, one copy for the whole exe,
at the first object that has it. `static const f32 kName = 0.5f;` is the file's own copy, in `.rdata` among the
file's other constants. So a function whose original reads a value at an address of its own had a named constant.

VC8 keeps one copy per 4-byte value and file, and the first plain read decides which `[confirmed]`:

- a named constant is read first: every later literal of that value in the file reads the named one too;
- a literal is read first: the named one is never read, and every read goes to `__real@`.

So one name at the file's first read of the value moves all of them, also those still written as literals (LB1
`batman/unk_004782f0.cpp`: 0.5 at `0x85898c`). An argument (`s(0.5f)`) is a read too. A value the compiler folds into
another is none: `x * (double)0.5f` reads the 8-byte `__real@3fe0000000000000`. Named constants no code reads still
take their 4 bytes in the original (`0x85f67c`, 0.6), so a gap between two of them is no sign of a wrong order.

## The hash

Read from `c1xx.dll`: the hash of the name table, over the plain name (`counter`, not `?counter@@3HA`).

```python
import struct


def bucket(name):
    def step(x, value):
        x = (x + value) * 0x401 & 0xFFFFFFFF
        return x ^ x >> 6

    data = name.encode()
    whole = len(data) // 4 * 4
    x = 0xB170A1BF
    for at in range(0, whole, 4):
        x = step(x, struct.unpack_from("<I", data, at)[0])
    for char in data[whole:]:
        x = step(x, char)
    x = (x * 0x19660D + 0x3C6EF35F) & 0xFFFFFFFF
    return (x >> 16 ^ x) & 1023
```

- Group 1 is sorted by `bucket(name)`, lowest first. In one bucket the variable defined last comes first.
- Group 3 is sorted by `min(bucket(name), bucket(name + "$initializer$"))`, highest first: the compiler adds a second
  symbol for the initialiser and the variable is taken when the first of the two turns up.

Neither the type nor the other variables of the file matter `[confirmed]`.

## Testing a name

The order of groups 1 and 3 is evidence for names. LEGO Batman has seven constants in a header that some objects
construct at run time. In the exe they lie in the order Z axis, zero, down, identity matrix, Y axis, X axis, up. The
names of the Mac build (`VuVec_X`, `VuVec_Y`, `VuVec_Z`, `VuVec_Up`, `VuVec_Down`, `VuVec_Zero`, `VuMtx_Identity`) have
the keys 470, 476, 746, 401, 609, 671 and 508: exactly that order, by chance once in 5,040 `[confirmed]`. The names we had
made up gave another one. A single variable proves nothing, a handful in the right order does.
