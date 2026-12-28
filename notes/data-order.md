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
