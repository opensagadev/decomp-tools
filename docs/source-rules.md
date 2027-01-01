# Source rules

The rules for how source is written, the same in every game. Other documents link here and do not restate them.

1. **Write what plausibly was the original** and compiles to identical code. When a function differs, find out why instead of
   coaxing the compiler. Filler, a form that only makes the bytes match, is allowed where nothing else does, and a comment marks it
   as a guess: `// Filler: ...`. Otherwise the function stays inexact.
2. **Names need evidence**: a string, RTTI, a symbol of another release, the byte match of a related game. Without it the name carries
   the address: `FUN_<address>`, `g_unk<address>`, `SetUnk0095e230`. The checks read the address out of it.
3. **Declare only the struct fields you have evidence for** and pad the rest: `unsigned char pad_04[0x24]`.
4. **Files follow the original**: the `__FILE__` strings in it (`docs/mapping/linkmap.md` in the game), then the neighbours in
   address order. If nothing says which file, use `unk_<address>.cpp`.

Everything else is checked: format, clang-tidy and limits on forms such as pragmas, inline assembly, `volatile` in a function,
`noinline` and `__forceinline`. [ci-checks.md](ci-checks.md) says what the messages mean.
