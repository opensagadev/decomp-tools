# The engine in every TT Games title

What holds for NuLib, the game framework and the gizmos in more than one game, and where two games differ. Each entry names
the game and the address or file it was seen in: LB1 is LEGO Batman, TCS is LEGO Star Wars: The Complete Saga, LIJ1 and LIJ2
are the two LEGO Indiana Jones games. Before you copy a struct from another game's source, look here whether its layout is the
same; where nothing is said, check the offsets in your own exe.

What is true of one game alone stays in that game's `docs/`, and of one function in its `docs/functions/<address>.md`. The
marks are those of the [compiler notes](../README.md): `[confirmed]`, `[likely]`, `[guess]`, `[open]`.

## Source files

- [confirmed] Three layers, from the `__FILE__` paths in LB1: `nu2api/` is the engine ("NuCore": `nucore` files and memory,
  `nu3d` rendering, `numath`, `gamelib`), `gameapi/` the framework of the LEGO games (AI scripts, cutscenes, the editor,
  terrain, menus), and a folder of the game's own.
- [confirmed] `*_gen.cpp` is the same on every platform, `*_pc.cpp` or a folder `pc/` is the PC's part, `nu*` is engine,
  `Ed*` is the level editor, which is in the retail exe (LB1).
- [confirmed] C and C++ are mixed (`terrain.c` next to `.cpp`, LB1), so C functions need `extern "C"` in headers that C++
  includes. RTTI is off in most files: classes come from vtables and constructors, not from type information.

## Structs that differ between games

| struct | TCS | LB1 | seen in |
|---|---|---|---|
| `AIPATHINFO` | 0x18 bytes | 0x1c, `u32 unk_0x18` at the end | [confirmed] `AISysGetPathPos2` of LB1's Mac build copies 7 dwords |
| `AISCRIPTPROCESS_s` | the names | the same names at other offsets: `action_timer` 0xa0, area 0xa4, `locator` 0xa8, `locator_set` 0xac, `creature_set` 0xb4 | [confirmed] LB1 |
| `GIZMOFNS` | | one slot more, `pre_load_fn` at 0x64 | [confirmed] LB1, `src/gameapi/gizmo_unk.h` |
| `NUAPI` | | 0xf4 bytes, another order: `time` 0x28, `time2` 0x38, `frame_count` 0x44, `NUWIND *` 0x84 | [confirmed] LB1, `nuapi` at 0x00ade648 |
