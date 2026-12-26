# third-party libs and per-TU flags

Vendored libraries, compiler flags of single files, and code that cannot be matched from C.

- [confirmed] **Third-party libs** (libvorbis 1.2.0, libogg 1.1.3): match them from the
  original source, in file order, so their own
  custom-convention statics come out right.
- [confirmed] **Per-file flags**: the libvorbis 1.2.0 core
  was built with `/GS-`; vorbisfile.c (libvorbisfile upstream) and libogg
  1.1.3 match with the game's `/GS`.
- [confirmed] **Per-file compiler**: a tiny `lea`/`mov` difference that
  survives every spelling may be VC8 RTM code. 0x00532160 is exact only with c2 14.00.50727.42: compile
  the whole file with it (`msvc8-rtm` in `vc8/toolchain.json`) and check its other functions before sweeping further.
- [confirmed] **Not matchable from C**: the NVIDIA PerfKit `nvpmapi` loader stub at
  0x532820..~0x5329b7 (hand-written asm, `pushal`).
