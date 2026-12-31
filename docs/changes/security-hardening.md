Security: python

- The C library installed on the system is no longer looked for with
  `ctypes.util.find_library`, which ran a compiler, `ld` or `objdump` found in
  `PATH` on Linux (with the rights of a setuid program or one with
  capabilities), read `DYLD_LIBRARY_PATH` and `~/lib` on macOS, and searched
  `PATH` on Windows. The system is only looked at when no copy of the wheel
  loads; on macOS a program with more rights than who started it does not load
  from `/usr/local/lib` if others than root may write in it; and on Windows the
  directory of the library is in the DLL search path of the process only while
  it is loaded ([how the library is found](../../docs/python/install.md#how-the-library-is-found)).
