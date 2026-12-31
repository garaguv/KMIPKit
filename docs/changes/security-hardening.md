Changed: python

- Breaking: the C library installed on the system is looked for by its file name only: on Linux where
  the system's loader looks, on macOS in `/usr/local/lib`, and on Windows next to `python.exe` and in
  `System32`. `PATH` on Windows, and `~/lib` and the directory of Homebrew on macOS, are not searched:
  name a library that is there with `KMIPKIT_LIBRARY` or `load_library(path)`. The library of a wheel
  goes first, as before
  ([how the library is found](../../docs/python/install.md#how-the-library-is-found)).
- Breaking: on Windows the directory of the library is in the DLL search path of the process while it is
  loaded, and is taken out after. Name a `kmipkit_agility_c.dll` that is beside it with
  `KMIPKIT_AGILITY_LIBRARY`, and any other DLL of that directory by its whole path.
