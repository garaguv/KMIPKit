Changed: python-agility

- Breaking: the library installed on the system is looked for in the same places as that of `kmipkit`,
  and only when no copy of the wheel loads. On Windows `PATH` is not searched, nor the directory of
  `kmipkit_c.dll`: name the file with `KMIPKIT_AGILITY_LIBRARY` or
  `load_library(path)` of the package
  ([how the library is found](../../docs/python/install.md#how-the-library-is-found)).
