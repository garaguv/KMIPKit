Changed: java, python, node, node-agility

- Breaking: a native library of another binary interface is always refused: the system property
  `kmipkit.library.checkAbi`, `load_library(check_abi=...)` and `loadLibrary(path, { checkAbi })` are gone. Use the
  library of the same release.
