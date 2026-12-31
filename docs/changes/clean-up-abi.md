Changed: c, c-agility

- Breaking: the binary interface of the library, and that of crypto-agility, is number 3 (`KMIP_ABI_VERSION`,
  `KMIP_AGILITY_ABI_VERSION`), and the libraries `libkmipkit_c.so.3` and `libkmipkit_agility_c.so.3`
  (`libkmipkit_c.3.dylib` on macOS): build the program again with these headers. A program that loads the
  library by itself, without its number in the name of the file, has to look at `kmip_abi_version()` before anything
  else: some functions have the name of before and other parameters, and nothing else tells it.
