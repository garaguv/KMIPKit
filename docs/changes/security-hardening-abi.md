Fixed: python, python-agility

- A library installed on the system is looked for by the name of the
  package's ABI first (`libkmipkit_c.so.2` before `libkmipkit_c.so`), and one
  of another ABI that was not named is passed over for the next, rather than
  being an error: two ABIs installed side by side work
  ([how the library is found](../../docs/python/install.md#how-the-library-is-found)).
