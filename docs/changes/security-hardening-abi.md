Fixed: python, python-agility, java, java-agility, csharp, csharp-agility, node, node-agility

- A library installed on the system is looked for by the name of the package's ABI first
  (`libkmipkit_c.so.2` before `libkmipkit_c.so`), and one of another ABI that was not named is passed
  over for the next: two ABIs installed side by side work, and so does one without the link of
  development.
