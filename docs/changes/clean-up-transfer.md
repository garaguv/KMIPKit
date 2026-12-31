Changed: c, java, csharp, cpp, python, go, node

- Silent: Breaking: a transfer moves what it is told: `everything`, which is new (Go had it), or `only` a list. One that
  says neither, or both, is an error of the kind `InvalidArgument`, and neither server is asked: before, it moved
  all that the client could see, and in Go nothing. Say `everything = true` to move all. In Java, C#, C++ and
  Node.js the options are not optional any more.
