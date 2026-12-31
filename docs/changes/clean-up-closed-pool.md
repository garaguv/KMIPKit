Changed: java, csharp, cpp, python, go, node

- Silent: Breaking: the counts of a pool that is closed: `size` is the one it had, and `idle`, `in_use` and, in an
  asynchronous pool, `in_flight` are 0. Before, all were 0 in C++ and Go, and an error in the rest. A program that
  learnt from it that the pool was closed asks `is_closed` (`isClosed`, `IsClosed`, `closed`).
