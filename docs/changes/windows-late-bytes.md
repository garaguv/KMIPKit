Fixed: rust, c, java, csharp, cpp, python, go, node

- On Windows, a connection of a listener goes on when bytes arrive just as one of its waits
  ends: `serve` and `receive` could end there with "Overlapped I/O operation is in progress".
  A client whose answer comes just as its time ends says that it timed out.
