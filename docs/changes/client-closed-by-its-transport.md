Fixed: go, cpp

- A client of an asynchronous pool that is closed by its own transport no longer waits for ever: in the `Close` of the
  transport (`close` in C++) it does nothing, since it is being closed already, and in its `TLSDetails`, while the
  client asks it, `Close` is an error in Go, as it was in C++.
