Fixed: rust

- `Error::nothing_was_sent` is false of an `io::Error` of a transport of the program, whatever its kind. Of
  *connection refused* and *not found* it was true, and a batch could be sent again after an answer that was
  not found. It is still true of a connection that the library could not open.
