Changed: java, csharp, cpp, python, go, node

- Breaking: a call over a transport of the program fails with the kind of the library's error
  that the transport throws, if it is one a connection fails with: out of time, of
  TLS, of HTTP, or an answer that is not KMIP; and as out of time with the time-out of the
  language or of its standard library, as in Rust. It was a lost connection whatever the
  transport threw, and any other error still is.
