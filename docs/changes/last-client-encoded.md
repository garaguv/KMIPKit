Changed: rust, c, java, csharp, cpp, python, go, node

- Breaking: a message that the program encoded itself is refused, and not sent, with an option of the call that asks
  for something of an answer the library reads: that its identifier is compared (`Match`), or that attributes which
  cannot be read are kept (`Keep`). They were ignored: a check that was asked for was not made. `Off` and `Fail` are
  taken, since they are what is done.
