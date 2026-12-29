Fixed: rust, c, java, csharp, cpp, python, go, node

- With a connection for each request, it is closed too after an answer that cannot be read and a request that cannot
  be written. It stayed open for the next one.
