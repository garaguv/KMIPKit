Changed: java, csharp, cpp, python, go, node

- Breaking: the encoding of a refused request (`Sent.encoding`, `SentRequest.encoding` in Node.js) may be none, when it
  is not known: `Optional<Encoding>` in Java, `Encoding?` in C#, `std::optional` in C++, `None` in Python, a pointer in
  Go, `null` in Node.js. Before, such an error could not be read, or said a value that is not of the enumeration.
