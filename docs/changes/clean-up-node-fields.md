Changed: node

- Breaking: in TypeScript, a field of `...Fields` and of `...Options` that is a structure (`GetFields`,
  `EncryptOptions`...) is an `Item` or its own fields, as the requests and the shortcuts take it. A function of the
  program that reads one of those types looks at which it is; what is read from a request is an `Item`, as before.
