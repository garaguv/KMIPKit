Fixed: rust, c, java, csharp, cpp, python, go, node

- An answer that says that an operation is pending, without the *Asynchronous Correlation Value* that KMIP
  requires, is an invalid response, and not a refusal of the server: the operation may still be done. A transfer does
  not ask for the object again after one.
