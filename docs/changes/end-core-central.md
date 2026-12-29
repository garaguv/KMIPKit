Fixed: rust-agility, c-agility, java-agility, csharp-agility, cpp-agility, python-agility, go-agility, node-agility

- A central server answers *Response Too Large* to a request with a negative *Maximum Response Size*:
  it was taken as if the request had none.
- A central server refuses an operation that the version of the message does not have in the answer to that
  operation. The whole batch was answered with one error, also what had been done.
