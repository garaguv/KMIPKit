Added: rust, c, java, csharp, cpp, python, go, node

- A whole message, its header and its batch items are types with named fields in every language, as in Rust:
  `RequestMessage`, `ResponseMessage`, `RequestHeader`, `ResponseHeader`, `RequestBatchItem` and `ResponseBatchItem`. Each
  is written as an item and read from one, such as the one a request hook is given, in the version that its header says.
  The library writes *Batch Count* and refuses a message whose count is not that of its batch items.
- In Rust these types are an `Item`, so that each can be written and read on its own.
- A request of an operation of KMIP whose payload has the *Request Payload* in it again is refused before it is sent, also
  if it is sent with `send_operation` or in a batch: no server could read it.
- A result that is *Operation Failed* and has no *Result Reason*, which KMIP requires, is read and is an error to write.
