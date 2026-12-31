Changed: cpp-agility

- Breaking: `AnyRequest`, the request of a `Step`, may be a `QueryRequest` too, which `key_or_create_steps`
  asks for: a visitor that has a case for each request needs one more.
