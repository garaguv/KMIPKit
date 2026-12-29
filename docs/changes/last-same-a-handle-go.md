Fixed: go

- `ClientOver` and `AsyncPoolOver` let go of a transport that is refused for its `Encoding` or its
  details of TLS. It was kept until the program ended.
