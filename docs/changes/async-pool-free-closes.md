Fixed: c

- `kmip_async_pool_free` closes the connection of a client that was not given back before it returns. With a
  `kmip_async_transport`, its `close` came later, when the client was freed, though the header said the
  contrary: a program that freed the transport after the pool had it used again.
