Changed: c

- The header says that the `close` and the `tls_details` of a `kmip_async_transport` must not wait for a lock that the
  thread in `kmip_async_pool_free` holds, which waits for them.
