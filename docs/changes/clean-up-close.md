Changed: rust, c

- Breaking: `close` of a pool is `close_now` (`kmip_pool_close_now`, `kmip_async_pool_close_now`), which does the same:
  it does not wait for the calls under way. `close_and_wait` waits, as before. In the other languages `close` waits, and
  so the two of them say here what they do.
