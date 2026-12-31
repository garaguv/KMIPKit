Fixed: rust

- `aio::Pool::close_and_wait` did not end while the program had every connection of the pool and another call waited for
  one: that call fails with `PoolClosed`.
