Changed: rust, c, java, csharp, cpp, python, go, node, java-spring-boot, csharp-aspnetcore, pkcs11

- Silent: Breaking: a call that waits for a connection of a pool that has them all in use fails with
  `PoolTimeout`, with nothing sent, once 30 seconds pass without any coming back; before, it waited for ever.
  The calls of a long queue that moves do not fail. A program whose calls may each hold a connection for longer
  says a longer `pool_wait`, which is the whole wait, or none (`None` in Rust, a negative time in the other
  languages). An asynchronous pool over a transport of the program waits so too, and
  the transport says another wait: `pool_wait` (`poolWait`, `PoolWait`, `pool_wait_ms` in C, `poolWaitMs`), and in Rust
  `aio::Pool::set_pool_wait`.
