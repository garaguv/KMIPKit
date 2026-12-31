Added: c

- `kmip_pool_turn_new`, `kmip_pool_turn_left_ms`, `kmip_pool_turn_take` and `kmip_pool_turn_free` take a connection of a
  pool without waiting in a thread, for a program with a loop of its own: in the same queue, with the same limit and the
  same errors as `kmip_pool_acquire`.
