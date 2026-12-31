Changed: c

- Breaking: one function reads an item (`kmip_item_decode`), one writes it (`kmip_item_encode`), one describes it
  (`kmip_item_describe`), one answers a server (`kmip_respond`) and one opens an asynchronous pool
  (`kmip_async_pool_new`): each takes one argument more, a structure or null, for what the names in `_naming`, `_with`,
  `_within` and `_open` took, and those are gone. The limits are in a `kmip_reading`, and the time and the limits of an
  answer in a `kmip_responding`, both new. TTLV has no limit of size if there is no `kmip_reading`, and has 16 MiB with
  one of zeros, as before.
