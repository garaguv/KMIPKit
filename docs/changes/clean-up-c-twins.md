Changed: c

- Breaking: one function reads an item (`kmip_item_decode`), one writes it (`kmip_item_encode`), one describes it
  (`kmip_item_describe`), one answers a server (`kmip_respond`) and one opens an asynchronous pool
  (`kmip_async_pool_new`): each takes one argument more, a structure or null, for what the names in `_naming`, `_with`,
  `_within` and `_open` took, and those are gone. The limits are in a `kmip_reading`, and the time and the limits of an
  answer in a `kmip_responding`, both new. As before, TTLV has no limit of size without a `kmip_reading` (null); with
  `KMIP_READING_INIT` it has 16 MiB. One that is `{0}` is an error.
