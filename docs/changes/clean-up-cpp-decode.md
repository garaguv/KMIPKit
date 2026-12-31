Changed: cpp

- Breaking: `Item::decode_with` and `Item::decode_within` are gone: `Item::decode(encoding, bytes, limits)` takes a
  `DecodeLimits`, `{.max_message_size = ..., .max_depth = ..., .max_message_items = ...}`.
