Changed: cpp

- Breaking: `Item::decode_with` and `Item::decode_within` are gone: `Item::decode(encoding, bytes, limits)` takes a
  `DecodeLimits`, `{.max_message_size = ..., .max_depth = ..., .max_message_items = ...}`.
- Silent: Breaking: the `{}` of `Item::decode(encoding, bytes, {})` is a `DecodeLimits`, with which TTLV has at most 16 MiB;
  it was no names, and TTLV of any size. Write `Item::decode(encoding, bytes)`. With `nullptr` there it does not compile.
