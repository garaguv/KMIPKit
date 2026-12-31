Changed: rust, c, java, csharp, cpp, python, go, node

- Breaking: the key of a blind index is made for a column: `new_key` asks for its context in every language.
  What was `new_key_for` in Rust, `kmip_blind_index_new_key_for` in C and `NewBlindIndexKeyFor` in Go is
  `new_key`, `kmip_blind_index_new_key` and `NewBlindIndexKey` now. A key that opens for any column, which
  `new_key` gave without a context, is made with `new_key_for_any_column` (`newKeyForAnyColumn`,
  `NewKeyForAnyColumn`, `kmip_blind_index_new_key_for_any_column`, `NewBlindIndexKeyForAnyColumn`). Every
  sealed key that is kept opens as before.
