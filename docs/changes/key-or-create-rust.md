Changed: rust-agility

- Breaking: `KeyError::Several` has fields: write `KeyError::Several { message, .. }` in place of
  `KeyError::Several(message)`; `ids` are the objects found.
