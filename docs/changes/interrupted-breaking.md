Changed: rust

- Breaking: `Error::Interrupted(of)` takes the place of `Error::Byok { step, hint, error }`. Write `of.message`
  for `step` and `*of.error` for `error`; `error.hint()`, `error.kind()` and `error.cause()` are as they were; `error.is_connection_failure()` is false. What was left
  in the KMS is in `of.left`.
