Changed: rust-agility

- Breaking: `SendAnswer::Failed` has a `&SendFailure` in place of `message` and `connection_lost`. Write
  `SendAnswer::Failed(&SendFailure::from(&error))` with an error of a client, or
  `SendFailure::new("why")` and its fields. `Step::send_once` says which requests are not to be sent again.
