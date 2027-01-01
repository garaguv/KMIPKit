Changed: rust

- Breaking: `TransferOptions` begins with what is moved: `TransferOptions::everything()` where it was
  `TransferOptions::new()` or `TransferOptions::default()`, which are gone, or `TransferOptions::only(ids)` where it was `TransferOptions::new().only(ids)`.
