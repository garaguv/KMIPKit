Changed: rust, c, java, csharp, cpp, python, go, node

- Silent: Breaking: a key says what it is for when it is made: `create_aes_key(256, KeyPurpose::Encrypt)`, and the same in
  `create_symmetric_key` and in `create_key_pair`; in C, `kmip_create_key_pair_request_set_algorithm` takes the lists of the
  two keys too. Before, the request had no *Cryptographic Usage Mask*, which some servers refuse and others fill as they
  want. A key that wraps is made with `KeyPurpose::Wrap`: **say what you do with it**, as one made to encrypt does not wrap,
  which is known when it is used and not when it compiles. `.usage(mask)` still gives any other. In Rust and in Go they can
  fail before anything is sent, so each has its `?` or its `err`.
