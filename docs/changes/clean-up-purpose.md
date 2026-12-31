Changed: rust, c, java, csharp, cpp, python, go, node

- Silent: Breaking: a key says what it is for when it is made: `create_aes_key(256, KeyPurpose::Encrypt)`, and the same in
  `create_symmetric_key` and in `create_key_pair`; in C, `kmip_create_key_pair_request_set_algorithm` takes the lists of the
  two keys too. Before, the request had no *Cryptographic Usage Mask*, which some servers refuse and others fill as they
  want. A key that wraps is made with `KeyPurpose::Wrap`: **say what you do with it**, as one made to encrypt does not wrap,
  which is known when it is used and not when it compiles. `.usage(mask)` still gives any other, and so does a
  usage said in any other way, that of both keys of a pair too. In Rust and in Go they can
  fail before anything is sent, so each has its `?` or its `err`.
- Silent: Breaking: an AES key made with `KeyPurpose::Wrap` says how it wraps, AES Key Wrap with padding, in its *Cryptographic
  Parameters*. For a key with none, write `create_aes_key(256, KeyPurpose::Encrypt)` with `.usage(WRAP_KEY | UNWRAP_KEY)`;
  to wrap in another way too, add those of that way.
- Breaking: `create_symmetric_key` refuses the algorithms of HMAC: write `create_hmac_key(hash, length)`.
