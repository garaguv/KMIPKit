Changed: rust

- Breaking: the encoding of `client::Sent` is an `Option<Encoding>`, and `None` where it is not known, which
  was said to be TTLV. Compare with `Some(Encoding::Json)`; `Sent::new` takes the encoding as before, or
  `None`.
