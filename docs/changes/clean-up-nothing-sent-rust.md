Changed: rust

- Breaking: `Error::Key`, `Error::Envelope` and `Error::Transfer` have a `client::Failed` and not a `String`: its text is
  `message`, and it is shown as before. `Error::Key("...".into())` still makes one.
- Silent: Breaking: `Error::nothing_was_sent` of those three is true if the call ended before it sent anything; it was always false. A
  program that repeats what was not sent repeats these too.
- Breaking: `ErrorKind::nothing_was_sent` is gone: the kind does not know what the call had sent. Ask
  `error.nothing_was_sent()`.
