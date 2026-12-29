Changed: rust-agility

- *Breaking*: a `CentralServer` whose listener says no `limits` reads an answer to a check, and answers,
  with 2 MiB at most (`DEFAULT_MAX_MESSAGE_SIZE`), as in the other languages. It was 16 MiB. To have
  that, say it with `ListenerConfig::limits`.
