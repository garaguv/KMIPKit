Changed: rust

- Breaking: the requests, the responses and the structures of KMIP are made with `new` or `default()` and their fields, and
  not with a literal: `GetRequest::default().with(|request| request.unique_identifier = Some(id))`. `new` takes what every
  version of KMIP requires. A pattern of one ends in `..`. So a field that a later KMIP adds breaks nothing.
