Changed: rust

- Breaking: the requests, the responses and the structures of KMIP are made with `new` or `default()` and their fields, and
  not with a literal: `GetRequest::default().with(|request| request.unique_identifier = Some(id))`. `new` takes what every
  version of KMIP requires. A pattern of one ends in `..`.
  `Credential` and `KeyMaterial` have a function for each kind, `Credential::username_and_password(name, password)`, and a
  pattern of one ends in `..` too. So a field that a later KMIP adds breaks nothing.
- Breaking: `vendors::cosmian::CertificateAttributes` is not written as a literal either: `CertificateAttributes::subject(name)`,
  or `default()`, and its fields.
