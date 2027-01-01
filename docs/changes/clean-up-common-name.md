Changed: rust, c, java, csharp, cpp, python, go, node

- Silent: Breaking: the name of the server is looked for only in the *Subject Alternative Name* of its certificate, as RFC 9525
  says. One that has it only in its *Common Name* is refused when connecting, with an error that says so:
  `allow_common_name` takes it (`allowCommonName` in Java and Node.js, `AllowCommonName` in C# and Go).
  `require_subject_alt_name` is gone: it is what is always done. In C and C++ the new one has its place, and says the
  contrary: a list of values without names that has a `true` there now takes a *Common Name*. A listener looks for the names of its servers in the
  same places, and has the same setting. To look at a certificate before updating:
  `openssl s_client -connect HOST:5696 </dev/null | openssl x509 -noout -ext subjectAltName`.
