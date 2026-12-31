Security: java-spring-boot

- Actuator's `/env` and `/configprops`, also with `show-values: always`, hide
  `kmipkit.password`, `kmipkit.key-passphrase`, `kmipkit.pkcs12-password` and
  `kmipkit.device-password`, a value with a placeholder `${kmip@...}` or
  `${kmip-optional@...}`, the default of an optional one, and a value of the
  KMS in a `char[]` or `byte[]`. The bytes of a secret on their way to text, the decoded
  copy of an encrypted column and the PKCS#12 archive read from its file are
  wiped after use ([secrets in the configuration](../../docs/config-secrets.md)).
