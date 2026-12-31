Security: java-spring-boot

- Actuator's `/env` and `/configprops`, also with `show-values: always`, show as `******` the settings
  `kmipkit.password`, `kmipkit.key-passphrase`, `kmipkit.pkcs12-password` and `kmipkit.device-password`,
  a setting with a placeholder `${kmip@...}` or `${kmip-optional@...}`, its default included, and a
  value of the KMS in a `char[]` or a `byte[]`
  ([secrets in the configuration](../../docs/java/spring-boot.md#secrets-from-the-kms)).
- The bytes of a secret or of an encrypted column on their way to text, and the PKCS#12 archive read
  from its file, are wiped after use.
