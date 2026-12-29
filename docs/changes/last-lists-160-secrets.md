Changed: java-spring-boot, csharp-aspnetcore

- Breaking: every page that the KMS gives for the name of a secret is read, and it is an error if they may not be all:
  the KMS says that it has more, or gives the same objects again when it is asked for the next. Only the first page was
  looked at. The time to go through them counts the pages after the first
  ([docs/config-secrets.md](../../docs/config-secrets.md#how-a-secret-is-named)).
