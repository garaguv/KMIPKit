Changed: cli, probe, java-spring-boot, csharp-aspnetcore, kubernetes, terraform, pkcs11

- Silent: Breaking: the name of the server is looked for only in the *Subject Alternative Name* of its certificate.
  `allow-common-name` takes one that has it only in its *Common Name* (`--allow-common-name`,
  `KMIP_ALLOW_COMMON_NAME`, `kmipkit.allow-common-name`, `KmipKit:AllowCommonName`, `allowCommonName` in Kubernetes,
  `allow_common_name` in Terraform). `require-subject-alt-name` is what is always done:
  take it out. It is an error, as any setting that is not known, but in Spring Boot, in ASP.NET Core, in Kubernetes and in a
  variable of the command line, where nothing looks at it.
