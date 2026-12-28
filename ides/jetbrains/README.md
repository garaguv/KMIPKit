# KMIPKit for JetBrains IDEs

One plugin for IntelliJ IDEA, PyCharm, GoLand, Rider, CLion and RustRover,
2025.3 and later: help for [KMIPKit](https://github.com/garaguv/KMIPKit), a
KMIP client, in the editor. Plugin id `io.github.kmipkit`.

- **Schemas.** Policies of crypto-agility (`*.kmip-policy.yaml`), server
  profiles (`*.kmip-profile.yaml`), what a vendor adds to KMIP (`*.kmip-vendor.yaml`,
  `vendors/<name>/vendor.yaml`) and the configuration file of the tool
  (`kmipkit/config.yaml`) get completion of every key and every name of KMIP,
  the documentation of each key, and a mark on a key the format does not
  have (with the YAML and JSON plugins, which these IDEs bundle). Another
  file is mapped to a schema in *Settings | Languages & Frameworks | Schemas
  and DTDs | JSON Schema Mappings*, with its address,
  `https://garaguv.github.io/KMIPKit/docs/schemas/kmip-clients.schema.json`
  for a `clients.yaml`.
- **Live templates** for Rust, C, C++, Java, Python, Go and YAML:
  `kmip-connect`, `kmip-create-key`, `kmip-encrypt`, `kmip-envelope`,
  `kmip-guard`, `kmip-policy`, `kmip-policy-full`, taken from the
  project's compiled examples. Rider's C# templates are ReSharper's, which a
  plugin of the platform does not give: in C#, use the
  [examples](https://github.com/garaguv/KMIPKit/tree/main/bindings/csharp/examples).
- **Validation.** *Tools | KMIPKit: Validate This Policy* (also in the
  editor's menu) saves the file and runs `kmipkit policy validate FILE
  --json`; the problems of a policy are also shown in the editor, for the
  file as last saved. The tool is the
  [command line `kmipkit`](https://garaguv.github.io/KMIPKit/docs/cli.html),
  which must be installed; its path is set in *Settings | Tools | KMIPKit*,
  a setting of the IDE, not of a project.

Nothing runs in a project that is not trusted. The tool is run as a program
with a list of arguments, never through a shell. The plugin sends nothing
anywhere; `policy validate` needs no server.

Build: `./gradlew buildPlugin test` (JDK 21 or later; the wrapper checks the
SHA-256 of the Gradle it downloads). The guide:
[Editors](https://garaguv.github.io/KMIPKit/docs/editors.html). Licence:
Apache-2.0.
