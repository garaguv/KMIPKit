# KMIPKit for VS Code

Help for [KMIPKit](https://github.com/garaguv/KMIPKit), a KMIP client, in
the editor. It also works in the editors that take VS Code extensions from
Open VSX (VSCodium, Cursor, Gitpod, Eclipse Theia).

- **Policies of crypto-agility, server profiles and the files of vendors are checked as you
  type**: completion of every key and of every name of KMIP (fields,
  operations, object types, algorithms, the bits of a mask), the
  documentation of each key on hover, and a mark on a key the format does
  not have. For files named `*.kmip-policy.yaml`, `*.kmip-profile.yaml`,
  `*.kmip-vendor.yaml`, `vendors/<name>/vendor.yaml` and
  the configuration file of the tool, `kmipkit/config.yaml`. Any other file
  (`clients.yaml` of a central server, a policy with another name) names its
  schema in its first line:

  ```yaml
  # yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-clients.schema.json
  ```

  This needs the [YAML extension of Red Hat](https://marketplace.visualstudio.com/items?itemName=redhat.vscode-yaml),
  installed with this one.
- **Snippets** for Rust, C, C++, Java, C#, Python, Go, TypeScript and JavaScript (`kmip-connect`,
  `kmip-create-key`, `kmip-encrypt`, `kmip-envelope`, `kmip-guard`) and for
  YAML (`kmip-policy`, `kmip-policy-full`), taken from the project's
  compiled examples.
- **Commands** (`KMIPKit:` in the command palette) that run the
  [command line `kmipkit`](https://garaguv.github.io/KMIPKit/docs/cli.html),
  which must be installed:

  | Command | Runs |
  |---|---|
  | Validate this policy | `kmipkit policy validate FILE --json`, without a server; its problems are shown in the file. Also on save. |
  | Check this policy against the server | `kmipkit policy check FILE`, in a terminal |
  | Inventory of the server's keys against this policy | `kmipkit policy inventory FILE`, in a terminal |
  | Seal a file | `kmipkit encrypt FILE --key-id ID --out FILE.sealed`, in a terminal |
  | Open a sealed file | `kmipkit decrypt FILE.sealed --key-id ID --out FILE`, in a terminal; it asks for the key and where to write |
  | Test the connection to the server | `kmipkit config check`, in a terminal |

  The connection is the tool's: its configuration file, its variables
  (`KMIP_HOST`...), and a password asked in the terminal.

## Settings

| Setting | Default | What it is |
|---|---|---|
| `kmipkit.path` | `kmipkit` | The tool: its name on the `PATH`, or its full path. |
| `kmipkit.server` | empty | The server of the configuration file (`--server`). |
| `kmipkit.config` | empty | The full path of the configuration file (`--config`). |
| `kmipkit.validateOnSave` | `true` | Validate a policy when it is saved. |

## Safety

The tool is run as a program with a list of arguments, never through a
shell, so a file name is never read as a command. In a workspace that is
not trusted nothing is run, and the workspace cannot set the tool's path,
its configuration file or its server. In any workspace, also a trusted one,
`kmipkit.path` and `kmipkit.config` are only taken from the settings of the
user, as in the JetBrains plugin: the `.vscode/settings.json` of a repository
cannot choose the program that runs, nor send the connection elsewhere. The extension sends nothing anywhere:
only the tool talks to the server you configure.

The guide: [Editors](https://garaguv.github.io/KMIPKit/docs/editors.html).
Licence: Apache-2.0.
