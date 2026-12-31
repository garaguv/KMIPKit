# Editors

KMIPKit helps in the editor in two ways, from 1.1.0 on:

- **JSON Schemas** of its YAML files, which any editor with a YAML language
  server reads: completion of every key and of every name of KMIP (fields,
  operations, object types, algorithms, the bits of a mask), the
  documentation of each key, and a mark on a key the format does not have.
- **Plugins** for [VS Code](#vs-code) (and the editors that take its
  extensions) and for the [JetBrains IDEs](#jetbrains-ides): the schemas
  applied by file name, snippets in Rust, C, C++, Java, Python, Go, YAML
  and (VS Code only) C#, TypeScript and JavaScript, and the checks of the
  [command line `kmipkit`](cli.md) on a policy.

The plugins are thin: what they check, the tool checks, and the tool is
what decides ([decision 0046](decisions/0046-help-in-the-editor.md)).

## The schemas

| File | Schema | Its format |
|---|---|---|
| A policy of crypto-agility | [`kmip-policy.schema.json`](schemas/kmip-policy.schema.json) | [The format of a policy](agility/policy-format.md) |
| `clients.yaml` of a central server | [`kmip-clients.schema.json`](schemas/kmip-clients.schema.json) | [Who is given which policy](agility/clients-format.md) |
| A server profile | [`kmip-profile.schema.json`](schemas/kmip-profile.schema.json) | [The format of a server profile](profiles/format.md) |
| What a vendor's product adds to KMIP | [`kmip-vendor.schema.json`](schemas/kmip-vendor.schema.json) | [The file of a vendor](../vendors/README.md) |
| The configuration file of `kmipkit` | [`kmipkit-cli.schema.json`](schemas/kmipkit-cli.schema.json) | [The configuration file](cli.md#the-configuration-file) |

Their stable addresses are those of this site:
`https://garaguv.github.io/KMIPKit/docs/schemas/<file>`. The names of KMIP
in the policy's schema come from the same tables of the specification as
the library (`cargo xtask codegen` writes it), and a test holds the
schemas to the readers: every sample of the repository is valid for both,
and a set of wrong files is refused by both. A schema cannot see
everything a reader checks (the type of a number field, a recipe its own
rules refuse, a policy that `clients.yaml` names and that does not exist):
`kmipkit policy validate` can, and `kmipkit vendor check` for the file of a
vendor.

**In any editor** with the YAML language server (Neovim, Helix, Emacs,
Sublime Text, Zed, VS Code without the plugin), the first line of a file
names its schema:

```yaml
# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json
format: 1
name: payments
```

The same with `kmip-clients`, `kmip-profile`, `kmip-vendor` or `kmipkit-cli`.

## VS Code

The extension `kmipkit.kmipkit`, in [`ides/vscode`](../ides/vscode/README.md).
It also works in the editors that take VS Code extensions (VSCodium,
Cursor, Gitpod, Eclipse Theia).

**Install it** from the file `kmipkit-X.Y.Z.vsix` of the
[GitHub release](https://github.com/garaguv/KMIPKit/releases/latest):

```bash
code --install-extension kmipkit-1.6.0.vsix
```

or *Extensions: Install from VSIX...* in the command palette. When it is on
the VS Code Marketplace and Open VSX, it is found there as `KMIPKit`. It
brings the [YAML extension of Red Hat](https://marketplace.visualstudio.com/items?itemName=redhat.vscode-yaml),
which applies the schemas; it can be removed, and only the schemas stop.

**What it gives:**

- The schemas, for files named `*.kmip-policy.yaml`, `*.kmip-profile.yaml`,
  `*.kmip-vendor.yaml`, `vendors/<name>/vendor.yaml`
  and `kmipkit/config.yaml`. A `clients.yaml` cannot be told from other
  files of that name: it names its schema in its first line, as above.
- Snippets: `kmip-connect`, `kmip-create-key`, `kmip-encrypt` (and
  decrypt), `kmip-envelope` (seal and open), `kmip-guard` (a client whose
  requests follow a policy) in each language; `kmip-policy` and
  `kmip-policy-full` in YAML. They are taken from the compiled examples of
  the repository, and `cargo xtask codegen --check` fails when an example
  no longer has a name a snippet uses.
- Commands, *KMIPKit:* in the command palette:

| Command | What it runs |
|---|---|
| Validate this policy | `kmipkit policy validate FILE --json`: the problems are shown in the file, at their line and column. Also on every save of a policy (`kmipkit.validateOnSave`). No server. |
| Check this policy against the server | `kmipkit policy check FILE`, in a terminal. |
| Inventory of the server's keys against this policy | `kmipkit policy inventory FILE`, in a terminal. |
| Seal a file (envelope encryption) | `kmipkit encrypt FILE --key-id ID --out FILE.sealed`, in a terminal; it asks for the key and where to write. |
| Open a sealed file | `kmipkit decrypt FILE.sealed --key-id ID --out FILE`, in a terminal; it asks for the key and where to write. |
| Test the connection to the server | `kmipkit config check`, in a terminal. |

The commands that reach a server take the connection the tool has: its
configuration file, its variables (`KMIP_HOST`...), a password from
`KMIP_PASSWORD` or asked in the terminal ([the connection](cli.md#the-connection)).

**Settings:**

| Setting | Default | What it is |
|---|---|---|
| `kmipkit.path` | `kmipkit` | The tool: its name on the `PATH`, or its full path. |
| `kmipkit.server` | empty | The server of the configuration file the commands use (`--server`). Empty: its `default:`. |
| `kmipkit.config` | empty | The full path of the configuration file (`--config`). Empty: the tool's own. |
| `kmipkit.validateOnSave` | `true` | Validate a policy when it is saved. |

`kmipkit.path` and `kmipkit.config` are taken from the settings of the user only, never from those of a
workspace, also a trusted one: the `.vscode/settings.json` of a repository cannot choose the program that runs
when a policy is saved, nor the server the connection goes to.

## JetBrains IDEs

One plugin, `io.github.kmipkit`, for IntelliJ IDEA, PyCharm, GoLand,
Rider, CLion and RustRover, 2025.3 and later, in
[`ides/jetbrains`](../ides/jetbrains/README.md).

**Install it** from the file `kmipkit-jetbrains-X.Y.Z.zip` of the
[GitHub release](https://github.com/garaguv/KMIPKit/releases/latest): *Settings | Plugins | (the gear) | Install Plugin from
Disk...*. When it is on the JetBrains Marketplace, it is found there as
`KMIPKit`.

**What it gives:**

- The schemas, for the same file names as in VS Code (with the YAML and JSON
  plugins, which these IDEs bundle). Another file, a `clients.yaml` for one,
  is mapped in *Settings | Languages & Frameworks | Schemas and DTDs | JSON
  Schema Mappings*, with the schema's address.
- Live templates, the same as the snippets of VS Code (one source for
  both), but for C#, TypeScript and JavaScript: Rider's C# templates are ReSharper's, which a plugin
  of the platform does not give.
- *Tools | KMIPKit: Validate This Policy* (also in the editor's menu): it
  saves the file and runs `kmipkit policy validate FILE --json`. The
  problems of a policy (`*.kmip-policy.yaml`, or one that names the
  policy's schema in its first line) are also shown in the editor, for the
  file as last saved.

**Settings:** *Settings | Tools | KMIPKit*, the path of the tool (default
`kmipkit`). It is a setting of the IDE, not of a project.

## Safety

- **A workspace or a project that is not trusted runs nothing**: no
  command, no validation. In VS Code it cannot set the tool's path, its
  configuration file or its server either; in JetBrains, the tool's path
  is not a setting of a project at all.
- **The tool is run as a program with a list of arguments, never through a
  shell**: a file named `a;rm -rf ~` is a file name.
- **What is sent where:** the plugins send nothing anywhere. The schemas
  are in the plugins (a file that names its schema by its address makes the
  editor download it from this site). `policy validate` reads files and
  needs no server; the other commands talk to the server you configured,
  through the tool, as it would from a terminal.

## Visual Studio

Not now: [decision 0046](decisions/0046-help-in-the-editor.md) says why.
In Visual Studio there are the libraries' IntelliSense and the guides of
[C#](csharp.md) and [C++](cpp.md); a policy is checked with
`kmipkit policy validate`, from its terminal.

## For SchemaStore

When the schemas are published, they can be offered to
[SchemaStore](https://www.schemastore.org), which editors read to find a
schema by file name without any plugin. The entries for its
`src/api/json/catalog.json`, to submit by a pull request to
`SchemaStore/schemastore` (not submitted yet):

```json
{
  "name": "KMIPKit crypto-agility policy",
  "description": "A policy of KMIPKit's crypto-agility: recipes and rules for KMIP keys",
  "fileMatch": ["*.kmip-policy.yaml", "*.kmip-policy.yml"],
  "url": "https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json"
},
{
  "name": "KMIPKit server profile",
  "description": "How KMIPKit talks to one KMIP server product",
  "fileMatch": ["*.kmip-profile.yaml", "*.kmip-profile.yml"],
  "url": "https://garaguv.github.io/KMIPKit/docs/schemas/kmip-profile.schema.json"
},
{
  "name": "KMIPKit vendor file",
  "description": "What a vendor's product adds to KMIP",
  "fileMatch": ["*.kmip-vendor.yaml", "*.kmip-vendor.yml"],
  "url": "https://garaguv.github.io/KMIPKit/docs/schemas/kmip-vendor.schema.json"
}
```

`clients.yaml` and `config.yaml` are too common a name for a catalog
entry: they keep the comment.
