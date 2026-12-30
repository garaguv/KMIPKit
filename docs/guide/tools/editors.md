# Editor Support & JSON Schemas

KMIPKit publishes JSON Schemas for all YAML configuration formats plus lightweight plugins for VS Code and JetBrains IDEs.

## JSON Schemas (any editor)

Add a single comment line at the top of any YAML file to get autocompletion of KMIP operation names, attributes, algorithms, and inline validation in VS Code, Neovim, Helix, Zed, Sublime Text, or Emacs (via `yaml-language-server`):

```yaml
# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json
format: 1
name: payments
```

| File type | Schema URL |
|---|---|
| Crypto-agility policy | `https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json` |
| Central server `clients.yaml` | `https://garaguv.github.io/KMIPKit/docs/schemas/kmip-clients.schema.json` |
| Custom server profile | `https://garaguv.github.io/KMIPKit/docs/schemas/kmip-profile.schema.json` |
| Vendor extension table | `https://garaguv.github.io/KMIPKit/docs/schemas/kmip-vendor.schema.json` |
| `kmipkit` CLI / PKCS#11 config | `https://garaguv.github.io/KMIPKit/docs/schemas/kmipkit-cli.schema.json` |

## VS Code & compatible editors

Works in VS Code, VSCodium, Cursor, and Windsurf. Download `kmipkit-1.6.0.vsix` from [GitHub Releases](https://github.com/garaguv/KMIPKit/releases/latest) and install:

```bash
code --install-extension kmipkit-1.6.0.vsix
```

Includes automatic schema association (`*.kmip-policy.yaml`, `*.kmip-profile.yaml`, `*.kmip-vendor.yaml`, `kmipkit/config.yaml`), multi-language code snippets (`kmip-connect`, `kmip-create-key`, `kmip-encrypt`, `kmip-envelope`, `kmip-guard`), and Command Palette integration with `kmipkit` (including validate-on-save for policies).

## JetBrains IDEs

Download the JetBrains plugin archive from [GitHub Releases](https://github.com/garaguv/KMIPKit/releases/latest) and install via *Settings → Plugins → Install Plugin from Disk...* for IntelliJ IDEA, RustRover, GoLand, PyCharm, Rider, CLion, and WebStorm.
