Security: vscode

- `kmipkit.path` and `kmipkit.config` are taken from the settings of the user
  only, also in a trusted workspace: the `.vscode/settings.json` of a
  repository can no longer choose the program run when a policy is saved, nor
  the server the connection goes to ([editors](../../docs/editors.md#vs-code)).
