Changed: vscode

- Breaking: `kmipkit.path` and `kmipkit.config` are settings of the user, or of the remote machine in a
  remote window, and those of a workspace are ignored. If yours are in `.vscode/settings.json` or in a
  `.code-workspace` file, move them to the settings of the user ([editors](../../docs/editors.md#vs-code)).
