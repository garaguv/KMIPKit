Changed: cli

- Silent: Breaking: `kmipkit policy rotate` ends with exit status 1, and not 0, if a new key is not *Active* or is not known to
  be, has not the name, is not as its recipe says, or has a *Protect Stop Date* or a *Deactivation Date* that has passed or
  comes before its next rotation, as `kmipkit key rotate` does. The key was rotated all the same: read its `problem:` lines, and do not
  rotate it again ([policy rotate](../../docs/cli/policy.md#kmipkit-policy-rotate-path)).
