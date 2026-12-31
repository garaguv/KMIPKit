Changed: cli

- Silent: Breaking: `kmipkit transfer` needs `--everything`, which is new, or `--only`: without either it moved all, and
  now it moves nothing and says so. A scheduled one that moves all needs `--everything`.
