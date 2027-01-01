Fixed: cli

- `kmipkit policy rotate`, and `kmipkit policy migrate` without `--name` and `--recipe`, choose only the keys whose
  mark names one of the policies they are given, in any version. A policy that changes its name no longer finds the keys
  it marked before: `policy migrate` takes each with `--name` and `--recipe`.
