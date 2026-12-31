Changed: rust

- Breaking: `AdjustmentValue` is no longer `Copy`, as it can be a big integer: write `.clone()` where one is
  used twice.
