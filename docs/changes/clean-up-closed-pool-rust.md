Changed: rust, c

- Silent: Breaking: `in_use` of a pool that is closed is 0, also while the program keeps a client of it: before, that
  one counted.
