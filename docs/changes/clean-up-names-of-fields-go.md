Changed: go, go-agility

- Breaking: a structure is written with the names of its fields (`kmipkit.Handler{OnPut: put}`): without them it does not
  compile, so that a later version can add one.
- Silent: Breaking: `fmt` prints one more field at the beginning of a structure, `{}` with `%v` and `_:{}` with `%+v`. Do not
  compare that text.
