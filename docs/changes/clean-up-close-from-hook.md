Fixed: go

- `Close`, `SetTrace` or `SetRequestHook` of an asynchronous pool did not end, nor did the request hook that a
  `ValidateRequest` or a `PreviewRequest` was asking, if that hook used the pool meanwhile: `Closed`, `Idle`, `InUse`,
  `InFlight` or a call. Now `Closed` is true from the moment `Close` begins, and `SetTrace` and `SetRequestHook` do not
  wait for those two: the old hook may still be called by one in progress.
