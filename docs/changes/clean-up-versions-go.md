Changed: go, go-agility

- Breaking: they need Go 1.26. The versions before it have no security fixes from who makes them; an older `go` fetches
  it by itself, unless `GOTOOLCHAIN=local`.
