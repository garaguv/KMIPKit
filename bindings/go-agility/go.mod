// Crypto-agility for KMIPKit in Go: a module of its own, so that a program
// that does not use it neither builds nor links it. The version of the core
// it requires is the one next to it (`cargo xtask check` holds it), which a
// program gets; in this repository it is taken from its folder.
module github.com/garaguv/KMIPKit/bindings/go-agility

// The core's minimum (runtime.AddCleanup).
go 1.26.0

require (
	github.com/garaguv/KMIPKit/bindings/go v1.6.1
)

replace github.com/garaguv/KMIPKit/bindings/go => ../go
