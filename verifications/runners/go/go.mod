// kmipkit-verify-go: the verification battery of KMIPKit on the Go binding.
// A module of its own so that the binding's module keeps no dependency
// beyond the standard library; the binding and its package of
// crypto-agility are taken from this repository. The local replacements
// need no downloaded checksums, so go.sum is empty.
module github.com/garaguv/KMIPKit/verifications/runners/go

// The binding's minimum (runtime.AddCleanup).
go 1.26.0

require (
	github.com/garaguv/KMIPKit/bindings/go v1.6.1
	github.com/garaguv/KMIPKit/bindings/go-agility v0.0.0
)

replace (
	github.com/garaguv/KMIPKit/bindings/go => ../../../bindings/go
	github.com/garaguv/KMIPKit/bindings/go-agility => ../../../bindings/go-agility
)
