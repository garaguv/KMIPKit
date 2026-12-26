// The example of signing tokens: a module of its own, so that the binding does
// not depend on go-jose. In this repository the binding is taken from its
// folder.
module github.com/garaguv/KMIPKit/bindings/go/examples/jwt

go 1.24.0

require (
	github.com/garaguv/KMIPKit/bindings/go v1.4.0
	github.com/go-jose/go-jose/v4 v4.1.9
)

replace github.com/garaguv/KMIPKit/bindings/go => ../..
