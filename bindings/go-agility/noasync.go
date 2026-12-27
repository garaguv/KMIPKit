//go:build kmipkit_no_async

package agility

// asItIs is client: there are no asynchronous pools (async.go).
func asItIs(client sender) sender { return client }
