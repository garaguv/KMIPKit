//go:build !kmipkit_no_async

package kmipkit_test

import (
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func init() {
	commonOpen["asynchronous pool"] = func(t *testing.T, options *kmipkit.Options) opened {
		return openAsync(t, options, 1)
	}
}
