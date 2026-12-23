//go:build !kmipkit_no_async

package kmipkit

import (
	"context"
	"testing"
)

// When the answer arrives as the context of a Send ends, the answer was
// written: Send returns it, not the end of the context (docs/go.md: an
// abandoned Send leaves the response as it was).
func TestAnswerAndEndOfContextTogether(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for n := range 200 {
		pending := &Pending{Done: make(chan *Pending, 1)}
		written := false
		pending.complete(func() { written = true })
		err := wait(ended, pending)
		if written && err != nil {
			t.Fatalf("attempt %d: the response was written and Send says %v", n, err)
		}
	}
	// And an abandoned Pending is not written.
	pending := &Pending{Done: make(chan *Pending, 1)}
	if err := wait(ended, pending); err != context.Canceled {
		t.Fatalf("abandoned: %v", err)
	}
	written := false
	pending.complete(func() { written = true })
	if written {
		t.Fatal("an abandoned Pending was written")
	}
}

// TestThePlaintextOfAKeyIsGivenOnce: the message the plaintext came in, which has
// it too, is erased, and the plaintext is not.
func TestThePlaintextOfAKeyIsGivenOnce(t *testing.T) {
	message := Secret("TTLV with a data key")
	answer := &DecryptResponse{Data: Secret("a data key"), ResponseInfo: ResponseInfo{RawTTLV: message}}
	plain, err := plaintextOf(answer)
	if err != nil || string(plain) != "a data key" {
		t.Errorf("%q %v", plain, err)
	}
	if string(message) != string(make([]byte, len(message))) {
		t.Error("the message is still there")
	}
}
