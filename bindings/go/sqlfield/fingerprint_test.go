package sqlfield

import (
	"bytes"
	"testing"
)

func TestFingerprintErasesItsCopyOfATextAndNeedsAnIndex(t *testing.T) {
	for _, text := range []bool{true, false} {
		data := []byte("ES91")
		field := &Field{text: text, get: func() ([]byte, bool) { return data, true }}
		if _, err := field.Fingerprint(nil).Value(); err == nil {
			t.Error("a fingerprint without an index")
		}
		// The bytes of a []byte are the program's, not a copy.
		if erased := bytes.Equal(data, make([]byte, 4)); erased != text {
			t.Errorf("text %v: erased %v", text, erased)
		}
	}
}
