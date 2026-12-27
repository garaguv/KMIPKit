package main

import (
	"bytes"
	"testing"
)

func TestTheFileOfAzureIsRead(t *testing.T) {
	got, err := azureCiphertext([]byte(`{"schema_version": "1.0.0", "ciphertext": "-_8", "generator": "x"}`))
	if err != nil || !bytes.Equal(got, []byte{0xfb, 0xff}) {
		t.Errorf("%x, %v", got, err)
	}
	for _, bad := range []string{"{}", `{"ciphertext": "*"}`, "\xff"} {
		if _, err := azureCiphertext([]byte(bad)); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}
