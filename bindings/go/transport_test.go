package kmipkit_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

var overTLS = kmipkit.TLSDetails{Version: "TLSv1.3", Group: "X25519MLKEM768"}

// written is a transport over a handler in memory, in an encoding.
type written struct {
	encoding kmipkit.Encoding
	last     []byte
}

func rewritten(from kmipkit.Encoding, message []byte, to kmipkit.Encoding) ([]byte, error) {
	item, err := kmipkit.Decode(from, message)
	if err != nil {
		return nil, err
	}
	return kmipkit.Encode(item, to)
}

func (w *written) Encoding() kmipkit.Encoding             { return w.encoding }
func (w *written) TLSDetails() (kmipkit.TLSDetails, bool) { return overTLS, true }

func (w *written) Exchange(request []byte) ([]byte, error) {
	w.last = append([]byte(nil), request...)
	ttlv, err := rewritten(w.encoding, request, kmipkit.EncodingTTLV)
	if err != nil {
		return nil, err
	}
	response, _, err := kmipkit.Respond(&kmipkit.Handler{}, ttlv)
	if err != nil {
		return nil, err
	}
	return rewritten(kmipkit.EncodingTTLV, response, w.encoding)
}

// whole can do the rest too.
type whole struct {
	written
	limits  []time.Duration
	toCome  int
	replies int
	broken  error
}

func (w *whole) LimitNextExchange(timeout time.Duration) bool {
	w.limits = append(w.limits, timeout)
	return true
}

// Receive gives what the client sent last, as if the server sent it; then,
// the end.
func (w *whole) Receive() ([]byte, error) {
	if w.toCome--; w.toCome < 0 {
		return nil, nil
	}
	return w.last, nil
}

func (w *whole) Reply(response []byte) error {
	if w.broken != nil {
		return w.broken
	}
	w.replies++
	_, err := rewritten(w.encoding, response, kmipkit.EncodingTTLV)
	return err
}

func TestTransportInEachEncoding(t *testing.T) {
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	ask := func(client *kmipkit.Client, limit time.Duration) error {
		return client.SendWith(t.Context(), query, nil, &kmipkit.CallOptions{ExchangeTimeout: limit})
	}
	for encoding, first := range map[kmipkit.Encoding]byte{
		kmipkit.EncodingTTLV: 0x42, kmipkit.EncodingJSON: '{', kmipkit.EncodingXML: '<',
	} {
		plain := &written{encoding: encoding}
		client, err := kmipkit.ClientOver(plain, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		if err := ask(client, 0); err != nil || plain.last[0] != first {
			t.Fatalf("%v: %v, %q", encoding, err, plain.last)
		}
		if details, ok := client.TLSDetails(); !ok || details != overTLS {
			t.Errorf("TLSDetails: %v, %v", details, ok)
		}
		// One that has no more methods can do neither.
		_, serving := client.Serve(&kmipkit.Handler{})
		for _, err := range []error{ask(client, time.Second), serving} {
			if failure := new(kmipkit.Error); !errors.As(err, &failure) || failure.Kind != kmipkit.StatusConfiguration {
				t.Errorf("%v: %v", encoding, err)
			}
		}
		_ = client.Close()

		full := &whole{written: written{encoding: encoding}, toCome: 2}
		client, err = kmipkit.ClientOver(full, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(ask(client, 1500*time.Millisecond), ask(client, -1)); err != nil {
			t.Fatal(err)
		}
		if len(full.limits) != 2 || full.limits[0] != 1500*time.Millisecond || full.limits[1] >= 0 {
			t.Errorf("limits: %v", full.limits)
		}
		if how, err := client.Serve(&kmipkit.Handler{}); err != nil || how != kmipkit.ServeEndClosed || full.replies != 2 {
			t.Errorf("Serve: %v, %v, %d replies", how, err, full.replies)
		}
		_ = client.Close()

		down := &whole{written: written{encoding: encoding}, toCome: 1, broken: errors.New("the tunnel is down")}
		client, err = kmipkit.ClientOver(down, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Serve(&kmipkit.Handler{})
		if failure := new(kmipkit.Error); !errors.As(err, &failure) || failure.Kind != kmipkit.StatusConnection ||
			!strings.Contains(err.Error(), "the tunnel is down") {
			t.Errorf("%v", err)
		}
		_ = client.Close()

		again := &written{encoding: encoding}
		pool, err := kmipkit.AsyncPoolOver(again, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		if err := pool.Send(t.Context(), query, nil); err != nil || again.last[0] != first {
			t.Errorf("%v: %v, %q", encoding, err, again.last)
		}
		if details, ok := pool.TLSDetails(); !ok || details != overTLS {
			t.Errorf("TLSDetails: %v, %v", details, ok)
		}
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestMessageLength(t *testing.T) {
	header := []byte{0x42, 0x00, 0x7b, 0x01, 0, 0, 0, 0x10, 0x42}
	for _, limit := range []int{0, 24} {
		length, err := kmipkit.MessageLength(header, limit)
		expect(t, err == nil && length == 24, "the size with its header")
	}
	_, err := kmipkit.MessageLength(header, 23)
	expect(t, err != nil, "larger than the limit")
	_, err = kmipkit.MessageLength(header[:7], 0)
	expect(t, err != nil, "part of a header")
	header[3] = 2
	_, err = kmipkit.MessageLength(header, 0)
	expect(t, err != nil, "no structure")
}
