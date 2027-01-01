//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The common tests (common_cases_test.go) of rotating a key or a pair in one call.

// rotater is what rotates a key: a client, a pool and an asynchronous pool.
type rotater interface {
	RotateKey(ctx context.Context, key kmipkit.ID, options *kmipkit.CallOptions) (*kmipkit.RotatedKey, error)
}

// rotating is a server of its own, a client of it and what rotates its keys.
type rotating struct {
	rotater
	*testServer
	client *kmipkit.Client
	port   uint16
}

func (r rotating) key(t *testing.T, options ...kmipkit.CreateOption) kmipkit.ID {
	t.Helper()
	options = append(options, kmipkit.WithName("rotated"))
	return must(r.client.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt, options...)).UniqueIdentifier
}

func (r rotating) pair(t *testing.T) (private, public kmipkit.ID) {
	t.Helper()
	pair := must(r.client.CreateECKeyPair(t.Context(), kmipkit.RecommendedCurveP256, kmipkit.KeyPurposeSign,
		kmipkit.WithKeyPairName("rotated", "rotated-public"), kmipkit.WithActive()))
	return pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier
}

// oldOf is the key that a line rotates, or the private one of its pair, and how.
func (r rotating) oldOf(t *testing.T, script string) (old kmipkit.ID, operation string) {
	t.Helper()
	if strings.Contains(script, "ReKeyKeyPair") {
		old, _ = r.pair(t)
		return old, "ReKeyKeyPair"
	}
	return r.key(t, kmipkit.WithActive()), "ReKey"
}

// sent is how many requests of operation the server was sent.
func (r rotating) sent(t *testing.T, operation string) string {
	t.Helper()
	return strings.TrimPrefix(r.ask(t, fmt.Sprintf("sent %d %s", r.port, operation)), "sent ")
}

// areLeft looks at what is left: the new key, or both of a pair, with the names of the
// old ones.
func areLeft(t *testing.T, left []kmipkit.Left, operation string) {
	t.Helper()
	var found []string
	for _, one := range left {
		found = append(found, one.ObjectType.String()+" "+one.Name)
	}
	want := "[Symmetric Key rotated]"
	if operation == "ReKeyKeyPair" {
		want = "[Private Key rotated Public Key rotated-public]"
	}
	expect(t, fmt.Sprint(found) == want, fmt.Sprint(found))
}

func (s *testServer) rotatings(t *testing.T, script string) []rotating {
	t.Helper()
	var all []rotating
	for way := range 3 {
		options := s.scripted(t, script)
		if strings.HasPrefix(script, "rotates-3.0") {
			options.Version = kmipkit.Version30
		}
		client := s.connect(t, options)
		one := rotating{client, s, client, options.Port}
		switch way {
		case 1:
			pool := must(kmipkit.NewPool(options, 1))
			t.Cleanup(func() { _ = pool.Close() })
			one.rotater = pool
		case 2:
			pool := must(kmipkit.NewAsyncPool(options, 1))
			t.Cleanup(func() { _ = pool.Close() })
			one.rotater = pool
		}
		all = append(all, one)
	}
	return all
}

func TestCommonRotateKeyTakesThePlaceOfTheOld(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "rotate_key_takes_the_place_of_the_old") {
		for _, of := range s.rotatings(t, row[0]) {
			old := of.key(t, kmipkit.WithActive())
			first := must(of.RotateKey(t.Context(), old, nil))
			expect(t, first.Replaced.Text == old.Text && first.UniqueIdentifier.Text != old.Text, fmt.Sprintf("%+v", first))
			second := must(of.RotateKey(t.Context(), kmipkit.NameID("rotated"), nil))
			expect(t, second.Replaced.Text == first.UniqueIdentifier.Text, fmt.Sprintf("%+v", second))
			for _, rotated := range []*kmipkit.RotatedKey{first, second} {
				expect(t, len(rotated.Problems) == 0, fmt.Sprint(rotated.Problems))
				expect(t, rotated.State == kmipkit.StateActive && rotated.ReplacedState == kmipkit.StateActive, fmt.Sprintf("%+v", rotated))
				expect(t, rotated.PublicKey == nil && rotated.ReplacedPublicKey == nil, "it is no pair")
			}
		}
	}
}

func TestCommonRotateKeyOfAPair(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "rotate_key_of_a_pair") {
		for _, of := range s.rotatings(t, row[0]) {
			private, public := of.pair(t)
			rotated := must(of.RotateKey(t.Context(), private, nil))
			expect(t, len(rotated.Problems) == 0, fmt.Sprint(rotated.Problems))
			expect(t, rotated.Replaced.Text == private.Text && rotated.ReplacedPublicKey.Text == public.Text, fmt.Sprintf("%+v", rotated))
			all := map[string]bool{private.Text: true, public.Text: true, rotated.UniqueIdentifier.Text: true, rotated.PublicKey.Text: true}
			expect(t, len(all) == 4, fmt.Sprint(all))
			for _, state := range []kmipkit.State{rotated.State, rotated.PublicState, rotated.ReplacedState, rotated.ReplacedPublicState} {
				expect(t, state == kmipkit.StateActive, state.String())
			}
		}
	}
}

func TestCommonRotateKeySaysTheProblems(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "rotate_key_says_the_problems") {
		for _, of := range s.rotatings(t, row[0]) {
			old := of.key(t, kmipkit.WithActive())
			rotated := must(of.RotateKey(t.Context(), old, nil))
			var kinds []string
			for _, problem := range rotated.Problems {
				kinds = append(kinds, strconv.Itoa(int(problem.Kind)))
				text := problem.String()
				expect(t, strings.Contains(text, old.Text) || strings.Contains(text, rotated.UniqueIdentifier.Text), text)
			}
			expect(t, strings.Join(kinds, ",") == strings.Trim(row[1], "-"), fmt.Sprint(row, rotated.Problems))
			expect(t, strconv.Itoa(int(rotated.State)) == strings.Replace(row[2], "-", "0", 1), fmt.Sprint(row, rotated.State))
		}
	}
}

func TestCommonRotateKeyRefusedBefore(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "rotate_key_refused_before") {
		for _, of := range s.rotatings(t, "rotates") {
			key := kmipkit.NameID("nothing")
			switch row[0] {
			case "pre-active":
				key = of.key(t)
			case "stopped":
				key = of.key(t, kmipkit.WithActive(), kmipkit.WithAttribute(kmipkit.DateTime(kmipkit.TagProtectStopDate, time.Unix(1, 0))))
			case "public":
				_, key = of.pair(t)
			case "several":
				of.key(t, kmipkit.WithActive())
				of.key(t, kmipkit.WithActive())
				key = kmipkit.NameID("rotated")
			}
			words, before := strings.ReplaceAll(row[1], "_", " "), "0"
			if row[0] == "replaced" {
				key = of.key(t, kmipkit.WithActive())
				words, before = words+" "+must(of.RotateKey(t.Context(), key, nil)).UniqueIdentifier.Text, "1"
			}
			_, err := of.RotateKey(t.Context(), key, nil)
			var failed *kmipkit.Error
			if !errors.Is(err, kmipkit.StatusRefused) || !errors.As(err, &failed) {
				t.Fatalf("%v: %v", row, err)
			}
			expect(t, strings.Contains(err.Error(), words), err.Error())
			expect(t, failed.Values == nil || !failed.Values.Interrupted, "nothing was done")
			expect(t, of.sent(t, "ReKey") == before, "no Re-key was sent")
		}
	}
}

func TestCommonRotateKeyWithoutAnAnswer(t *testing.T) {
	s := needServer(t)
	words := map[bool]string{true: "yes", false: "no"}
	for _, row := range commonRows(t, "rotate_key_without_an_answer") {
		for _, of := range s.rotatings(t, row[0]) {
			old, operation := of.oldOf(t, row[0])
			_, err := of.RotateKey(t.Context(), old, nil)
			var failed *kmipkit.Error
			if !errors.As(err, &failed) || failed.Values == nil {
				t.Fatalf("%v: %v", row, err)
			}
			values := failed.Values
			expect(t, values.Interrupted && !values.MayRepeat, fmt.Sprintf("%+v", values))
			expect(t, strconv.Itoa(int(values.During)) == row[1], fmt.Sprint(values.During))
			expect(t, saidOf(values.Done) == row[2] && values.Done[0].Object.Text == old.Text, fmt.Sprintf("%+v", values.Done))
			areLeft(t, values.Left, operation)
			for _, left := range values.Left {
				expect(t, words[left.Sure] == row[3] && words[left.Object != nil] == row[4], fmt.Sprintf("%+v", left))
			}
			expect(t, of.sent(t, operation) == "1", "the Re-key was sent once")
		}
	}
}

func TestCommonRotateKeyCancelledSaysWhatWasDone(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "rotate_key_cancelled_says_what_was_done") {
		for _, of := range s.rotatings(t, row[0]) {
			if _, asynchronous := of.rotater.(*kmipkit.AsyncPool); !asynchronous {
				continue
			}
			old, operation := of.oldOf(t, row[0])
			ctx, cancel := context.WithCancel(t.Context())
			ended := make(chan error, 1)
			go func() {
				_, err := of.RotateKey(ctx, old, nil)
				ended <- err
			}()
			for left := 1000; of.sent(t, operation) != "1" && left > 0; left-- {
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
			err := <-ended
			var failed *kmipkit.Error
			if !errors.Is(err, context.Canceled) || !errors.As(err, &failed) || failed.Values == nil {
				t.Fatal(err)
			}
			expect(t, saidOf(failed.Values.Done) == row[1], fmt.Sprintf("%+v", failed.Values))
			areLeft(t, failed.Values.Left, operation)
			for _, left := range failed.Values.Left {
				expect(t, !left.Sure, fmt.Sprintf("%+v", left))
			}
			expect(t, !strings.Contains(err.Error(), "before it was sent"), err.Error())
		}
	}
}
