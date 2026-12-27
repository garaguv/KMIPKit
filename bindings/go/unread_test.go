package kmipkit_test

// KeepUnreadAnswer: the start of an answer that arrived whole and cannot be
// read, kept in the error only when asked (the connection, a call, a batch,
// Settings), and shown by Error.UnreadAnswer alone. The server of these
// tests (kmipkit-test-server --unreadable) answers every request, in its
// encoding, with a message that cannot be read: in JSON and XML a tag KMIP
// does not have whose value is "hunter2", in TTLV an item of a type TTLV
// does not have.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// What the unreadable server answers.
const (
	unreadableJSON = `{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"TextString","value":"hunter2"}]}`
	unreadableXML  = `<ResponseMessage><NoSuchTag type="TextString" value="hunter2"/></ResponseMessage>`
	unreadableTTLV = "42007B010000000842007BFF00000000"
	// unreadableSecret is what must show only through Bytes and Text.
	unreadableSecret = "hunter2"
)

// unreadableOptions are those of a client of the unreadable server in
// encoding: one version, so that connecting asks it nothing.
func unreadableOptions(s *testServer, encoding kmipkit.Encoding) *kmipkit.Options {
	options := s.options()
	options.Port = s.unreadablePort
	options.Encoding = encoding
	options.Versions = []kmipkit.Version{kmipkit.Version21}
	return options
}

// unreadableError is the error of a call that got the unreadable answer.
func unreadableError(t *testing.T, err error) *kmipkit.Error {
	t.Helper()
	var failure *kmipkit.Error
	if !errors.As(err, &failure) || failure.Kind != kmipkit.StatusInvalidResponse {
		t.Fatalf("not an answer that cannot be read: %v", err)
	}
	return failure
}

// query sends a Query through client with options, and returns its error.
func query(t *testing.T, client *kmipkit.Client, options *kmipkit.CallOptions) *kmipkit.Error {
	t.Helper()
	return unreadableError(t, client.SendWith(ctx, &kmipkit.QueryRequest{}, nil, options))
}

// kept checks what an error kept.
func kept(t *testing.T, failure *kmipkit.Error, encoding kmipkit.Encoding, whole string, keep int) {
	t.Helper()
	answer := failure.UnreadAnswer()
	if answer == nil {
		t.Fatalf("nothing kept: %v", failure)
	}
	length := len(whole)
	if encoding == kmipkit.EncodingTTLV {
		length = len(whole) / 2
	}
	n := min(keep, length)
	bytes, text := whole[:n], whole[:n]
	if encoding == kmipkit.EncodingTTLV {
		raw, _ := hex.DecodeString(whole)
		bytes, text = string(raw[:n]), whole[:2*n]
	}
	if n < length {
		text += fmt.Sprintf("\n[truncated: %d of %d bytes kept]", n, length)
	}
	expect(t, answer.Encoding() == encoding, fmt.Sprint("encoding ", answer.Encoding()))
	expect(t, string(answer.Bytes()) == bytes, fmt.Sprintf("bytes %q", []byte(answer.Bytes())))
	expect(t, answer.Length() == length, fmt.Sprint("length ", answer.Length()))
	expect(t, answer.Truncated() == (n < length), fmt.Sprint("truncated ", answer.Truncated()))
	expect(t, answer.Text() == text, fmt.Sprintf("text %q", answer.Text()))
}

func TestAnUnreadAnswerIsKeptOnlyWhenAsked(t *testing.T) {
	s := needServer(t)
	// Off by default; the hint says how to turn it on, in Go's names.
	standard := s.connect(t, unreadableOptions(s, kmipkit.EncodingJSON))
	failure := query(t, standard, nil)
	expect(t, failure.UnreadAnswer() == nil, "kept without being asked")
	contains(t, failure.Hint, "`Options.KeepUnreadAnswer` or `CallOptions.KeepUnreadAnswer`", "`Error.UnreadAnswer`")
	expect(t, !strings.Contains(failure.Hint, "kmip_") && !strings.Contains(failure.Hint, "keep_unread_answer"),
		"a C name in the hint: "+failure.Hint)

	// The connection: its start, truncated at the limit, with the length
	// of the whole and the marker.
	options := unreadableOptions(s, kmipkit.EncodingJSON)
	options.KeepUnreadAnswer = 9
	client := s.connect(t, options)
	kept(t, query(t, client, nil), kmipkit.EncodingJSON, unreadableJSON, 9)
	// A call over the connection: more, then nothing. The library opens a
	// new connection after each of these errors.
	kept(t, query(t, client, &kmipkit.CallOptions{KeepUnreadAnswer: 1000}), kmipkit.EncodingJSON, unreadableJSON, 1000)
	expect(t, query(t, client, &kmipkit.CallOptions{KeepUnreadAnswer: -1}).UnreadAnswer() == nil, "a call that keeps nothing")
	// A call that says nothing leaves it to the connection.
	kept(t, query(t, client, &kmipkit.CallOptions{}), kmipkit.EncodingJSON, unreadableJSON, 9)
	// A call turns it on over a connection that says nothing.
	kept(t, query(t, standard, &kmipkit.CallOptions{KeepUnreadAnswer: 20}), kmipkit.EncodingJSON, unreadableJSON, 20)

	// XML whole; TTLV as its bytes, and in hexadecimal as text.
	options = unreadableOptions(s, kmipkit.EncodingXML)
	options.KeepUnreadAnswer = kmipkit.UnreadAnswerMax
	kept(t, query(t, s.connect(t, options), nil), kmipkit.EncodingXML, unreadableXML, kmipkit.UnreadAnswerMax)
	options = unreadableOptions(s, kmipkit.EncodingTTLV)
	options.KeepUnreadAnswer = 1000
	kept(t, query(t, s.connect(t, options), nil), kmipkit.EncodingTTLV, unreadableTTLV, 1000)

	// The raw send, a batch, and a pool.
	_, err := client.SendRaw(ctx, &kmipkit.QueryRequest{}, &kmipkit.CallOptions{KeepUnreadAnswer: 30})
	kept(t, unreadableError(t, err), kmipkit.EncodingJSON, unreadableJSON, 30)
	batch := standard.NewBatch()
	batch.KeepUnreadAnswer = 5
	added(batch.Add(&kmipkit.QueryRequest{}, nil))
	_, err = standard.SendBatch(ctx, batch)
	kept(t, unreadableError(t, err), kmipkit.EncodingJSON, unreadableJSON, 5)
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	kept(t, unreadableError(t, pool.SendWith(ctx, &kmipkit.QueryRequest{}, nil, nil)),
		kmipkit.EncodingTTLV, unreadableTTLV, 1000)
}

// The agreement on the version at connecting: an answer it cannot read ends
// it (NegotiationOnlyRefusals), and the error of Connect keeps it.
func TestAConnectThatCannotReadTheAnswerKeepsIt(t *testing.T) {
	s := needServer(t)
	options := unreadableOptions(s, kmipkit.EncodingJSON)
	options.Versions = nil
	options.Negotiation = kmipkit.NegotiationOnlyRefusals
	options.KeepUnreadAnswer = 12
	_, err := kmipkit.Connect(options)
	kept(t, unreadableError(t, err), kmipkit.EncodingJSON, unreadableJSON, 12)
}

// What the error keeps shows through Bytes and Text alone: not in its
// message, its hint, any verb of fmt or JSON, of the error or of the kept
// answer.
func TestAnUnreadAnswerIsNotPrinted(t *testing.T) {
	s := needServer(t)
	options := unreadableOptions(s, kmipkit.EncodingJSON)
	options.KeepUnreadAnswer = 1000
	failure := query(t, s.connect(t, options), nil)
	answer := failure.UnreadAnswer()
	expect(t, answer != nil && strings.Contains(answer.Text(), unreadableSecret), "kept")
	options = unreadableOptions(s, kmipkit.EncodingTTLV)
	options.KeepUnreadAnswer = 1000
	ttlv := query(t, s.connect(t, options), nil)
	expect(t, ttlv.UnreadAnswer() != nil, "kept in TTLV")

	shown := []string{failure.Error(), failure.Message, failure.Hint, ttlv.Error(), ttlv.Message, ttlv.Hint}
	for _, value := range []any{failure, *failure, answer, *answer, ttlv, ttlv.UnreadAnswer()} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			shown = append(shown, fmt.Sprintf(verb, value))
		}
		out, err := json.Marshal(value)
		expect(t, err == nil, fmt.Sprint("JSON: ", err))
		shown = append(shown, string(out))
	}
	for _, text := range shown {
		for _, secret := range []string{unreadableSecret, hex.EncodeToString([]byte(unreadableSecret)),
			unreadableTTLV[:12], strings.ToLower(unreadableTTLV[:12])} {
			if strings.Contains(text, secret) {
				t.Errorf("%q shows %s", text, secret)
			}
		}
	}
	want := "UnreadAnswer{encoding: JSON, length: 93, kept: 93, bytes: <redacted>}"
	expect(t, fmt.Sprintf("%v", answer) == want && fmt.Sprintf("%#v", answer) == want, fmt.Sprintf("%v", answer))

	// Wipe erases what it holds.
	answer.Wipe()
	expect(t, strings.Trim(string(answer.Bytes()), "\x00") == "" && strings.Trim(answer.Text(), "\x00") == "",
		"wiped")
}

// The setting is one of Settings: merged, set and read back as the others,
// and never set by a profile.
func TestKeepUnreadAnswerIsASetting(t *testing.T) {
	call := kmipkit.Settings{KeepUnreadAnswer: -1}
	connection := kmipkit.Settings{KeepUnreadAnswer: 64, MaskNames: kmipkit.MaskNamesNumber}
	expect(t, call.Or(connection) == kmipkit.Settings{KeepUnreadAnswer: -1, MaskNames: kmipkit.MaskNamesNumber},
		"Or")
	expect(t, kmipkit.Settings{}.Or(connection) == connection, "Or of nothing")
	options := kmipkit.Options{KeepUnreadAnswer: 8}
	options.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber})
	expect(t, options.KeepUnreadAnswer == 8, "what Settings does not say stays")
	options.SetSettings(connection)
	callOptions := kmipkit.CallOptions{}
	callOptions.SetSettings(call)
	batch := &kmipkit.Batch{}
	batch.SetSettings(connection)
	expect(t, options.KeepUnreadAnswer == 64 && callOptions.KeepUnreadAnswer == -1 && batch.KeepUnreadAnswer == 64,
		"SetSettings")

	profile, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, profile.Settings().KeepUnreadAnswer == 0, "a profile sets it")

	s := needServer(t)
	client := s.connect(t, unreadableOptions(s, kmipkit.EncodingJSON))
	expect(t, client.SetSettings(kmipkit.Settings{KeepUnreadAnswer: 12}) == nil, "set")
	settings, err := client.Settings()
	expect(t, err == nil && settings == kmipkit.Settings{KeepUnreadAnswer: 12}, fmt.Sprint(settings, err))
	kept(t, query(t, client, nil), kmipkit.EncodingJSON, unreadableJSON, 12)
	// Settings that do not say it leave it; keeping nothing reads back as -1.
	expect(t, client.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber}) == nil, "set")
	settings, _ = client.Settings()
	expect(t, settings.KeepUnreadAnswer == 12, fmt.Sprint(settings))
	expect(t, client.SetSettings(kmipkit.Settings{KeepUnreadAnswer: -1}) == nil, "set")
	settings, _ = client.Settings()
	expect(t, settings.KeepUnreadAnswer == -1, fmt.Sprint(settings))
	expect(t, query(t, client, nil).UnreadAnswer() == nil, "kept after keep nothing")
	// The connection's options read back as they were given.
	options = *unreadableOptions(s, kmipkit.EncodingJSON)
	options.KeepUnreadAnswer = 7
	settings, err = s.connect(t, &options).Settings()
	expect(t, err == nil && settings.KeepUnreadAnswer == 7, fmt.Sprint(settings, err))
}
