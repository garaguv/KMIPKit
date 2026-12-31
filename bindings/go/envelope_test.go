package kmipkit_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Envelope encryption through the C library, against the server of the
// test server that authenticates its Encrypt and Decrypt (it says it is
// Acme KMS).

var envelopeContext = []byte("table=users;column=iban")

func acmeOptions(s *testServer) *kmipkit.Options {
	options := s.options()
	options.Port = s.identityPorts[acmeServer]
	return options
}

func kmsKey(t *testing.T, client *kmipkit.Client) string {
	t.Helper()
	ctx := context.Background()
	created, err := client.CreateAESKey(ctx, 256,
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Activate(ctx, kmipkit.NewActivateRequest(created.UniqueIdentifier)); err != nil {
		t.Fatal(err)
	}
	return created.UniqueIdentifier.Text
}

func envelopeData(size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(i)
	}
	return out
}

func kindOf(err error) kmipkit.Status {
	var failed *kmipkit.Error
	if errors.As(err, &failed) {
		return failed.Kind
	}
	return 0
}

func newEnvelope(t *testing.T, key string) *kmipkit.Envelope {
	t.Helper()
	envelope, err := kmipkit.NewEnvelope(kmipkit.TextID(key))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = envelope.Close() })
	return envelope
}

func TestEnvelopeSaysWhetherItIsClosed(t *testing.T) {
	envelope := newEnvelope(t, "a-key")
	expect(t, !envelope.Closed(), "open")
	expect(t, envelope.Close() == nil && envelope.Closed(), "closed")
}

// A copy of an envelope is the envelope: closing either closes both, once.
func TestACopyOfAnEnvelopeIsTheOriginal(t *testing.T) {
	envelope := newEnvelope(t, "a-key")
	duplicate := copied(envelope)
	expect(t, duplicate.Close() == nil && envelope.Closed(), "closing the copy closes the original")
	expect(t, envelope.Close() == nil && duplicate.Closed(), "once")
	expect(t, kindOf(duplicate.Accept(kmipkit.TextID("another"))) == kmipkit.StatusInvalidArgument, "a closed one")
}

func TestEnvelopeEverySizeOpensAndEveryChangeIsRefused(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	envelope := newEnvelope(t, kmsKey(t, client))
	if err := envelope.SetSegmentSize(16); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 15, 16, 17, 33, 100} {
		sealed, err := envelope.Seal(client, envelopeData(size), envelopeContext)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := envelope.Open(client, sealed, envelopeContext)
		if err != nil || !bytes.Equal(opened, envelopeData(size)) {
			t.Fatalf("size %d: %v", size, err)
		}
		info, err := kmipkit.EnvelopeInfo(sealed)
		if err != nil || info.PlaintextSize != uint64(size) || info.SegmentSize != 16 || info.SealedSize != uint64(len(sealed)) {
			t.Fatalf("size %d: %+v %v", size, info, err)
		}
	}
	sealed, err := envelope.Seal(client, envelopeData(17), envelopeContext)
	if err != nil {
		t.Fatal(err)
	}
	for bit := 0; bit < len(sealed)*8; bit++ {
		sealed[bit/8] ^= 1 << (bit % 8)
		_, err := envelope.Open(client, sealed, envelopeContext)
		if kind := kindOf(err); kind != kmipkit.StatusIntegrity && kind != kmipkit.StatusConfiguration {
			t.Fatalf("bit %d: %v", bit, err)
		}
		sealed[bit/8] ^= 1 << (bit % 8)
	}
	_, err = envelope.Open(client, sealed, []byte("elsewhere"))
	if kindOf(err) != kmipkit.StatusIntegrity || !strings.Contains(err.Error(), "it was changed, or the context or the key") {
		t.Fatal(err)
	}
}

func TestEnvelopeAnotherKeyIsAcceptedOnlyWhenSaidAndRewrapMovesTheData(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	old, rotated := kmsKey(t, client), kmsKey(t, client)
	sealed, err := newEnvelope(t, old).Seal(client, envelopeData(40), envelopeContext)
	if err != nil {
		t.Fatal(err)
	}
	strict, accepting, anyone := newEnvelope(t, rotated), newEnvelope(t, rotated), newEnvelope(t, rotated)
	if err := accepting.Accept(kmipkit.TextID(old)); err != nil {
		t.Fatal(err)
	}
	if err := anyone.AcceptAnyKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := strict.Open(client, sealed, envelopeContext); kindOf(err) != kmipkit.StatusConfiguration {
		t.Fatal(err)
	}
	for _, envelope := range []*kmipkit.Envelope{accepting, anyone} {
		if opened, err := envelope.Open(client, sealed, envelopeContext); err != nil || !bytes.Equal(opened, envelopeData(40)) {
			t.Fatal(err)
		}
	}
	rewrapped, err := accepting.Rewrap(client, sealed, kmipkit.TextID(rotated))
	if err != nil {
		t.Fatal(err)
	}
	if info, err := kmipkit.EnvelopeInfo(rewrapped); err != nil || info.Key != rotated {
		t.Fatal(info, err)
	}
	if opened, err := strict.Open(client, rewrapped, envelopeContext); err != nil || !bytes.Equal(opened, envelopeData(40)) {
		t.Fatal(err)
	}
}

func TestEnvelopeFilesMoveToTheNewKeyAndAStoppedRunGoesOn(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	old, rotated := kmsKey(t, client), kmsKey(t, client)
	dir := t.TempDir()
	first := newEnvelope(t, old)
	var files []string
	for n := 0; n < 3; n++ {
		sealed, err := first.Seal(client, envelopeData(40), envelopeContext)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "file"+strconv.Itoa(n))
		if err := os.WriteFile(file, sealed, 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	broken := filepath.Join(dir, "broken")
	if err := os.WriteFile(broken, []byte("not sealed data"), 0o600); err != nil {
		t.Fatal(err)
	}
	envelope := newEnvelope(t, rotated)
	if err := envelope.Accept(kmipkit.TextID(old)); err != nil {
		t.Fatal(err)
	}
	if report, err := envelope.RewrapFiles(client, files[:1]); err != nil || report.Rewrapped != 1 {
		t.Fatal(report, err)
	}
	// One given twice is done, and reported, once.
	all := []string{files[0], broken, files[1], files[2], broken, files[0]}
	report, err := envelope.RewrapFiles(client, all)
	if err != nil || report.Rewrapped != 2 || report.Already != 1 || len(report.Failed) != 1 {
		t.Fatal(report, err)
	}
	if report.Failed[0].File != broken || report.Failed[0].Err.Kind != kmipkit.StatusIntegrity {
		t.Fatal(report.Failed[0])
	}
	for _, file := range files {
		if info, err := kmipkit.EnvelopeInfoFile(file); err != nil || info.Key != rotated {
			t.Fatal(info, err)
		}
		sealed, _ := os.ReadFile(file)
		if opened, err := envelope.Open(client, sealed, envelopeContext); err != nil || !bytes.Equal(opened, envelopeData(40)) {
			t.Fatal(err)
		}
	}
}

type panickingReader struct{}

func (panickingReader) Read([]byte) (int, error) { panic("closed by the caller") }

type brokenWriter struct{}

var errDiskFull = errors.New("disk full")

func (brokenWriter) Write([]byte) (int, error) { return 0, errDiskFull }

// shortWriter breaks the rule of io.Writer: it takes less and says no error.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

// cutReader is data that was cut short, as the body of an HTTP answer.
type cutReader struct{}

func (cutReader) Read(p []byte) (int, error) { return copy(p, "half"), io.ErrUnexpectedEOF }

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestCommonEnvelopeStreamFailsWithAnotherCall(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	for _, keeps := range []bool{false, true} {
		envelope := newEnvelope(t, kmsKey(t, client))
		if keeps {
			expect(t, envelope.ReuseDataKey(100, time.Hour) == nil, "a data key is kept")
			must(envelope.Seal(client, envelopeData(5), nil))
		}
		failure := &kmipkit.Error{Kind: kmipkit.StatusInvalidArgument, Message: "of another call", NothingWasSent: !keeps}
		err := envelope.SealStream(client, bytes.NewReader(envelopeData(10)), failingWriter{failure}, nil)
		var whole *kmipkit.Error
		expect(t, errors.As(err, &whole) && whole != failure && whole.NothingWasSent == keeps, fmt.Sprint(keeps, ": ", err))
		expect(t, errors.Is(err, failure) && failure.NothingWasSent == !keeps, "that of the writer is as it was")
	}
}

func TestEnvelopeStreamsThatLoseDataFail(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	envelope := newEnvelope(t, kmsKey(t, client))
	source := bytes.NewReader(envelopeData(100))
	if err := envelope.SealStream(client, source, shortWriter{}, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("a short write: %v", err)
	}
	if err := envelope.SealStream(client, cutReader{}, io.Discard, nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("data cut short: %v", err)
	}
}

// Whoever wrote the data chose the key it names.
func TestTheInfoOfSealedDataIsOneLine(t *testing.T) {
	info := kmipkit.SealedInfo{Key: "k\nkey: \u2028x", SegmentSize: 1, HeaderSize: 2, SealedSize: 3, PlaintextSize: 4}
	want := `SealedInfo[Key="k\nkey: \u2028x", SegmentSize=1, HeaderSize=2, SealedSize=3, PlaintextSize=4]`
	for _, format := range []string{"%v", "%+v", "%s"} {
		expect(t, fmt.Sprintf(format, info) == want, fmt.Sprintf(format, info))
	}
}

func TestEnvelopeSettingsLimitsAndKey(t *testing.T) {
	envelope := newEnvelope(t, "a-key")
	expect(t, envelope.Key() == kmipkit.TextID("a-key"), "the key")
	for _, err := range []error{envelope.ReuseDataKey(1, -1), envelope.CacheDataKeys(1, -time.Second)} {
		if !errors.Is(err, kmipkit.StatusInvalidArgument) {
			t.Errorf("a negative time: %v", err)
		}
	}
	if err := errors.Join(envelope.ReuseDataKey(1, 0), envelope.CacheDataKeys(1, time.Microsecond)); err != nil {
		t.Error(err)
	}
	expect(t, kmipkit.EnvelopeSegmentSize == 64<<10 && kmipkit.EnvelopeMinSegmentSize == 16 &&
		kmipkit.EnvelopeMaxSegmentSize == 16<<20, "the sizes of a segment")
	expect(t, kmipkit.EnvelopeReuseBytes == 1<<30 && uint64(kmipkit.EnvelopeMaxReuseBytes) == 1<<40 &&
		uint64(kmipkit.EnvelopeMaxReuseMessages) == 1<<32, "the limits of a reused data key")
}

// readerOf is a reader that calls a function, once, and is at its end.
type readerOf func()

func (f readerOf) Read([]byte) (int, error) {
	f()
	return 0, io.EOF
}

// within fails the test if f does not end: a call that waits for itself.
func within(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("it waits for itself")
	}
}

// envelopeAndClients are closed by no cleanup: it would wait too if the test fails.
func envelopeAndClients(t *testing.T) (envelope *kmipkit.Envelope, client, other *kmipkit.Client) {
	t.Helper()
	s := needServer(t)
	client, err := kmipkit.Connect(acmeOptions(s))
	if err != nil {
		t.Fatal(err)
	}
	if other, err = kmipkit.Connect(acmeOptions(s)); err != nil {
		t.Fatal(err)
	}
	if envelope, err = kmipkit.NewEnvelope(kmipkit.TextID(kmsKey(t, client))); err != nil {
		t.Fatal(err)
	}
	return envelope, client, other
}

func TestWhatACallCallsCannotChangeNorCloseItsEnvelope(t *testing.T) {
	envelope, client, other := envelopeAndClients(t)
	refused := 0
	tries := func() {
		for _, err := range []error{envelope.Accept(kmipkit.TextID("another")), envelope.AcceptAnyKey(), envelope.SetSegmentSize(64),
			envelope.ReuseDataKey(5, time.Minute), envelope.ReuseDataKeyBytes(5), envelope.CacheDataKeys(5, time.Minute),
			envelope.Close()} {
			if kindOf(err) == kmipkit.StatusInvalidArgument && strings.Contains(err.Error(), "in a call") {
				refused++
			}
		}
	}
	within(t, func() {
		if err := envelope.SealStream(client, readerOf(tries), io.Discard, envelopeContext); err != nil {
			t.Error(err)
		}
		expect(t, refused == 7, "from a stream")
		if err := client.SetTrace(func(kmipkit.Event) { tries() }); err != nil {
			t.Error(err)
		}
		if _, err := envelope.Seal(client, []byte("value"), envelopeContext); err != nil {
			t.Error(err)
		}
		expect(t, refused >= 14 && refused%7 == 0, "from a trace")
		// Once the call ends, the settings change and it closes.
		expect(t, envelope.SetSegmentSize(64) == nil && envelope.Close() == nil && envelope.Closed(), "changed and closed")
	})
	expect(t, client.Close() == nil && other.Close() == nil, "clients closed")
}

func TestAStreamUsesItsEnvelopeWhileAnotherGoroutineClosesIt(t *testing.T) {
	envelope, client, other := envelopeAndClients(t)
	closed := make(chan error, 1)
	within(t, func() {
		err := envelope.SealStream(client, readerOf(func() {
			go func() { closed <- envelope.Close() }()
			// Time for Close to begin to wait for this call.
			time.Sleep(200 * time.Millisecond)
			expect(t, !envelope.Closed(), "not closed under the call")
			if _, err := envelope.Seal(other, []byte("value"), envelopeContext); err != nil {
				t.Error(err)
			}
		}), io.Discard, envelopeContext)
		expect(t, err == nil && <-closed == nil && envelope.Closed(), "closed after the call")
	})
	expect(t, client.Close() == nil && other.Close() == nil, "clients closed")
}

func TestEnvelopeStreamsAndFiles(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	envelope := newEnvelope(t, kmsKey(t, client))
	if err := envelope.SetSegmentSize(64); err != nil {
		t.Fatal(err)
	}
	data := envelopeData(1000)
	var sealed, opened bytes.Buffer
	if err := envelope.SealStream(client, bytes.NewReader(data), &sealed, envelopeContext); err != nil {
		t.Fatal(err)
	}
	if err := envelope.OpenStream(client, bytes.NewReader(sealed.Bytes()), &opened, envelopeContext); err != nil || !bytes.Equal(opened.Bytes(), data) {
		t.Fatal(err)
	}
	if err := envelope.OpenStream(client, bytes.NewReader(sealed.Bytes()), brokenWriter{}, envelopeContext); !errors.Is(err, errDiskFull) {
		t.Fatal(err)
	}
	// What a reader panics with, the call panics with.
	func() {
		defer func() {
			if got := recover(); got != "closed by the caller" {
				t.Fatal("not the reader's panic:", got)
			}
		}()
		_ = envelope.SealStream(client, panickingReader{}, &bytes.Buffer{}, envelopeContext)
	}()

	dir := t.TempDir()
	plain, file, target := filepath.Join(dir, "plain"), filepath.Join(dir, "sealed"), filepath.Join(dir, "opened")
	if err := os.WriteFile(plain, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := envelope.SealFile(client, plain, file, envelopeContext); err != nil {
		t.Fatal(err)
	}
	if err := envelope.OpenFile(client, file, target, envelopeContext); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, data) {
		t.Fatal("the file opened is not the data")
	}
	if info, err := kmipkit.EnvelopeInfoFile(file); err != nil || info.PlaintextSize != 1000 {
		t.Fatal(info, err)
	}
	if err := os.WriteFile(target, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := envelope.OpenFile(client, file, target, []byte("x")); kindOf(err) != kmipkit.StatusIntegrity {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "before" {
		t.Fatal("the target changed")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Fatalf("%d files are left", len(entries))
	}
}

func TestCommonEnvelopeVectors(t *testing.T) {
	vectors := filepath.Join("..", "..", "docs", "envelope", "vectors")
	list, err := os.Open(filepath.Join(vectors, "vectors.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer list.Close()
	checked := 0
	lines := bufio.NewScanner(list)
	for lines.Scan() {
		line := lines.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, " ")
		path := filepath.Join(vectors, fields[1])
		if fields[0] == "invalid" {
			sealed, _ := os.ReadFile(path)
			if _, err := kmipkit.EnvelopeInfo(sealed); kindOf(err) != kmipkit.StatusIntegrity {
				t.Fatal(line, err)
			}
		} else {
			info, err := kmipkit.EnvelopeInfoFile(path)
			plaintext := 0
			if fields[6] != "-" {
				plaintext = len(fields[6]) / 2
			}
			if err != nil || info.Key != "vector-kms-key" || strconv.Itoa(int(info.SegmentSize)) != fields[2] || info.PlaintextSize != uint64(plaintext) {
				t.Fatal(line, info, err)
			}
		}
		checked++
	}
	if checked < 17 {
		t.Fatalf("only %d vectors", checked)
	}
}

func TestASuiteIsWrittenWhenSetAndReadWithoutSaying(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	key, other := kmsKey(t, client), kmsKey(t, client)
	envelopeOf := func(key string) *kmipkit.Envelope {
		envelope, err := kmipkit.NewEnvelope(kmipkit.TextID(key))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { envelope.Close() })
		return envelope
	}
	plain, second, ofOther := envelopeOf(key), envelopeOf(key), envelopeOf(other)
	if err := errors.Join(second.SetSuite(2), second.SetSegmentSize(16)); err != nil {
		t.Fatal(err)
	}
	data, sealed := envelopeData(40), map[string][]byte{}
	for name, envelope := range map[string]*kmipkit.Envelope{"plain": plain, "second": second} {
		out, err := envelope.Seal(client, data, []byte("c"))
		if err != nil {
			t.Fatal(err)
		}
		sealed[name] = out
	}
	if sealed["plain"][5] != 1 || sealed["second"][5] != 2 {
		t.Fatal(sealed["plain"][5], sealed["second"][5])
	}
	info, err := kmipkit.EnvelopeInfo(sealed["second"])
	if err != nil || info.PlaintextSize != 40 || info.SealedSize-info.HeaderSize != 40+3*28 {
		t.Fatal(info, err)
	}
	if opened, err := plain.Open(client, sealed["second"], []byte("c")); err != nil || !bytes.Equal(opened, data) {
		t.Fatal(opened, err)
	}
	moved, err := plain.Rewrap(client, sealed["second"], kmipkit.TextID(other))
	if err != nil || moved[5] != 2 {
		t.Fatal(err)
	}
	if opened, err := ofOther.Open(client, moved, []byte("c")); err != nil || !bytes.Equal(opened, data) {
		t.Fatal(opened, err)
	}
	if err := second.SetSuite(3); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Seal(client, data, nil); kindOf(err) != kmipkit.StatusConfiguration {
		t.Fatal(err)
	}
}

func TestTheVectorsOfSuite2OpenThroughAKMS(t *testing.T) {
	s := needServer(t)
	port, err := strconv.Atoi(strings.TrimPrefix(s.ask(t, "envelope"), "envelope "))
	if err != nil {
		t.Fatal(err)
	}
	options := s.options()
	options.Port = uint16(port)
	client := s.connect(t, options)
	envelope, err := kmipkit.NewEnvelope(kmipkit.TextID("vector-kms-key"))
	if err != nil {
		t.Fatal(err)
	}
	defer envelope.Close()
	fromHex := func(digits string) []byte {
		out, err := hex.DecodeString(strings.TrimPrefix(digits, "-"))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	vectors := filepath.Join("..", "..", "docs", "envelope", "vectors", "suite-2")
	list, err := os.ReadFile(filepath.Join(vectors, "vectors.txt"))
	if err != nil {
		t.Fatal(err)
	}
	opened, refused := 0, 0
	for line := range strings.Lines(string(list)) {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "#" || fields[0] == "kms-key" {
			continue
		}
		sealed, err := os.ReadFile(filepath.Join(vectors, fields[1]))
		if err != nil {
			t.Fatal(err)
		}
		if fields[0] == "valid" {
			data, err := envelope.Open(client, sealed, fromHex(fields[5]))
			if err != nil || !bytes.Equal(data, fromHex(fields[6])) {
				t.Fatal(line, data, err)
			}
			opened++
			continue
		}
		if _, err := envelope.Open(client, sealed, fromHex(fields[2])); kindOf(err) != kmipkit.StatusIntegrity {
			t.Fatal(line, err)
		}
		refused++
	}
	if opened != 11 || refused != 19 {
		t.Fatal(opened, refused)
	}
}

// keyPart is the same bytes in two sealed values when they share a data key.
func keyPart(t *testing.T, sealed []byte) []byte {
	t.Helper()
	info, err := kmipkit.EnvelopeInfo(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return sealed[76:info.HeaderSize]
}

func TestEnvelopeDataKeysAreKeptUpToTheirBytesAndUntilCleared(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	key := kmsKey(t, client)
	envelope := newEnvelope(t, key)
	if err := errors.Join(envelope.ReuseDataKey(100, time.Hour), envelope.ReuseDataKeyBytes(20),
		envelope.CacheDataKeys(100, time.Hour)); err != nil {
		t.Fatal(err)
	}
	var sealed [3][]byte
	for i := range sealed {
		var err error
		if sealed[i], err = envelope.Seal(client, envelopeData(10), envelopeContext); err != nil {
			t.Fatal(err)
		}
	}
	first, second, third := keyPart(t, sealed[0]), keyPart(t, sealed[1]), keyPart(t, sealed[2])
	if !bytes.Equal(first, second) || bytes.Equal(first, third) {
		t.Error("a data key was not reused for 20 bytes and no more")
	}
	if _, err := envelope.Open(client, sealed[0], envelopeContext); err != nil {
		t.Fatal(err)
	}
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
	if _, err := client.Retire(context.Background(), kmipkit.TextID(key), reason); err != nil {
		t.Fatal(err)
	}
	// The window docs/envelope.md warns of: until it is cleared.
	if _, err := envelope.Open(client, sealed[1], envelopeContext); err != nil {
		t.Error(err)
	}
	if err := envelope.ClearDataKeys(); err != nil {
		t.Fatal(err)
	}
	if _, err := envelope.Open(client, sealed[1], envelopeContext); kindOf(err) != kmipkit.StatusServer {
		t.Errorf("after ClearDataKeys: %v", err)
	}
}

// lateReader is data that comes when the data keys are cleared, or after 10
// seconds.
type lateReader struct {
	once             sync.Once
	reading, cleared chan struct{}
	inTime           bool
}

func (r *lateReader) Read([]byte) (int, error) {
	r.once.Do(func() { close(r.reading) })
	select {
	case <-r.cleared:
		r.inTime = true
	case <-time.After(10 * time.Second):
	}
	return 0, io.EOF
}

func TestCommonEnvelopeClearedWhileCallsRun(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	envelope := newEnvelope(t, kmsKey(t, client))
	if err := envelope.ReuseDataKey(100, time.Hour); err != nil {
		t.Fatal(err)
	}
	late := &lateReader{reading: make(chan struct{}), cleared: make(chan struct{})}
	done := make(chan struct{})
	var group sync.WaitGroup
	for range 4 {
		other := s.connect(t, acmeOptions(s))
		group.Add(1)
		go func() {
			defer group.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				if _, err := envelope.Seal(other, envelopeData(10), envelopeContext); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	group.Add(1)
	go func() {
		defer group.Done()
		defer close(done)
		if err := envelope.SealStream(client, late, io.Discard, envelopeContext); err != nil {
			t.Error(err)
		}
	}()
	<-late.reading
	// It waits for the calls running.
	group.Add(1)
	go func() {
		defer group.Done()
		if err := envelope.SetSegmentSize(1024); err != nil {
			t.Error(err)
		}
	}()
	time.Sleep(200 * time.Millisecond)
	if err := envelope.ClearDataKeys(); err != nil {
		t.Error(err)
	}
	close(late.cleared)
	group.Wait()
	if !late.inTime {
		t.Error("ClearDataKeys waited for the calls running or for the setting")
	}
}

func TestEnvelopeGoroutinesShareAnEnvelopeAndAPool(t *testing.T) {
	s := needServer(t)
	key := kmsKey(t, s.connect(t, acmeOptions(s)))
	pool, err := kmipkit.NewPool(acmeOptions(s), 3)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	envelope := newEnvelope(t, key)
	if err := envelope.ReuseDataKey(5, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := envelope.CacheDataKeys(5, time.Minute); err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	failures := make(chan error, 60)
	for range 6 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for i := range 10 {
				client, err := pool.Acquire(context.Background())
				if err != nil {
					failures <- err
					return
				}
				sealed, err := envelope.Seal(client, envelopeData(i), envelopeContext)
				if err == nil {
					var opened kmipkit.Secret
					opened, err = envelope.Open(client, sealed, envelopeContext)
					if err == nil && !bytes.Equal(opened, envelopeData(i)) {
						err = errors.New("opened another thing")
					}
				}
				_ = client.Close()
				if err != nil {
					failures <- err
				}
			}
		}()
	}
	wait.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
}

func TestEnvelopeTheExampleOpensWhatItSealed(t *testing.T) {
	s := needServer(t)
	dir := t.TempDir()
	if out, err := goCommand(t, ".", "", "build", "-o", dir+string(filepath.Separator), "./examples/envelope").CombinedOutput(); err != nil {
		t.Fatalf("the example does not build:\n%s", out)
	}
	out, err := example(dir, "envelope",
		"KMIP_HOST=localhost",
		"KMIP_PORT="+strconv.Itoa(int(s.identityPorts[acmeServer])),
		"KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"),
		"KMIP_KEY="+s.file("client.key")).Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, line := range []string{"under the KMS key created here", "opened: ES91 2100 0418 4502 0005 1332", "with suite 2: 29 bytes open too", "with another context: INTEGRITY",
		"rewrap_files: 2 rewrapped, 0 failed", "again: 0 rewrapped, 2 already done",
		"100 values sealed and opened with 2 calls to the KMS"} {
		if !strings.Contains(string(out), line) {
			t.Errorf("%q is not in:\n%s", line, out)
		}
	}
}
