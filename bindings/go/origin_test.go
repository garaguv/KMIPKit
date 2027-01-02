package kmipkit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Where an error comes from, its detail, and the library's logs.

func TestTheOriginOfEveryKind(t *testing.T) {
	server := map[kmipkit.Status]bool{
		kmipkit.StatusServer: true, kmipkit.StatusPending: true, kmipkit.StatusNotPerformed: true,
	}
	for _, kind := range []kmipkit.Status{
		kmipkit.StatusConfiguration, kmipkit.StatusConnection, kmipkit.StatusTimeout, kmipkit.StatusTLS,
		kmipkit.StatusInvalidRequest, kmipkit.StatusInvalidResponse, kmipkit.StatusServer,
		kmipkit.StatusPending, kmipkit.StatusNotPerformed, kmipkit.StatusPoolTimeout,
		kmipkit.StatusNoCommonVersion, kmipkit.StatusHTTP, kmipkit.StatusListenerClosed,
		kmipkit.StatusInvalidArgument, kmipkit.StatusInternal, kmipkit.StatusCancelled,
	} {
		want, prefix := kmipkit.OriginLibrary, "KMIPKit: "
		if server[kind] {
			want, prefix = kmipkit.OriginServer, "KMIP server: "
		}
		var err error = fmt.Errorf("wrapped: %w", &kmipkit.Error{Kind: kind})
		var failure *kmipkit.Error
		expect(t, errors.As(err, &failure) && failure.Origin() == want && kind.Origin() == want, kind.String())
		expect(t, errors.Is(err, kmipkit.ErrServer) == server[kind], kind.String()+" and ErrServer")
		expect(t, errors.Is(err, kmipkit.ErrLibrary) == !server[kind], kind.String()+" and ErrLibrary")
		expect(t, failure.Error() == prefix+kind.String(), failure.Error())
	}
	expect(t, kmipkit.StatusOK.Origin() == 0, "OK is no error")
	expect(t, kmipkit.OriginServer.String() == "server" && kmipkit.OriginLibrary.String() == "library", "names")
}

func TestTheServersErrorsAndTheLibrarys(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	_, err := client.Get(context.Background(), kmipkit.NewGetRequest(kmipkit.TextID("`kmip_locate`")))
	expect(t, errors.Is(err, kmipkit.ErrServer) && !errors.Is(err, kmipkit.ErrLibrary), errString(err))
	var refusal *kmipkit.Error
	expect(t, errors.As(err, &refusal), "an *Error")
	// What the server wrote is left as it is; the hint has the names of Go.
	expect(t, err.Error() == "KMIP server: Get refused (Item Not Found): \"no object `kmip_locate`\"", err.Error())
	expect(t, strings.Contains(refusal.Hint, "`Client.Locate`"), refusal.Hint)
	expect(t, refusal.Detail() == "", refusal.Detail())

	options := s.options()
	options.Port = 1
	_, err = kmipkit.Connect(options)
	expect(t, errors.Is(err, kmipkit.ErrLibrary) && !errors.Is(err, kmipkit.ErrServer), errString(err))
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure), "an *Error")
	expect(t, strings.HasPrefix(err.Error(), "KMIPKit: could not connect to localhost:1"), err.Error())
	expect(t, strings.Contains(failure.Detail(), "os error") && !strings.Contains(err.Error(), "os error"), failure.Detail())
}

// lineHandler keeps the lines it is given.
type lineHandler struct {
	mu        sync.Mutex
	level     slog.Level
	lines     []slog.Record
	debugSeen chan<- struct{}
}

func (h *lineHandler) Enabled(_ context.Context, level slog.Level) bool { return level >= h.level }
func (h *lineHandler) WithAttrs([]slog.Attr) slog.Handler               { return h }
func (h *lineHandler) WithGroup(string) slog.Handler                    { return h }
func (h *lineHandler) Handle(_ context.Context, record slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lines = append(h.lines, record)
	if record.Level == slog.LevelDebug {
		select {
		case h.debugSeen <- struct{}{}:
		default:
		}
	}
	return nil
}

// take is what was kept, by level, and all of it as text; it is forgotten.
func (h *lineHandler) take() (map[slog.Level]int, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	levels, text := map[slog.Level]int{}, strings.Builder{}
	for _, line := range h.lines {
		levels[line.Level]++
		text.WriteString(line.Message + "\n")
		line.Attrs(func(a slog.Attr) bool { text.WriteString(a.String() + "\n"); return true })
	}
	h.lines = nil
	return levels, text.String()
}

const (
	logPassword  = "a-password-that-must-not-leak"
	logPlaintext = "PLAINTEXT-THAT-MUST-NOT-LEAK"
)

// lifeOfAKey makes, uses and destroys a key, with a refusal on the way, and
// returns its bytes.
func lifeOfAKey(client *kmipkit.Client) ([]byte, error) {
	ctx := context.Background()
	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
	if err != nil {
		return nil, err
	}
	id := created.UniqueIdentifier
	if _, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: id}); err != nil {
		return nil, err
	}
	if _, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(id, []byte(logPlaintext))); err != nil {
		return nil, err
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id))
	if err != nil {
		return nil, err
	}
	key, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return nil, err
	}
	if _, err := client.Get(ctx, kmipkit.NewGetRequest(kmipkit.TextID("no-such-object"))); !errors.Is(err, kmipkit.ErrServer) {
		return nil, fmt.Errorf("the server has no such object: %v", err)
	}
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
	if _, err := client.Retire(ctx, id, reason); err != nil {
		return nil, err
	}
	return key, nil
}

func TestTheLogsAreOffUntilTurnedOnAndCarryNoSecret(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Username, options.Password = "logs", logPassword
	defer kmipkit.DisableLogging()

	handler := &lineHandler{level: kmipkit.LevelTrace}
	previous := slog.Default()
	defer slog.SetDefault(previous)
	slog.SetDefault(slog.New(handler))
	once := func() []byte {
		t.Helper()
		client, err := kmipkit.Connect(options)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		key, err := lifeOfAKey(client)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}

	// Off: nothing, whatever the logger would take.
	once()
	levels, _ := handler.take()
	_, on := kmipkit.LoggingLevel()
	expect(t, len(levels) == 0 && !on, fmt.Sprint("off: ", levels, on))

	// Everything, from several goroutines, to the default logger.
	kmipkit.EnableLogging(kmipkit.LevelTrace, nil)
	level, on := kmipkit.LoggingLevel()
	expect(t, on && level == kmipkit.LevelTrace, "at trace")
	pool, err := kmipkit.NewPool(options, 2)
	if err != nil {
		t.Fatal(err)
	}
	keys, failures := make([][]byte, 4), make([]error, 4)
	var all sync.WaitGroup
	for n := range keys {
		all.Add(1)
		go func() {
			defer all.Done()
			client, err := pool.Acquire(context.Background())
			if err != nil {
				failures[n] = err
				return
			}
			defer client.Close()
			keys[n], failures[n] = lifeOfAKey(client)
		}()
	}
	all.Wait()
	pool.Close()
	expect(t, errors.Join(failures...) == nil, fmt.Sprint(failures))
	levels, text := handler.take()
	for _, level := range []slog.Level{slog.LevelError, slog.LevelInfo, slog.LevelDebug, kmipkit.LevelTrace} {
		expect(t, levels[level] > 0, fmt.Sprint("no line at ", level))
	}
	expect(t, strings.Contains(text, "target=kmipkit::client") && strings.Contains(text, "conn="), "the targets")
	expect(t, strings.Count(text, "KMIP server: Get refused") >= 4 && strings.Contains(text, "`Client.Locate`"), "the refusals")
	for _, secret := range append(keys, []byte(logPassword), []byte(logPlaintext)) {
		expect(t, len(secret) > 0, "a secret to look for")
		expect(t, !strings.Contains(text, string(secret)) &&
			!strings.Contains(strings.ToLower(text), hex.EncodeToString(secret)) &&
			!strings.Contains(text, base64.RawStdEncoding.EncodeToString(secret)), "a secret is in the logs")
	}

	// A level leaves out what is more detailed; a logger of the program.
	own := &lineHandler{level: kmipkit.LevelTrace}
	kmipkit.EnableLogging(slog.LevelInfo, slog.New(own))
	once()
	levels, _ = own.take()
	others, _ := handler.take()
	expect(t, levels[slog.LevelInfo] > 0 && levels[slog.LevelDebug] == 0 && levels[kmipkit.LevelTrace] == 0, fmt.Sprint(levels))
	expect(t, len(others) == 0, "the default logger has nothing")

	// Off again.
	kmipkit.DisableLogging()
	once()
	levels, _ = own.take()
	_, on = kmipkit.LoggingLevel()
	expect(t, len(levels) == 0 && !on, "off again")
}

func TestTheLevelsOfTheLogs(t *testing.T) {
	defer kmipkit.DisableLogging()
	logger := slog.New(&lineHandler{})
	for given, want := range map[slog.Level]slog.Level{
		slog.LevelError: slog.LevelError, slog.LevelWarn: slog.LevelWarn, slog.LevelInfo: slog.LevelInfo,
		slog.LevelDebug: slog.LevelDebug, kmipkit.LevelTrace: kmipkit.LevelTrace,
		slog.LevelWarn + 1: slog.LevelError, slog.LevelDebug - 1: slog.LevelDebug, -100: kmipkit.LevelTrace,
	} {
		kmipkit.EnableLogging(given, logger)
		level, on := kmipkit.LoggingLevel()
		expect(t, on && level == want, fmt.Sprint(given, " is ", level, ", not ", want))
	}
	kmipkit.EnableLogging(slog.LevelError+1, logger)
	_, on := kmipkit.LoggingLevel()
	expect(t, !on, "above error, nothing")
}

type panics struct{ lineHandler }

func (*panics) Handle(context.Context, slog.Record) error { panic("the handler broke") }

func TestAHandlerThatPanicsHarmsNothing(t *testing.T) {
	s := needServer(t)
	defer kmipkit.DisableLogging()
	kmipkit.EnableLogging(kmipkit.LevelTrace, slog.New(&panics{lineHandler{level: kmipkit.LevelTrace}}))
	client := s.connect(t, s.options())
	if _, err := lifeOfAKey(client); err != nil {
		t.Error(err)
	}
}

// TestTheEnvironmentTurnsTheLogsOn runs this test again in a process of its
// own, as the library reads KMIPKIT_LOG once.
func TestTheEnvironmentTurnsTheLogsOn(t *testing.T) {
	if os.Getenv("KMIPKIT_LOGS_CHILD") != "" {
		_, err := kmipkit.Connect(&kmipkit.Options{Host: "localhost", Port: 1})
		level, on := kmipkit.LoggingLevel()
		fmt.Println("child:", level, on, errors.Is(err, kmipkit.StatusConnection))
		return
	}
	run := func(environment ...string) (out, problems string) {
		t.Helper()
		command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		for _, variable := range os.Environ() {
			if !strings.HasPrefix(variable, "KMIPKIT_LOG") {
				command.Env = append(command.Env, variable)
			}
		}
		command.Env = append(append(command.Env, "KMIPKIT_LOGS_CHILD=1"), environment...)
		var errOutput bytes.Buffer
		command.Stderr = &errOutput
		output, err := command.Output()
		if err != nil {
			t.Fatalf("%v\n%s\n%s", err, output, errOutput.String())
		}
		return regexp.MustCompile(`child: .*`).FindString(string(output)), errOutput.String()
	}
	const line = "KMIPKit: could not connect to localhost:1"

	out, problems := run()
	expect(t, out == "child: INFO false true" && problems == "", out+problems)
	out, problems = run("KMIPKIT_LOG=debug")
	expect(t, out == "child: DEBUG true true" && strings.Contains(problems, line), out+problems)
	file := filepath.Join(t.TempDir(), "kmipkit.log")
	out, problems = run("KMIPKIT_LOG=error", "KMIPKIT_LOG_FILE="+file)
	written, err := os.ReadFile(file)
	expect(t, out == "child: ERROR true true" && problems == "" && err == nil && strings.Contains(string(written), line),
		out+problems+string(written))
	out, problems = run("KMIPKIT_LOG=loud")
	expect(t, out == "child: INFO false true" && strings.Count(problems, "\n") == 1, out+problems)
}

// connecting fails to connect, again and again, until stop is closed: lines
// of the logs without a server.
func connecting(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		default:
			if client, err := kmipkit.Connect(&kmipkit.Options{Host: "localhost", Port: 1}); err == nil {
				client.Close()
			}
		}
	}
}

// Turning the logs on and off under lines in flight: they are for the logger
// of the program, or for nobody, never for the default one.
func TestALineInFlightIsNotForAnotherLogger(t *testing.T) {
	defer kmipkit.DisableLogging()
	others := &lineHandler{level: kmipkit.LevelTrace}
	previous := slog.Default()
	defer slog.SetDefault(previous)
	slog.SetDefault(slog.New(others))

	ctx, cancel := context.WithCancel(context.Background())
	var all sync.WaitGroup
	defer all.Wait()
	defer cancel()

	debugSeen := make(chan struct{}, 1)
	detailed := &lineHandler{level: kmipkit.LevelTrace, debugSeen: debugSeen}
	brief := &lineHandler{level: kmipkit.LevelTrace}
	kmipkit.EnableLogging(kmipkit.LevelTrace, slog.New(detailed))
	for range 4 {
		all.Add(1)
		go func() { defer all.Done(); connecting(ctx.Done()) }()
	}
	// Wait for one of the workers to log before switching loggers. On a
	// loaded runner the whole switching loop can finish before a worker logs.
	select {
	case <-debugSeen:
	case <-time.After(10 * time.Second):
		t.Fatal("none of the connections logged at debug level")
	}
	for range 100 {
		kmipkit.EnableLogging(kmipkit.LevelTrace, slog.New(detailed))
		time.Sleep(time.Millisecond)
		kmipkit.EnableLogging(slog.LevelError, slog.New(brief))
		time.Sleep(time.Millisecond)
		kmipkit.DisableLogging()
	}
	cancel()
	all.Wait()
	levels, text := others.take()
	expect(t, len(levels) == 0, "lines for the default logger: "+text)
	levels, text = brief.take()
	expect(t, levels[slog.LevelDebug] == 0 && levels[slog.LevelInfo] == 0, "lines nobody asked for: "+text)
	levels, _ = detailed.take()
	expect(t, levels[slog.LevelDebug] > 0, "the lines asked for")
}

// turnsOff turns the logs off from inside a line, once another goroutine is
// changing them too.
type turnsOff struct {
	lineHandler
	entered chan struct{}
	once    sync.Once
}

func (h *turnsOff) Handle(context.Context, slog.Record) error {
	h.once.Do(func() {
		close(h.entered)
		time.Sleep(200 * time.Millisecond)
		kmipkit.DisableLogging()
	})
	return nil
}

func TestAHandlerTurnsTheLogsOffWhileAnotherGoroutineDoes(t *testing.T) {
	handler := &turnsOff{lineHandler: lineHandler{level: kmipkit.LevelTrace}, entered: make(chan struct{})}
	kmipkit.EnableLogging(kmipkit.LevelTrace, slog.New(handler))
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { connecting(stop); close(done) }()
	go func() {
		<-handler.entered
		kmipkit.DisableLogging()
		close(stop)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the two wait for each other")
	}
	_, on := kmipkit.LoggingLevel()
	expect(t, !on, "off")
}

// TestAProcessEndsWithLinesInFlight runs this test again in processes of
// their own, which end while the library gives lines to Go: nothing to turn
// off first, as Go's runtime lasts as long as the process.
func TestAProcessEndsWithLinesInFlight(t *testing.T) {
	if os.Getenv("KMIPKIT_END_CHILD") != "" {
		kmipkit.EnableLogging(kmipkit.LevelTrace, slog.New(&lineHandler{level: kmipkit.LevelTrace}))
		for range 4 {
			go connecting(nil)
		}
		time.Sleep(50 * time.Millisecond)
		os.Exit(0)
	}
	for range 10 {
		command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		command.Env = append(os.Environ(), "KMIPKIT_END_CHILD=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
	}
}
