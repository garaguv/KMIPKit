package kmipkit_test

// Detecting the profile of a server, and loading profiles at run time
// (docs/profiles.md, decision 0031). The servers of these tests are those
// the test server starts with --identity (server_test.go: identities):
// each answers Query as the product it was told, and is otherwise like the
// first. The first answers Query without saying what it is.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// A profile loaded is the library's until the program ends, and every
// later test would see it: in the hints that name the profiles, in
// Profiles. The test that loads one runs in a process of its own
// (inOwnProcess), so that the others see only the built-in profiles
// however the tests are run.
//
// The servers of identities, by their place in it.
const (
	cosmianServer = iota
	cosmianNextServer
	acmeServer
	exampleServer
)

// The example profile file: Example KMS 1.2.0, masks as numbers and
// enumeration values in hexadecimal.
var exampleProfileFile = filepath.Join("..", "..", "crates", "kmipkit", "tests", "profile-files", "example-kms.yaml")

const exampleKMS, exampleKMSVersion = "Example KMS", "1.2.0"

// identified is a client of the server of identities at index.
func identified(t *testing.T, s *testServer, index int) *kmipkit.Client {
	t.Helper()
	options := s.options()
	options.Port = s.identityPorts[index]
	return s.connect(t, options)
}

// ownProcess is set in the environment of a test run by inOwnProcess.
const ownProcess = "KMIPKIT_GO_TEST_OWN_PROCESS"

// inOwnProcess is true in a process of the test's own, where it goes on;
// elsewhere it runs the test in one (the test binary again, only that
// test, with the same test server's program) and is false once that has
// passed.
func inOwnProcess(t *testing.T, s *testServer) bool {
	t.Helper()
	if os.Getenv(ownProcess) == t.Name() {
		return true
	}
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(), ownProcess+"="+t.Name(), "KMIPKIT_TEST_SERVER="+s.program)
	out, err := child.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("in a process of its own: %v\n%s", err, out)
	}
	return false
}

// detectedAt is what DetectProfile says of the server of identities at
// index.
func detectedAt(t *testing.T, s *testServer, index int) kmipkit.DetectedProfile {
	t.Helper()
	detected, err := identified(t, s, index).DetectProfile()
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	return detected
}

// A built-in profile says where it was measured and how its server names
// itself; one the library does not have says nothing.
func TestAProfileSaysWhereItComesFromAndHowItsServerNamesItself(t *testing.T) {
	cosmian, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, cosmian.BuiltIn() && cosmian.Source() != "", "a built-in profile: "+cosmian.Source())
	identity := cosmian.Identifies()
	expect(t, identity != nil && *identity == kmipkit.ProfileIdentity{
		VendorIdentification: "cosmian",
		ServerName:           cosmianKMS,
		VersionFrom:          kmipkit.VersionFromServerVersion,
	}, fmt.Sprint(identity))

	unknown := kmipkit.Profile{Product: cosmianKMS, Version: "5.31.0"}
	expect(t, !unknown.BuiltIn() && unknown.Source() == "" && unknown.Identifies() == nil, "an unknown profile")
}

// A known product at a known version: its profile, and the connection
// goes on with the settings it had.
func TestDetectionSuggestsTheProfileAndChangesNothing(t *testing.T) {
	s := needServer(t)
	client := identified(t, s, cosmianServer)
	before, err := client.Settings()
	if err != nil {
		t.Fatal(err)
	}
	detected, err := client.DetectProfile()
	if err != nil {
		t.Fatal(err)
	}
	cosmian, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, detected.VendorIdentification == "cosmian" && detected.ServerName == cosmianKMS &&
		detected.ProductName == "" && detected.ServerVersion == cosmianKMSVersion &&
		detected.Version == cosmianKMSVersion && detected.Product == cosmianKMS, fmt.Sprintf("%#v", detected))
	expect(t, len(detected.Profiles) == 1 && *detected.Profiles[0] == *cosmian, fmt.Sprint(detected.Profiles))
	expect(t, detected.Profile() != nil && *detected.Profile() == *cosmian, "Profile()")
	expect(t, detected.Nearest == nil, "no nearest")
	expect(t, strings.Contains(detected.String(), "its profile: Cosmian KMS 5.30.0"), detected.String())
	expect(t, fmt.Sprint(detected) == detected.String(), "fmt prints the sentence")

	// Nothing applied: the connection's settings are those it had, and it
	// still works.
	after, err := client.Settings()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, after == before && after == kmipkit.Settings{}, fmt.Sprint(after))
	if _, err := client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{}); err != nil {
		t.Fatalf("the connection after detecting: %v", err)
	}
}

// Another version of a known product: no profile, only the nearest older
// one for the program to decide on.
func TestANewerVersionHasOnlyTheNearestOlderProfile(t *testing.T) {
	detected := detectedAt(t, needServer(t), cosmianNextServer)
	expect(t, detected.Product == cosmianKMS && detected.Version == "5.31.0", fmt.Sprintf("%#v", detected))
	expect(t, len(detected.Profiles) == 0 && detected.Profile() == nil, fmt.Sprint(detected.Profiles))
	expect(t, detected.Nearest != nil && detected.Nearest.String() == "Cosmian KMS 5.30.0", fmt.Sprint(detected.Nearest))
	expect(t, strings.Contains(detected.String(), "only the program"), detected.String())
}

// A product no profile identifies, and a server that does not say what it
// is.
func TestAnUnknownProductHasNoProfile(t *testing.T) {
	s := needServer(t)
	detected := detectedAt(t, s, acmeServer)
	expect(t, detected.VendorIdentification == "acme" && detected.ServerName == "Acme KMS" &&
		detected.Version == "1.0.0", fmt.Sprintf("%#v", detected))
	expect(t, detected.Product == "" && detected.Profile() == nil && detected.Nearest == nil, fmt.Sprintf("%#v", detected))
	expect(t, strings.Contains(detected.String(), "no profile identifies"), detected.String())

	silent, err := s.connect(t, s.options()).DetectProfile()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, silent.String() == "the server does not say which product it is", silent.String())
	expect(t, silent.VendorIdentification == "" && silent.Product == "" && silent.Profile() == nil, fmt.Sprintf("%#v", silent))
}

// A closed client detects nothing.
func TestAClosedClientDetectsNothing(t *testing.T) {
	s := needServer(t)
	client, err := kmipkit.Connect(s.options())
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	_, err = client.DetectProfile()
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint(err))
}

// A profile loaded from a file is the library's: found, listed, detected
// and used as a built-in one, the same each time it is loaded.
func TestAProfileLoadedFromAFileIsTheLibrarys(t *testing.T) {
	s := needServer(t)
	if !inOwnProcess(t, s) {
		return
	}
	// Before it is loaded, no profile identifies its server.
	_, err := kmipkit.FindProfile(exampleKMS, exampleKMSVersion)
	expect(t, err != nil, "not loaded yet")
	before := len(kmipkit.Profiles())
	detected := detectedAt(t, s, exampleServer)
	expect(t, detected.Product == "" && detected.Profile() == nil, detected.String())

	example, err := kmipkit.LoadProfile(exampleProfileFile, exampleKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, example.Product == exampleKMS && example.Version == exampleKMSVersion, example.String())
	expect(t, !example.BuiltIn() && example.Name() == "example_kms" && example.Vendor() == nil, example.Name())
	expect(t, example.Identifies() != nil && example.Identifies().VendorIdentification == "example",
		fmt.Sprint(example.Identifies()))
	settings := example.Settings()
	expect(t, settings.MaskNames == kmipkit.MaskNamesNumber &&
		settings.EnumerationNames == kmipkit.EnumerationNamesHexadecimal, fmt.Sprint(settings))

	// Loaded again, from the file or its text: the same profile.
	again, err := kmipkit.LoadProfile(exampleProfileFile, exampleKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, *again == *example, again.String())
	text, err := os.ReadFile(exampleProfileFile)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := kmipkit.ParseProfile(string(text), exampleKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, *parsed == *example, parsed.String())
	expect(t, kmipkit.LoadProfileFile(exampleProfileFile) == nil, "load the file again")
	expect(t, kmipkit.LoadProfileText(string(text)) == nil, "load the text again")
	expect(t, kmipkit.ValidateProfile(string(text)) == nil, "validate the text")

	// Found by its product, in any case, and listed once, after the
	// built-in ones.
	found, err := kmipkit.FindProfile("example kms", exampleKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, *found == *example, found.String())
	all := kmipkit.Profiles()
	expect(t, len(all) == before+1 && *all[before] == *example && all[0].BuiltIn(), fmt.Sprint(all))

	// Detected on its server, and used there by name.
	detected = detectedAt(t, s, exampleServer)
	expect(t, detected.Product == exampleKMS && detected.Profile() != nil && *detected.Profile() == *example,
		detected.String())
	options := s.options()
	options.Port = s.identityPorts[exampleServer]
	options.Profile = &kmipkit.Profile{Product: exampleKMS, Version: exampleKMSVersion}
	client := s.connect(t, options)
	connected, err := client.Settings()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, connected.MaskNames == kmipkit.MaskNamesNumber, fmt.Sprint(connected))

	// Identified from an answer to Query the program has.
	answer, err := client.Query(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation}})
	if err != nil {
		t.Fatal(err)
	}
	identified, err := kmipkit.IdentifyProfile(answer)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, identified.Profile() != nil && *identified.Profile() == *example, identified.String())
	expect(t, identified.String() == detected.String(), identified.String())

	// A version the file was not prepared for.
	_, err = kmipkit.LoadProfile(exampleProfileFile, "9.9.9")
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint(err))
}

// What is wrong with a document, or with the profile asked for, as values.
func TestWhatIsWrongIsSaidAsValues(t *testing.T) {
	valuesOf := func(err error) *kmipkit.ErrorValues {
		t.Helper()
		var failure *kmipkit.Error
		if !errors.As(err, &failure) || failure.Values == nil {
			t.Fatalf("no values: %v", err)
		}
		return failure.Values
	}
	_, err := kmipkit.FindProfile(cosmianKMS, "5.0.0")
	asked := valuesOf(err)
	expect(t, asked.Product == cosmianKMS && asked.ProductVersion == "5.0.0" &&
		slices.Contains(asked.ProductVersions, cosmianKMSVersion), fmt.Sprint("the profile: ", asked))
	// A BatchCount, an integer, of 3 bytes.
	_, err = kmipkit.Decode(kmipkit.EncodingTTLV, []byte{0x42, 0, 0x0D, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0})
	wrong := valuesOf(err)
	expect(t, wrong.TTLVProblem == kmipkit.TTLVProblemInvalidLength && wrong.TTLVValue == 3 &&
		wrong.FoundType == kmipkit.ItemTypeInteger && wrong.TTLVOffset >= 0, fmt.Sprint("the TTLV: ", wrong))
	_, err = kmipkit.Decode(kmipkit.EncodingJSON,
		[]byte(`{"tag":"RequestMessage","value":[{"tag":"BatchCount","type":"Integer","value":"x"}]}`))
	text := valuesOf(err)
	expect(t, text.ItemPath == "RequestMessage/BatchCount" && text.Problem != "" && text.TTLVOffset == -1,
		fmt.Sprint("the JSON: ", text))
}

// A text that is not a profile is refused, and says where and why.
func TestAProfileThatCannotBeLoadedIsRefusedWithWhereAndWhy(t *testing.T) {
	never := "format: 1\n" +
		"product: Bad KMS\n" +
		"versions: [\"1.0.0\"]\n" +
		"source: a test\n" +
		"settings:\n" +
		"  - setting: identifier_check\n" +
		"    value: off\n" +
		"    since: \"1.0.0\"\n" +
		"    note: {date: 2026-12-10, change: c, reason: r, standard: s, evidence: e}\n"
	refused := func(what string, err error, parts ...string) {
		t.Helper()
		var failure *kmipkit.Error
		if !errors.As(err, &failure) || failure.Kind != kmipkit.StatusInvalidArgument {
			t.Fatalf("%s: %v", what, err)
		}
		contains(t, failure.Message, parts...)
		if slices.Contains(parts, "line 6") {
			expect(t, failure.Values != nil && failure.Values.ProfileLine == 6 &&
				failure.Values.ProfileKey == "settings[0].setting", what+": where, as values")
		}
	}
	refused("validate", kmipkit.ValidateProfile(never), "line 6", "settings[0].setting", "never")
	refused("load the text", kmipkit.LoadProfileText(never), "line 6", "settings[0].setting")
	_, err := kmipkit.ParseProfile(never, "1.0.0")
	refused("parse", err, "line 6", "settings[0].setting")
	_, err = kmipkit.FindProfile("Bad KMS", "1.0.0")
	expect(t, err != nil, "a refused profile is not loaded")

	refused("a file that is not there", kmipkit.LoadProfileFile("/no/such/profile.yaml"), "/no/such/profile.yaml")
	_, err = kmipkit.LoadProfile("/no/such/profile.yaml", "1.0.0")
	refused("a file that is not there, at a version", err, "/no/such/profile.yaml")
	refused("a zero byte", kmipkit.ValidateProfile("format: 1\x00"), "zero byte")
	_, err = kmipkit.IdentifyProfile(nil)
	refused("no answer", err, "answer")
}

// Only VendorIdentification and ServerInformation are read, nor given to
// the library: a value elsewhere that no C structure could hold is no error.
func TestOnlyWhatIdentifiesAServerIsGivenToTheLibrary(t *testing.T) {
	vendor := "cosmian"
	answer := &kmipkit.QueryResponse{
		VendorIdentification: &vendor,
		ServerInformation: kmipkit.Structure(kmipkit.TagServerInformation,
			kmipkit.Text(kmipkit.TagServerName, "Cosmian KMS"),
			kmipkit.Text(kmipkit.TagServerVersion, "5.30.0")),
		ApplicationNamespaces: []string{"a\x00b"},
	}
	detected, err := kmipkit.IdentifyProfile(answer)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, detected.Profile() != nil && detected.Profile().String() == "Cosmian KMS 5.30.0", detected.String())
}
