// Command kmipkit-verify-go verifies what a KMIP server does: it tries
// everything KMIP defines against it with KMIPKit, through the Go binding,
// check by check, and writes what it found as a report.
//
//	kmipkit-verify-go --host kms.example.com \
//	    --ca ca.crt --cert client.crt --key client.key
//
// --help lists the options (options.go); every one can be given in the
// environment too. One run tries every check in each KMIP version
// (--versions; those the server offers by default) over each transport
// (--transports; TTLV over TLS by default).
//
// Every check is tried two ways. First the standard way: the library as it
// is by default, which is what KMIP says and nothing else. If that does not
// pass, the flexible way: with the options the library has to adapt to a
// server (enumerations in hexadecimal in JSON and XML, unreadable attributes
// kept instead of failing, the items of the product --vendor names by name).
// A check that passes either way passes, and the report says which; only one
// that fails both ways fails.
//
// --suite says what is tried (--list-suites): what KMIP defines, by default.
// Each suite has its own result. A check that needs an option or an operation
// that is not there is not run, which is no failure.
//
// A check never stops the run: its outcome is recorded (pass, the server
// refuses, the library fails, the result is wrong) and the next one starts.
// Every object a check creates has a name starting with `kmipkit-interop-`
// and is destroyed when the check ends.
//
// The report is `<name>-results.md` in --output. With --claims, it compares
// the outcomes with what the server's documentation says, which a file in
// verifications/vendors holds as data. With --profile, the flexible way is the
// settings of that profile.
//
// The process ends with 0 when the verification was done, whatever the
// server supports; with 1 when it could not be done (the server cannot be
// reached, an option is wrong), left objects on the server, or the
// constraints or the defaults of the server are not those of before.
//
// This is the Go counterpart of verifications/runners/rust and verifications/runners/c: the
// same options, the same checks and the same report, so that they can be
// compared.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// selectedTransports are the transports --transports names; TTLV over TLS,
// which every KMIP server has, when it is not set.
func selectedTransports() ([]transport, error) {
	keys, ok := optionList("transports")
	if !ok {
		return []transport{transportTTLVTLS}, nil
	}
	var selected []transport
	for _, key := range keys {
		found := transport(-1)
		for t := range transportCount {
			if t.key() == key {
				found = t
			}
		}
		if found < 0 {
			return nil, fmt.Errorf("--transports %s: it is one of ttlv-tls, ttlv-https, json-https, xml-https", key)
		}
		already := false
		for _, t := range selected {
			already = already || t == found
		}
		if !already {
			selected = append(selected, found)
		}
	}
	return selected, nil
}

// askedVersions are the versions --versions names; none if it is not set.
func askedVersions() ([]kmipkit.Version, error) {
	names, _ := optionList("versions")
	var versions []kmipkit.Version
	for _, name := range names {
		version, ok := versionFromLabel(name)
		if !ok {
			return nil, fmt.Errorf("--versions %s: KMIPKit speaks 2.0, 2.1 and 3.0", name)
		}
		already := false
		for _, v := range versions {
			already = already || v == version
		}
		if !already {
			versions = append(versions, version)
		}
	}
	return versions, nil
}

// identify asks the server who it is and which versions it has.
func identify(t transport, version kmipkit.Version) (serverIdentity, error) {
	var server serverIdentity
	client, err := connect(t, version, wayStandard, reach{})
	if err != nil {
		failed := failure(err)
		if failed.Hint != "" {
			return server, fmt.Errorf("cannot connect over %s: %s. %s", t.label(), failed.Message, failed.Hint)
		}
		return server, fmt.Errorf("cannot connect over %s: %s", t.label(), failed.Message)
	}
	defer client.Close()

	if discovered, err := client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{}); err == nil {
		listed := make([]string, len(discovered.ProtocolVersions))
		for i, item := range discovered.ProtocolVersions {
			major, _ := item.Child(kmipkit.TagProtocolVersionMajor).AsInteger()
			minor, _ := item.Child(kmipkit.TagProtocolVersionMinor).AsInteger()
			listed[i] = fmt.Sprintf("%d.%d", major, minor)
		}
		server.versions = strings.Join(listed, ", ")
	}
	answer, err := client.Query(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation},
	})
	if err == nil {
		if answer.VendorIdentification != nil {
			server.vendor = *answer.VendorIdentification
		}
		if name, ok := answer.ServerInformation.Child(kmipkit.TagServerName).AsText(); ok {
			server.name = name
		}
		if text, ok := answer.ServerInformation.Child(kmipkit.TagServerVersion).AsText(); ok {
			server.version = text
		}
	}
	return server, nil
}

// fileName is the name of the report file: letters, digits, dots and hyphens.
func fileName(server serverIdentity) string {
	name := option("name")
	if name == "" {
		name = server.name + " " + server.version
	}
	var slug strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case isAlnum(c) || c == '.':
			slug.WriteString(strings.ToLower(string(c)))
		case slug.Len() > 0 && !strings.HasSuffix(slug.String(), "-"):
			slug.WriteByte('-')
		}
	}
	result := strings.TrimRight(slug.String(), "-")
	if result == "" {
		return "kmip-server"
	}
	return result
}

// command is the options that say what was verified, as a command line: no
// files and no secrets, so that the report can show it.
func command() string {
	var parts []string
	for _, name := range []string{"host", "transports", "versions", "tls-port", "https-port",
		"https-path", "connection", "vendor", "name", "suite", "file-size", "concurrency"} {
		if value := option(name); value != "" {
			parts = append(parts, "--"+name+" "+value)
		}
	}
	if option("server-settings") != "" {
		parts = append(parts, "--server-settings")
	}
	for _, name := range []string{"profile", "claims"} {
		path := option(name)
		if path == "" {
			continue
		}
		// An absolute path says where the files of whoever ran it are.
		if strings.HasPrefix(path, "/") && !strings.HasSuffix(path, "/") {
			path = path[strings.LastIndex(path, "/")+1:]
		}
		parts = append(parts, "--"+name+" "+path)
	}
	return strings.Join(parts, " ")
}

// runVerification is the run. It returns 0 if the verification was done,
// 1 if it left something undone, and an error if it could not be done at all.
func runVerification() (int, error) {
	if option("help") != "" {
		fmt.Print(usage())
		return 0, nil
	}
	if option("list-suites") != "" {
		fmt.Print(suitesText())
		return 0, nil
	}
	if option("host") == "" {
		return 1, errors.New("--host is required (--help lists the options)")
	}
	// The product --vendor names, among those KMIPKit has tables for.
	product := ""
	if vendor := option("vendor"); vendor != "" {
		var ok bool
		if product, ok = kmipkit.VendorProduct(vendor); !ok {
			return 1, fmt.Errorf("--vendor %s: KMIPKit has tables for %s", vendor,
				strings.Join(kmipkit.VendorProducts(), ", "))
		}
	}
	profile, err := serverProfile()
	if err != nil {
		return 1, err
	}
	if _, err := secondProfile(); err != nil {
		return 1, err
	}
	var documented *claims
	if path := option("claims"); path != "" {
		text, err := os.ReadFile(path)
		if err != nil {
			return 1, err
		}
		if documented, err = parseClaims(string(text)); err != nil {
			return 1, fmt.Errorf("%s: %v", path, err)
		}
	}
	transports, err := selectedTransports()
	if err != nil {
		return 1, err
	}
	versions, err := askedVersions()
	if err != nil {
		return 1, err
	}
	first := kmipkit.Version(0)
	if len(versions) > 0 {
		first = versions[0]
	}
	server, err := identify(transports[0], first)
	if err != nil {
		return 1, err
	}
	fmt.Printf("server: %s %s\n", server.name, server.version)
	if len(versions) == 0 {
		// Those of the versions KMIPKit speaks that the server offers.
		offered := ", " + server.versions + ","
		for _, v := range allVersions {
			if strings.Contains(offered, ", "+versionLabel(v)+",") {
				versions = append(versions, v)
			}
		}
		if len(versions) == 0 {
			return 1, fmt.Errorf("the server offers no KMIP version KMIPKit speaks (Discover Versions: %s); "+
				"--versions says which to try anyway", server.versions)
		}
	}

	// Every version over every transport, in the order of the report.
	var configs []config
	for _, v := range versions {
		for _, t := range transports {
			configs = append(configs, config{v, t})
		}
	}

	// Before anything else is asked, whatever the suites.
	had := lookAtSettings(configs)
	settings := had.before()
	for _, note := range settings.notes {
		fmt.Println(note)
	}
	for _, warning := range settings.warnings {
		fmt.Printf("WARNING: %s\n", warning)
	}

	var all []record
	var leftBehind []string
	for _, c := range configs {
		fmt.Printf("--- KMIP %s ---\n", c.label())
		s := newSession(c)
		checksOperations(s)
		checksMessages(s)
		checksConnection(s)
		checksObjects(s)
		checksAlgorithms(s)
		checksAttributes(s)
		checksVersions(s)
		checksAgility(s)
		checksPolicies(s)
		checksEnvelope(s)
		checksData(s)
		checksClient(s)
		checksSigning(s)
		checksTransfer(s)
		checksVendor(s)
		for _, of := range askedSuites() {
			fmt.Printf("%s, %s: %s\n", of.key, c.label(), tallyOf(s.records, of, &c))
		}
		all = append(all, s.records...)
		leftBehind = append(leftBehind, s.leftBehind...)
		s.close()
	}

	changed := had.changed(lookAtSettings(configs))
	settings.warnings = append(settings.warnings, changed...)
	fmt.Println("--- result of each suite ---")
	for _, of := range askedSuites() {
		t := tallyOf(all, of, nil)
		fmt.Printf("%s: %s%s\n", of.key, t, settings.doubt(t))
	}
	for _, warning := range changed {
		fmt.Printf("WARNING: %s\n", warning)
	}

	r := &run{records: all, configs: configs, server: server, leftBehind: leftBehind, settings: settings,
		claims: documented, vendor: product, profile: profile, command: command()}
	document := r.render()
	if option("only") != "" {
		fmt.Println("partial run (--only): the report is not written")
	} else {
		directory := option("output")
		if directory == "" {
			directory = "."
		}
		path := directory + "/" + fileName(server) + "-results.md"
		if err := os.MkdirAll(filepath.Clean(directory), 0o777); err != nil {
			return 1, err
		}
		if err := os.WriteFile(path, []byte(document), 0o666); err != nil {
			return 1, err
		}
		fmt.Printf("report written to %s\n", path)
	}

	result := 0
	if len(changed) > 0 {
		result = 1
	}
	if len(leftBehind) > 0 {
		fmt.Fprintf(os.Stderr, "objects left on the server: %s\n", strings.Join(leftBehind, ", "))
		result = 1
	}
	// A check that could not even reach the server says nothing about it.
	unreachable := 0
	for _, r := range all {
		if r.outcome.kind == outcomeTransport && r.outcome.step == "connect" {
			unreachable++
		}
	}
	if unreachable > 0 {
		fmt.Fprintf(os.Stderr, "%d checks could not connect\n", unreachable)
		result = 1
	}
	return result, nil
}

func main() {
	// OpenSSL keeps its errors per thread: the checks run on one goroutine,
	// locked to one thread, so that s.localOK reads the error of the call
	// that failed.
	runtime.LockOSThread()
	result := 1
	err := parseOptions(os.Args[1:])
	if err == nil {
		result, err = runVerification()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "kmipkit-verify-go: %v\n", err)
		result = 1
	}
	os.Exit(result)
}
