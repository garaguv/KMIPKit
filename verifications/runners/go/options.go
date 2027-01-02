package main

// The options of a run: flags on the command line, or the same names in the
// environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// flag is one option: its name, the placeholder of its value (empty for a
// switch) and what it is for.
type flag struct {
	name, value, help string
}

// flags are every option, in the order --help lists them.
var flags = []flag{
	{"host", "HOST", "The server. The only option that is required."},
	{"suite", "LIST",
		"What is tried, separated by commas: kmip (the default), post-quantum, agility, data, " +
			"signing, transfer, client, or a part of one (kmip:algorithms). all is every suite but " +
			"load. --list-suites says what each one tries and needs."},
	{"list-suites", "",
		"Print the suites, their parts, what each needs of the server and its options."},
	{"transports", "LIST",
		"How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. " +
			"Every check runs once over each. Default: ttlv-tls."},
	{"versions", "LIST",
		"The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of " +
			"them the server lists in Discover Versions."},
	{"tls-port", "PORT", "The port of KMIP over TLS. Default: 5696."},
	{"https-port", "PORT", "The port of KMIP over HTTPS. Default: 5696."},
	{"https-path", "PATH", "The path of KMIP over HTTPS. Default: /kmip."},
	{"ca", "FILE", "The CA certificates the server is verified with (PEM)."},
	{"cert", "FILE", "The client certificate (PEM), with --key."},
	{"key", "FILE", "The client private key (PEM), with --cert."},
	{"pkcs12", "FILE", "The client certificate and key as a PKCS#12 archive."},
	{"pkcs12-password", "TEXT", "The password of the PKCS#12 archive."},
	{"server-name", "NAME", "The name the server certificate is checked against."},
	{"cipher-list", "LIST", "The TLS 1.2 cipher suites, as OpenSSL names them."},
	{"allow-common-name", "", "Take the server certificate by its Common Name, if it has no other name."},
	{"insecure", "", "Do not verify the server certificate."},
	{"ipv6-host", "ADDRESS", "An IPv6 address of the server, for the IPv6 check. Default: one --host has."},
	{"connection", "MODE",
		"The connection: persistent (one kept open, the default) or per-request (one for each " +
			"request, for a server that closes it after each answer)."},
	{"timeout", "SECONDS",
		"How long to wait for the server in each read and write. Default: 30."},
	{"username", "TEXT", "A Username and Password credential for every request."},
	{"password", "TEXT", "Its password. Better in the environment than as a flag."},
	{"vendor", "NAME",
		"The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are " +
			"written by name in the flexible way, and the suite vendor runs too."},
	{"profile", "FILE",
		"A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible " +
			"way is then its settings, at the newest version it lists, instead of every option " +
			"that adapts to a server."},
	{"claims", "FILE",
		"What the server's documentation says it supports, to compare with what is measured " +
			"(see verifications/vendors for the format)."},
	{"name", "NAME",
		"The name of the report file. Default: the server's name and version from Query."},
	{"output", "DIR", "Where the report is written. Default: the current directory."},
	{"only", "TEXT", "Run only the rows whose name contains this. No report is written."},
	{"server-settings", "",
		"Also try what changes the whole server for a moment, for every client: Set Constraints " +
			"and Set Defaults. What the server says it had is put back after each check, also if the " +
			"check fails; not if the run is stopped (Ctrl-C). Not on a server that others use."},
	{"policy", "PATH",
		"agility: policies of your own, a file or a folder, in place of the program's. Keys are " +
			"made by their recipes."},
	{"policy-signers", "FILE",
		"agility: the public keys (PEM) that sign the policies of --policy."},
	{"issuer", "ID",
		"agility: the certificate of the authority in the server that issues certificates."},
	{"file-size", "BYTES",
		"data: the size of the large file. Default: 5242881, up to 1073741824."},
	{"pkcs11-module", "FILE",
		"signing: the PKCS#11 module of KMIPKit, for the TLS servers that need it."},
	{"cloud-key", "FILE",
		"transfer: the public key of a real cloud (PEM or DER), to wrap with. Default: one made " +
			"here, with which the result is opened and compared."},
	{"to-host", "HOST",
		"transfer: the second server, which gets copies of keys that this program makes, and " +
			"destroys them. KMIP in TTLV over TLS."},
	{"to-port", "PORT",
		"transfer: its port. Default: 5696."},
	{"to-ca", "FILE",
		"transfer: the CA certificates it is verified with (PEM)."},
	{"to-cert", "FILE",
		"transfer: the client certificate for it (PEM), with --to-key."},
	{"to-key", "FILE",
		"transfer: the client private key for it (PEM), with --to-cert."},
	{"to-profile", "FILE",
		"transfer: its server profile, as --profile."},
	{"concurrency", "NUMBER",
		"client: how many threads, or calls at once. Default: 8, up to 256."},
	{"listen", "ADDRESS:PORT",
		"client: where to wait for the requests of the server, an address it can reach. The " +
			"certificate shown there is that of --cert."},
	{"verbose", "", "Print the checks that pass too."},
	{"help", "", "Print this."},
}

// What a run may ask of a machine: past it, an option is refused before
// anything is done.
const (
	maxFileSize    = 1 << 30
	maxConcurrency = 256
)

// given is the value each flag was given on the command line.
var given = map[string]string{}

func findFlag(name string) (flag, bool) {
	for _, f := range flags {
		if f.name == name {
			return f, true
		}
	}
	return flag{}, false
}

// parseOptions reads the command line; it returns what is wrong in it.
func parseOptions(arguments []string) error {
	for i := 0; i < len(arguments); i++ {
		argument := arguments[i]
		body, ok := strings.CutPrefix(argument, "--")
		if !ok {
			return fmt.Errorf("%s: options start with --", argument)
		}
		name, value, hasValue := strings.Cut(body, "=")
		f, known := findFlag(name)
		if !known {
			return fmt.Errorf("--%s: no such option", name)
		}
		switch {
		case f.value == "" && hasValue:
			return fmt.Errorf("--%s takes no value", f.name)
		case f.value == "":
			value = "yes"
		case hasValue:
		case i+1 < len(arguments):
			i++
			value = arguments[i]
		default:
			return fmt.Errorf("--%s needs a value", f.name)
		}
		given[f.name] = value
	}
	// Whatever is wrong with a port or a switch is said before anything is
	// done.
	if mode := valueOf("connection"); mode != "" && mode != "persistent" && mode != "per-request" {
		return fmt.Errorf("--connection %s: persistent or per-request", mode)
	}
	for _, name := range []string{"suite", "transports", "versions"} {
		if items, set := optionList(name); set && len(items) == 0 {
			return fmt.Errorf("--%s %s: the list is empty", name, option(name))
		}
	}
	if value := option("ipv6-host"); value != "" {
		// Without the zone of a link-local address, which is the system's.
		bare, _, _ := strings.Cut(value, "%")
		if address, err := netip.ParseAddr(bare); err != nil || !address.Is6() || address.Is4In6() {
			return fmt.Errorf("--ipv6-host %s: not an IPv6 address", value)
		}
	}
	for _, f := range flags {
		if value := valueOf(f.name); f.value == "PORT" && value != "" {
			if port, err := strconv.ParseUint(value, 10, 16); err != nil || port == 0 {
				return fmt.Errorf("--%s %s: a port is a number from 1 to 65535", f.name, value)
			}
		}
		if value := valueOf(f.name); f.value == "" && value != "" {
			if _, ok := switchValue(value); !ok {
				return fmt.Errorf("%s is %q: a switch is 1, true, yes or on, or 0, false, no or off",
					variable(f.name), value)
			}
		}
	}
	return checkSuiteOptions()
}

// checkSuiteOptions is what is wrong with --suite and the options of suites.
func checkSuiteOptions() error {
	if _, err := askedParts(); err != nil {
		return err
	}
	for _, of := range suites {
		for _, name := range of.options {
			if option(name) != "" && !asksSuite(of.key) {
				return fmt.Errorf("--%s is only for --suite %s", name, of.key)
			}
		}
	}
	for _, limit := range []struct {
		name string
		most int64
	}{{"file-size", maxFileSize}, {"concurrency", maxConcurrency}} {
		if value := option(limit.name); value != "" {
			if number, err := strconv.ParseInt(value, 10, 64); err != nil || number < 1 || number > limit.most {
				return fmt.Errorf("--%s %s: a number from 1 to %d", limit.name, value, limit.most)
			}
		}
	}
	if listen := option("listen"); listen != "" {
		if address, err := netip.ParseAddrPort(listen); err != nil || address.Port() == 0 {
			return fmt.Errorf("--listen %s: an IP address and a port", listen)
		}
	}
	for _, pair := range [][2]string{{"policy-signers", "policy"}, {"to-port", "to-host"}, {"to-ca", "to-host"},
		{"to-cert", "to-host"}, {"to-key", "to-host"}, {"to-profile", "to-host"}, {"to-cert", "to-key"},
		{"to-key", "to-cert"}} {
		if option(pair[0]) != "" && option(pair[1]) == "" {
			return fmt.Errorf("--%s needs --%s", pair[0], pair[1])
		}
	}
	return nil
}

// askedParts are the suites --suite asks for, each with its part if it names
// one ("" for all).
func askedParts() ([]place, error) {
	hasVendor := option("vendor") != ""
	names, set := optionList("suite")
	if !set {
		names = []string{"kmip"}
		if hasVendor {
			names = append(names, "vendor")
		}
	}
	var asked []place
	for _, name := range names {
		key, wanted, onePart := strings.Cut(name, ":")
		var known []string
		found := false
		for _, of := range suites {
			known = append(known, of.key)
			if name == "all" {
				if of.key != "vendor" || hasVendor {
					asked = append(asked, place{of.key, ""})
				}
				found = true
				continue
			}
			if of.key != key {
				continue
			}
			found = true
			if key == "vendor" && !hasVendor {
				var products []string
				for _, p := range of.parts {
					if p.key != "cases" {
						products = append(products, p.key)
					}
				}
				return nil, fmt.Errorf("--suite %s needs --vendor NAME: %s", name, strings.Join(products, ", "))
			}
			if !onePart {
				asked = append(asked, place{key, ""})
				continue
			}
			var parts []string
			for _, p := range of.parts {
				parts = append(parts, p.key)
			}
			if !slices.Contains(parts, wanted) {
				return nil, fmt.Errorf("--suite %s: the parts of %s are %s", name, key, strings.Join(parts, ", "))
			}
			if key == "vendor" && wanted != "cases" && !vendorIs(wanted) {
				return nil, fmt.Errorf("--suite %s needs --vendor %s", name, wanted)
			}
			asked = append(asked, place{key, wanted})
		}
		if slices.Contains(onlyRust, key) {
			return nil, fmt.Errorf("--suite %s: only the program of Rust has it (verifications/runners/rust)", name)
		}
		if !found {
			return nil, fmt.Errorf("--suite %s: it is one of %s, or all", name, strings.Join(known, ", "))
		}
	}
	return asked, nil
}

// asksSuite: the run is asked for something of this suite.
func asksSuite(suite string) bool {
	asked, _ := askedParts()
	return slices.ContainsFunc(asked, func(p place) bool { return p.suite == suite })
}

// asksIn: a row counts in this suite, in a part that the run asks for.
func asksIn(suite string, t *table, row string) bool {
	// Of the products, only the one the server is.
	if t.suite == "vendor" && t.part != "cases" && !vendorIs(t.part) {
		return false
	}
	asked, _ := askedParts()
	for _, in := range t.places(row) {
		if in.suite == suite && (slices.Contains(asked, in) || slices.Contains(asked, place{suite, ""})) {
			return true
		}
	}
	return false
}

// asksRow: a row counts in some suite the run asks for.
func asksRow(t *table, row string) bool {
	return slices.ContainsFunc(suites, func(of suite) bool { return asksIn(of.key, t, row) })
}

// asks: the run is asked for a row: some suite of it is, and --only does not
// leave it out.
func asks(a area, row string) bool {
	return strings.Contains(row, option("only")) && asksRow(tableOf(a), row)
}

// suitesText is the text of --list-suites: that of verifications/catalog/suites.txt.
func suitesText() string {
	var out strings.Builder
	out.WriteString("The suites of --suite LIST, separated by commas. SUITE:PART runs one part.\n" +
		"The default is kmip, and vendor too with --vendor. all is every suite but load, and has\n" +
		"vendor only with --vendor.\n")
	for _, of := range suites {
		fmt.Fprintf(&out, "\n%s\n  %s\n  Needs of the server: %s.\n", of.key, of.tries, of.needs)
		if len(of.options) > 0 {
			fmt.Fprintf(&out, "  Options of its own: --%s\n", strings.Join(of.options, " --"))
		}
		for _, p := range of.parts {
			fmt.Fprintf(&out, "    %s: %s\n", p.key, p.tries)
		}
	}
	return out.String()
}

// switchValue is what the value of a switch says; false, false if it says
// nothing.
func switchValue(value string) (on, ok bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return false, false
}

// variable is the variable of the environment of an option.
func variable(name string) string {
	return "KMIPKIT_INTEROP_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
}

// valueOf is what an option was given, on the command line or in the
// environment.
func valueOf(name string) string {
	if value, ok := given[name]; ok {
		return value
	}
	return os.Getenv(variable(name))
}

// option is the value of an option, from its flag or from the environment;
// "" if it is not set, is empty, or is a switch that says no.
func option(name string) string {
	value := valueOf(name)
	if f, known := findFlag(name); known && f.value == "" {
		if on, _ := switchValue(value); !on {
			return ""
		}
	}
	return value
}

// optionList is the items of an option that is a list separated by commas;
// false if the option is not set.
func optionList(name string) ([]string, bool) {
	value := option(name)
	if value == "" {
		return nil, false
	}
	var items []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items, true
}

// serverProfile is the profile in the file --profile names, at the newest
// version it lists; nil if the option is not set. Read once.
var serverProfile = sync.OnceValues(func() (*kmipkit.Profile, error) { return readProfile("profile") })

// secondProfile is that of the second server, of --to-profile.
var secondProfile = sync.OnceValues(func() (*kmipkit.Profile, error) { return readProfile("to-profile") })

func readProfile(name string) (*kmipkit.Profile, error) {
	path := option(name)
	if path == "" {
		return nil, nil
	}
	if err := kmipkit.LoadProfileFile(path); err != nil {
		// Without the prefix that says the error is the library's: this one
		// is about the option.
		return nil, fmt.Errorf("--%s %s: %s", name, path, strings.TrimPrefix(failure(err).Message, "KMIPKit: "))
	}
	// The package does not say which profile the file was, nor its versions.
	// Every version it lists is now among those of the library: the file is
	// asked for each, and gives the profile at those it has.
	var newest *kmipkit.Profile
	for _, known := range kmipkit.Profiles() {
		found, err := kmipkit.LoadProfile(path, known.Version)
		if err == nil && (newest == nil ||
			slices.Compare(productVersion(found.Version), productVersion(newest.Version)) > 0) {
			newest = found
		}
	}
	if newest == nil {
		return nil, fmt.Errorf("--%s %s: it lists no version", name, path)
	}
	return newest, nil
}

// productVersion is the numbers of the version of a product, to compare it:
// "8.50.0" is 8, 50 and 0.
func productVersion(version string) []uint64 {
	var numbers []uint64
	for _, part := range strings.Split(version, ".") {
		number, _ := strconv.ParseUint(part, 10, 64)
		numbers = append(numbers, number)
	}
	return numbers
}

// usage is the text of --help.
func usage() string {
	var out strings.Builder
	out.WriteString("kmipkit-verify-go: tries everything KMIP defines against a server and writes what it " +
		"found as a report.\n\n" +
		"Usage: kmipkit-verify-go --host HOST [options]\n\n" +
		"Every option can also be given in the environment: --tls-port is " +
		"KMIPKIT_INTEROP_TLS_PORT. A switch is then 1, true, yes or on, or 0, false, no or " +
		"off.\n\n")
	for _, f := range flags {
		if f.value == "" {
			fmt.Fprintf(&out, "  --%s\n      %s\n", f.name, f.help)
		} else {
			fmt.Fprintf(&out, "  --%s %s\n      %s\n", f.name, f.value, f.help)
		}
	}
	return out.String()
}
