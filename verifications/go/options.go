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
			"written by name in the flexible way, and the checks of its extensions run."},
	{"profile", "FILE",
		"A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible " +
			"way is then its settings, at the newest version it lists, instead of every option " +
			"that adapts to a server."},
	{"claims", "FILE",
		"What the server's documentation says it supports, to compare with what is measured " +
			"(see verifications/claims for the format)."},
	{"name", "NAME",
		"The name of the report file. Default: the server's name and version from Query."},
	{"output", "DIR", "Where the report is written. Default: the current directory."},
	{"only", "TEXT", "Run only the rows whose name contains this. No report is written."},
	{"verbose", "", "Print the checks that pass too."},
	{"help", "", "Print this."},
}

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
	for _, name := range []string{"transports", "versions"} {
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
	return nil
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
var serverProfile = sync.OnceValues(func() (*kmipkit.Profile, error) {
	path := option("profile")
	if path == "" {
		return nil, nil
	}
	if err := kmipkit.LoadProfileFile(path); err != nil {
		// Without the prefix that says the error is the library's: this one
		// is about the option.
		return nil, fmt.Errorf("--profile %s: %s", path, strings.TrimPrefix(failure(err).Message, "KMIPKit: "))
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
		return nil, fmt.Errorf("--profile %s: it lists no version", path)
	}
	return newest, nil
})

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
