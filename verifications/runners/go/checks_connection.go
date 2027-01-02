package main

// The connection itself: the versions of TLS the server accepts, whether it
// agrees on a hybrid post-quantum key exchange, and whether it can be reached
// at an IPv6 address. The KMIP Profiles require TLS 1.2 or later; the library
// offers nothing older.
//
// The counterpart of verifications/runners/c/checks_connection.c and
// verifications/runners/rust/src/checks/connection.rs.

import (
	"fmt"
	"net"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func connectionQuery(s *session) bool {
	return s.send("Query", &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation},
	}, &kmipkit.QueryResponse{})
}

// ipv6Address is --ipv6-host, else --host if it is an IPv6 address or a name
// with one; "" if there is none.
func ipv6Address() string {
	if address := option("ipv6-host"); address != "" {
		return address
	}
	host := option("host")
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return host
		}
		return ""
	}
	addresses, err := net.LookupIP(host)
	if err != nil {
		return ""
	}
	for _, ip := range addresses {
		if ip.To4() == nil {
			return ip.String()
		}
	}
	return ""
}

func checksConnection(s *session) {
	// [connection/tls-1-2]
	// The server answers a Query to a client that offers TLS 1.2 and nothing newer.
	// No message here: what is tried is the handshake; the request is a Query of the Server
	// Information.
	s.check(areaConnection, "TLS 1.2", "nothing newer offered",
		"Query (Server Information), offering TLS 1.2 at most",
		func(s *session) bool {
			s.reachAs(reach{maximumTLS: kmipkit.TLS12})
			return connectionQuery(s)
		})
	// [connection/tls-1-3]
	// The server answers a Query to a client that accepts TLS 1.3 and nothing older.
	// No message here: what is tried is the handshake; the request is a Query of the Server
	// Information.
	s.check(areaConnection, "TLS 1.3", "nothing older accepted",
		"Query (Server Information), accepting TLS 1.3 only",
		func(s *session) bool {
			s.reachAs(reach{minimumTLS: kmipkit.TLS13})
			return connectionQuery(s)
		})
	// The groups of OpenSSL before 3.5 have no hybrid post-quantum one.
	if localOpenSSLVersion() >= 0x30500000 {
		// [connection/tls-1-3-with-x25519mlkem768]
		// The server agrees on X25519MLKEM768, a key exchange with a post-quantum part, when the
		// client offers TLS 1.3 and no other group.
		// No message here: what is tried is the handshake; the request is a Query of the Server
		// Information.
		s.check(areaConnection, "TLS 1.3 with X25519MLKEM768", "the hybrid post-quantum group alone",
			"Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only",
			func(s *session) bool {
				s.reachAs(reach{minimumTLS: kmipkit.TLS13, groups: "X25519MLKEM768"})
				if !connectionQuery(s) {
					return false
				}
				details, _ := s.client.TLSDetails()
				agreed := "None"
				if details.Group != "" {
					agreed = fmt.Sprintf("Some(\"%s\")", details.Group)
				}
				return s.ensure(details.Group == "X25519MLKEM768", "the connection agreed on %s", agreed)
			})
	} else {
		s.notRun(areaConnection, "TLS 1.3 with X25519MLKEM768", "the hybrid post-quantum group alone",
			"Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only",
			"the OpenSSL of this program is older than 3.5")
	}
	address := ipv6Address()
	if address == "" {
		s.notRun(areaConnection, "IPv6", "an IPv6 address of the server",
			"Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)",
			"needs --ipv6-host")
		return
	}
	// [connection/ipv6]
	// The server answers at the IPv6 address of --ipv6-host. Without that option the check is not
	// run.
	// No message here: what is tried is the network; the request is a Query of the Server
	// Information.
	s.check(areaConnection, "IPv6", "an IPv6 address of the server",
		"Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)",
		func(s *session) bool {
			s.reachAs(reach{address: address})
			s.note("address: %s", address)
			return connectionQuery(s)
		})
}
