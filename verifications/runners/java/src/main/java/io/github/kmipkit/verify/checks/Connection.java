package io.github.kmipkit.verify.checks;

import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.TlsVersion;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Options;
import io.github.kmipkit.verify.Reach;
import io.github.kmipkit.verify.Session;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

/**
 * The connection itself: the versions of TLS the server accepts, the hybrid
 * post-quantum key exchange, and whether the server can be reached at an IPv6
 * address. The KMIP Profiles require TLS 1.2 or later; the library offers
 * nothing older.
 *
 * <p>The counterpart of verifications/runners/c/checks_connection.c and
 * verifications/runners/rust/src/checks/connection.rs.
 */
public final class Connection {
    private static final Area AREA = Area.CONNECTION;

    private Connection() {}

    public static void run(Session s) {
        // [connection/tls-1-2]
        // The server answers a Query to a client that offers TLS 1.2 and nothing newer.
        // No message here: what is tried is the handshake; the request is a Query of the Server
        // Information.
        s.check(AREA, "TLS 1.2", "nothing newer offered", "Query (Server Information), offering TLS 1.2 at most",
            c -> {
                c.reach(new Reach(null, TlsVersion.TLS_1_2, null, null, false, null));
                query(c);
            });
        // [connection/tls-1-3]
        // The server answers a Query to a client that accepts TLS 1.3 and nothing older.
        // No message here: what is tried is the handshake; the request is a Query of the Server
        // Information.
        s.check(AREA, "TLS 1.3", "nothing older accepted", "Query (Server Information), accepting TLS 1.3 only",
            c -> {
                c.reach(new Reach(TlsVersion.TLS_1_3, null, null, null, false, null));
                query(c);
            });
        // Where the version cannot be asked the check is tried: an OpenSSL
        // without the group fails it when connecting.
        Long number = opensslNumber();
        if (number == null || number >= 0x30500000L) {
            // [connection/tls-1-3-with-x25519mlkem768]
            // The server agrees on X25519MLKEM768, a key exchange with a post-quantum part, when
            // the client offers TLS 1.3 and no other group.
            // No message here: what is tried is the handshake; the request is a Query of the Server
            // Information.
            s.check(AREA, "TLS 1.3 with X25519MLKEM768", "the hybrid post-quantum group alone",
                "Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only", c -> {
                    c.reach(new Reach(TlsVersion.TLS_1_3, null, null, null, false, "X25519MLKEM768"));
                    query(c);
                    Optional<String> group = c.client().tlsDetails().flatMap(details -> details.group());
                    // As the Rust verifier prints an Option: Some("x25519") or None.
                    String agreed = group.map(name -> "Some(\"" + name + "\")").orElse("None");
                    Session.ensure(group.filter("X25519MLKEM768"::equals).isPresent(),
                        () -> "the connection agreed on " + agreed);
                });
        } else {
            s.notRun(AREA, "TLS 1.3 with X25519MLKEM768", "the hybrid post-quantum group alone",
                "Query (Server Information), offering TLS 1.3 and the key exchange group X25519MLKEM768 only",
                "the OpenSSL of this program is older than 3.5");
        }
        String address = ipv6Address();
        if (address == null) {
            s.notRun(AREA, "IPv6", "an IPv6 address of the server",
                "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)",
                "needs --ipv6-host");
            return;
        }
        // [connection/ipv6]
        // The server answers at the IPv6 address of --ipv6-host. Without that option the check is
        // not run.
        // No message here: what is tried is the network; the request is a Query of the Server
        // Information.
        s.check(AREA, "IPv6", "an IPv6 address of the server",
            "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one --host has)", c -> {
                c.reach(new Reach(null, null, address, null, false, null));
                c.note("address: " + address);
                query(c);
            });
    }

    private static void query(Session s) throws Fail {
        s.go("Query", new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
    }

    /**
     * OpenSSL_version_num() of the OpenSSL the KMIPKit library uses
     * (0x30500000 is 3.5.0); null where it cannot be asked.
     */
    @SuppressWarnings("restricted")
    static Long opensslNumber() {
        // The library is opened as the binding opens it; a function looked
        // up in it is looked up in what it depends on too (dlsym; not so on
        // Windows).
        String named = System.getProperty("kmipkit.library.path");
        if (named == null || named.isBlank()) {
            named = System.getenv("KMIPKIT_LIBRARY");
        }
        try {
            SymbolLookup library = named != null && !named.isBlank()
                ? SymbolLookup.libraryLookup(Path.of(named), Arena.global())
                : SymbolLookup.libraryLookup(System.mapLibraryName("kmipkit_c"), Arena.global());
            Linker linker = Linker.nativeLinker();
            MethodHandle function = library.find("OpenSSL_version_num")
                .map(address -> linker.downcallHandle(address, FunctionDescriptor.of(ValueLayout.JAVA_LONG)))
                .orElse(null);
            return function != null ? (long) function.invokeExact() : null;
        } catch (Throwable cannot) {
            return null;
        }
    }

    /** --ipv6-host, else --host if it is an IPv6 address or a name with one; null if none. */
    static String ipv6Address() {
        String address = Options.option("ipv6-host");
        if (address != null) {
            return address;
        }
        String host = Options.option("host");
        if (host == null) {
            return null;
        }
        if (host.contains(":")) {
            return host;
        }
        if (host.matches("[0-9.]+")) {
            return null;
        }
        try {
            for (InetAddress one : InetAddress.getAllByName(host)) {
                if (one instanceof Inet6Address) {
                    return one.getHostAddress();
                }
            }
        } catch (UnknownHostException e) {
            return null;
        }
        return null;
    }
}
