"""The connection itself: the versions of TLS the server accepts, the hybrid
post-quantum key exchange, and whether the server can be reached at an IPv6
address. The KMIP Profiles require TLS 1.2 or later; the library offers
nothing older.

The counterpart of verifications/runners/c/checks_connection.c and
verifications/runners/rust/src/checks/connection.rs."""

from __future__ import annotations

import ctypes
import ipaddress
import socket
from typing import Any

from kmipkit import _library
from kmipkit.constants import QueryFunction, TlsVersion
from kmipkit.operations import QueryRequest

from ..catalogue import Area
from ..harness import Reach, Session
from ..options import option


def _query(s: Session) -> bool:
    request = QueryRequest(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION])
    return s.go("Query", request) is not None


def ipv6_address() -> str | None:
    """--ipv6-host, else --host if it is an IPv6 address or a name with one."""
    address = option("ipv6-host")
    if address is not None:
        return address
    host = option("host")
    if host is None:
        return None
    try:
        return host if ipaddress.ip_address(host).version == 6 else None
    except ValueError:
        pass
    # Every address of the name, as when connecting, and the first of IPv6:
    # asking for IPv6 only would make some up (::1 for localhost).
    try:
        found = socket.getaddrinfo(host, 0, type=socket.SOCK_STREAM)
    except OSError:
        return None
    return next((str(one[4][0]) for one in found if one[0] == socket.AF_INET6), None)


def _tls_1_2(s: Session, argument: Any) -> bool:
    s.reach(Reach(maximum_tls=TlsVersion.TLS_1_2))
    return _query(s)


def _tls_1_3(s: Session, argument: Any) -> bool:
    s.reach(Reach(minimum_tls=TlsVersion.TLS_1_3))
    return _query(s)


def openssl_number() -> int | None:
    """OpenSSL_version_num() of the OpenSSL the KMIPKit library uses (0x30500000
    is 3.5.0); None where it cannot be asked."""
    # The library is loaded with the OpenSSL it was linked with, and a
    # function looked up in it is looked up in what it depends on too
    # (dlsym; not so on Windows).
    function = getattr(_library.lib(), "OpenSSL_version_num", None)
    if function is None:
        return None
    function.restype = ctypes.c_ulong
    function.argtypes = []
    return int(function())


def _tls_1_3_x25519mlkem768(s: Session, argument: Any) -> bool:
    s.reach(Reach(minimum_tls=TlsVersion.TLS_1_3, groups="X25519MLKEM768"))
    if not _query(s):
        return False
    client = s.client()
    if client is None:
        return False
    details = client.tls_details
    group = details.group if details is not None else None
    # As the Rust verifier prints an Option: Some("x25519") or None.
    agreed = "None" if group is None else f'Some("{group}")'
    return s.ensure(group == "X25519MLKEM768", f"the connection agreed on {agreed}")


def _ipv6(s: Session, address: str) -> bool:
    s.reach(Reach(address=address))
    s.note(f"address: {address}")
    return _query(s)


def run(s: Session) -> None:
    area = Area.CONNECTION
    # [connection/tls-1-2]
    # The server answers a Query to a client that offers TLS 1.2 and nothing newer.
    # No message here: what is tried is the handshake; the request is a Query of the Server
    # Information.
    s.check(
        area,
        "TLS 1.2",
        "nothing newer offered",
        "Query (Server Information), offering TLS 1.2 at most",
        _tls_1_2,
    )
    # [connection/tls-1-3]
    # The server answers a Query to a client that accepts TLS 1.3 and nothing older.
    # No message here: what is tried is the handshake; the request is a Query of the Server
    # Information.
    s.check(
        area,
        "TLS 1.3",
        "nothing older accepted",
        "Query (Server Information), accepting TLS 1.3 only",
        _tls_1_3,
    )
    # Where the version cannot be asked the check is tried: an OpenSSL
    # without the group fails it when connecting.
    number = openssl_number()
    if number is None or number >= 0x30500000:
        # [connection/tls-1-3-with-x25519mlkem768]
        # The server agrees on X25519MLKEM768, a key exchange with a post-quantum part, when the
        # client offers TLS 1.3 and no other group.
        # No message here: what is tried is the handshake; the request is a Query of the Server
        # Information.
        s.check(
            area,
            "TLS 1.3 with X25519MLKEM768",
            "the hybrid post-quantum group alone",
            "Query (Server Information), offering TLS 1.3 and the key exchange group "
            "X25519MLKEM768 only",
            _tls_1_3_x25519mlkem768,
        )
    else:
        s.not_run(
            area,
            "TLS 1.3 with X25519MLKEM768",
            "the hybrid post-quantum group alone",
            "Query (Server Information), offering TLS 1.3 and the key exchange group "
            "X25519MLKEM768 only",
            "the OpenSSL of this program is older than 3.5",
        )
    address = ipv6_address()
    if address is None:
        s.not_run(
            area,
            "IPv6",
            "an IPv6 address of the server",
            "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one "
            "--host has)",
            "needs --ipv6-host",
        )
        return
    # [connection/ipv6]
    # The server answers at the IPv6 address of --ipv6-host. Without that option the check is not
    # run.
    # No message here: what is tried is the network; the request is a Query of the Server
    # Information.
    s.check(
        area,
        "IPv6",
        "an IPv6 address of the server",
        "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one "
        "--host has)",
        _ipv6,
        address,
    )
