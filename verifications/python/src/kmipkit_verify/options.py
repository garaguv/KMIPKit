"""The options of a run: flags on the command line, or the same names in the
environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.

The counterpart of verifications/c/options.c and verifications/rust/src/options.rs.
"""

from __future__ import annotations

import os
from functools import cache
from ipaddress import IPv6Address

from kmipkit import InvalidArgument, Profile
from kmipkit.errors import LIBRARY_PREFIX

PROGRAM = "kmipkit-verify-python"

# Every option, in the order --help lists them: its flag, the placeholder of
# its value (empty for a switch) and what it is for.
FLAGS: tuple[tuple[str, str, str], ...] = (
    ("host", "HOST", "The server. The only option that is required."),
    (
        "transports",
        "LIST",
        "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. "
        "Every check runs once over each. Default: ttlv-tls.",
    ),
    (
        "versions",
        "LIST",
        "The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of "
        "them the server lists in Discover Versions.",
    ),
    ("tls-port", "PORT", "The port of KMIP over TLS. Default: 5696."),
    ("https-port", "PORT", "The port of KMIP over HTTPS. Default: 5696."),
    ("https-path", "PATH", "The path of KMIP over HTTPS. Default: /kmip."),
    ("ca", "FILE", "The CA certificates the server is verified with (PEM)."),
    ("cert", "FILE", "The client certificate (PEM), with --key."),
    ("key", "FILE", "The client private key (PEM), with --cert."),
    ("pkcs12", "FILE", "The client certificate and key as a PKCS#12 archive."),
    ("pkcs12-password", "TEXT", "The password of the PKCS#12 archive."),
    ("server-name", "NAME", "The name the server certificate is checked against."),
    ("cipher-list", "LIST", "The TLS 1.2 cipher suites, as OpenSSL names them."),
    ("insecure", "", "Do not verify the server certificate."),
    (
        "ipv6-host",
        "ADDRESS",
        "An IPv6 address of the server, for the IPv6 check. Default: one --host has.",
    ),
    (
        "connection",
        "MODE",
        "The connection: persistent (one kept open, the default) or per-request (one for each"
        " request, for a server that closes it after each answer).",
    ),
    (
        "timeout",
        "SECONDS",
        "How long to wait for the server in each read and write. Default: 30.",
    ),
    ("username", "TEXT", "A Username and Password credential for every request."),
    ("password", "TEXT", "Its password. Better in the environment than as a flag."),
    (
        "vendor",
        "NAME",
        "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are "
        "written by name in the flexible way, and the checks of its extensions run.",
    ),
    (
        "profile",
        "FILE",
        "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible "
        "way is then its settings, at the newest version it lists, instead of every option "
        "that adapts to a server.",
    ),
    (
        "claims",
        "FILE",
        "What the server's documentation says it supports, to compare with what is measured "
        "(see verifications/claims for the format).",
    ),
    (
        "name",
        "NAME",
        "The name of the report file. Default: the server's name and version from Query.",
    ),
    ("output", "DIR", "Where the report is written. Default: the current directory."),
    ("only", "TEXT", "Run only the rows whose name contains this. No report is written."),
    ("verbose", "", "Print the checks that pass too."),
    ("help", "", "Print this."),
)

_SWITCHES = {name for name, value, _ in FLAGS if not value}
_NAMES = {name for name, _, _ in FLAGS}

# The values given on the command line.
_given: dict[str, str] = {}


class OptionError(Exception):
    """What is wrong in the command line or the options."""


def parse(arguments: list[str]) -> None:
    """Reads the command line (without the program name)."""
    _given.clear()
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        index += 1
        if not argument.startswith("--"):
            raise OptionError(f"{argument}: options start with --")
        body = argument[2:]
        name, equals, rest = body.partition("=")
        if name not in _NAMES:
            raise OptionError(f"--{name}: no such option")
        if name in _SWITCHES:
            if equals:
                raise OptionError(f"--{name} takes no value")
            value = "yes"
        elif equals:
            value = rest
        elif index < len(arguments):
            value = arguments[index]
            index += 1
        else:
            raise OptionError(f"--{name} needs a value")
        _given[name] = value
    for name, placeholder, _ in FLAGS:
        port = _value_of(name) if placeholder == "PORT" else None
        if port and not (port.isascii() and port.isdigit() and 0 < int(port) <= 65535):
            raise OptionError(f"--{name} {port}: a port is a number from 1 to 65535")
    for name in ("transports", "versions"):
        if option(name) is not None and not option_list(name):
            raise OptionError(f"--{name} {option(name)}: the list is empty")
    address = option("ipv6-host")
    if address is not None and not _is_ipv6(address):
        raise OptionError(f"--ipv6-host {address}: not an IPv6 address")
    mode = _value_of("connection")
    if mode is not None and mode not in ("persistent", "per-request"):
        raise OptionError(f"--connection {mode}: persistent or per-request")
    # Whatever is wrong with a switch is said before anything is done.
    for name in _SWITCHES:
        said = _value_of(name)
        if said and _switch(said) is None:
            raise OptionError(
                f'{_variable(name)} is "{said}": a switch is 1, true, yes or on, or 0, false, '
                "no or off"
            )


def _is_ipv6(address: str) -> bool:
    """Whether it is an IPv6 address, and not an IPv4 one written as IPv6."""
    try:
        # Without the zone of a link-local address, which is the system's.
        return IPv6Address(address.partition("%")[0]).ipv4_mapped is None
    except ValueError:
        return False


def _switch(value: str) -> bool | None:
    """What the value of a switch says; None if it says nothing."""
    said = value.strip().lower()
    if said in ("1", "true", "yes", "on"):
        return True
    return False if said in ("0", "false", "no", "off") else None


def _variable(name: str) -> str:
    return "KMIPKIT_INTEROP_" + name.upper().replace("-", "_")


def _value_of(name: str) -> str | None:
    """What an option was given, on the command line or in the environment."""
    value = _given.get(name)
    return value if value is not None else os.environ.get(_variable(name))


def option(name: str) -> str | None:
    """The value of an option, from its flag or from the environment. None if
    it is not set, is empty, or is a switch that says no."""
    if name not in _NAMES:
        return None
    value = _value_of(name)
    if value and name in _SWITCHES and not _switch(value):
        return None
    return value or None


def option_list(name: str) -> list[str] | None:
    """The items of an option that is a list separated by commas; None if the
    option is not set."""
    value = option(name)
    if value is None:
        return None
    return [item.strip() for item in value.split(",") if item.strip()]


def _version_key(version: str) -> tuple[int, ...]:
    """What orders the versions of a product: 5.9.0 before 5.10.0."""
    return tuple(int(part) for part in version.split("."))


@cache
def profile() -> Profile | None:
    """The profile in the file --profile names, at the newest version it
    lists; None if the option is not set. Read once."""
    path = option("profile")
    if path is None:
        return None
    try:
        Profile.load(path)
    except InvalidArgument as error:
        reason = error.message.removeprefix(LIBRARY_PREFIX)
        raise OptionError(f"--profile {path}: {reason}") from None
    # Profile.load does not say which versions the file lists, but they are
    # now among those the library knows: the newest the file accepts is its
    # newest.
    known = {one.version for one in Profile.all()}
    for version in sorted(known, key=_version_key, reverse=True):
        try:
            return Profile.from_file(path, version)
        except InvalidArgument:
            continue
    raise OptionError(f"--profile {path}: it lists no version")


def usage() -> str:
    """The text of --help."""
    lines = [
        f"{PROGRAM}: tries everything KMIP defines against a server and writes what it "
        "found as a report.\n\n"
        f"Usage: {PROGRAM} --host HOST [options]\n\n"
        "Every option can also be given in the environment: --tls-port is "
        "KMIPKIT_INTEROP_TLS_PORT. A switch is then 1, true, yes or on, or 0, false, no or "
        "off.\n\n"
    ]
    for name, value, help_text in FLAGS:
        if value:
            lines.append(f"  --{name} {value}\n      {help_text}\n")
        else:
            lines.append(f"  --{name}\n      {help_text}\n")
    return "".join(lines)
