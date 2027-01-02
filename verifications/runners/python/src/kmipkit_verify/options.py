"""The options of a run: flags on the command line, or the same names in the
environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.

The counterpart of verifications/runners/c/options.c and verifications/runners/rust/src/options.rs.
"""

from __future__ import annotations

import os
from functools import cache
from ipaddress import IPv6Address, ip_address

from kmipkit import InvalidArgument, Profile, vendor_product
from kmipkit.errors import LIBRARY_PREFIX

from .catalogue import ONLY_RUST, SUITES, Area, Table, places, table_of

PROGRAM = "kmipkit-verify-python"

# What a run may ask of a machine or of a server: past it, an option is refused
# before anything is done.
MAX_FILE_SIZE = 1 << 30
MAX_CONCURRENCY = 256

# Every option, in the order --help lists them: its flag, the placeholder of
# its value (empty for a switch) and what it is for.
FLAGS: tuple[tuple[str, str, str], ...] = (
    ("host", "HOST", "The server. The only option that is required."),
    (
        "suite",
        "LIST",
        "What is tried, separated by commas: kmip (the default), post-quantum, agility, data, "
        "signing, transfer, client, or a part of one (kmip:algorithms). all is every suite but "
        "load. --list-suites says what each one tries and needs.",
    ),
    (
        "list-suites",
        "",
        "Print the suites, their parts, what each needs of the server and its options.",
    ),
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
    (
        "allow-common-name",
        "",
        "Take the server certificate by its Common Name, if it has no other name.",
    ),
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
        "written by name in the flexible way, and the suite vendor runs too.",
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
        "(see verifications/vendors for the format).",
    ),
    (
        "name",
        "NAME",
        "The name of the report file. Default: the server's name and version from Query.",
    ),
    ("output", "DIR", "Where the report is written. Default: the current directory."),
    ("only", "TEXT", "Run only the rows whose name contains this. No report is written."),
    (
        "server-settings",
        "",
        "Also try what changes the whole server for a moment, for every client: Set Constraints "
        "and Set Defaults. What the server says it had is put back after each check, also if the "
        "check fails; not if the run is stopped (Ctrl-C). Not on a server that others use.",
    ),
    (
        "policy",
        "PATH",
        "agility: policies of your own, a file or a folder, in place of the program's. Keys are "
        "made by their recipes.",
    ),
    (
        "policy-signers",
        "FILE",
        "agility: the public keys (PEM) that sign the policies of --policy.",
    ),
    (
        "issuer",
        "ID",
        "agility: the certificate of the authority in the server that issues certificates. The "
        "private key of that authority has to be Active.",
    ),
    (
        "file-size",
        "BYTES",
        "data: the size of the large file. Default: 5242881, up to 1073741824.",
    ),
    (
        "pkcs11-module",
        "FILE",
        "signing: the PKCS#11 module of KMIPKit, for the TLS servers that need it.",
    ),
    (
        "cloud-key",
        "FILE",
        "transfer: the public key of a real cloud (PEM or DER), to wrap with. Default: one made "
        "here, with which the result is opened and compared.",
    ),
    (
        "to-host",
        "HOST",
        "transfer: the second server, which gets copies of keys that this program makes, and "
        "destroys them. KMIP in TTLV over TLS.",
    ),
    (
        "to-port",
        "PORT",
        "transfer: its port. Default: 5696.",
    ),
    (
        "to-ca",
        "FILE",
        "transfer: the CA certificates it is verified with (PEM).",
    ),
    (
        "to-cert",
        "FILE",
        "transfer: the client certificate for it (PEM), with --to-key.",
    ),
    (
        "to-key",
        "FILE",
        "transfer: the client private key for it (PEM), with --to-cert.",
    ),
    (
        "to-profile",
        "FILE",
        "transfer: its server profile, as --profile.",
    ),
    (
        "concurrency",
        "NUMBER",
        "client: how many threads, or calls at once. Default: 8, up to 256.",
    ),
    (
        "listen",
        "ADDRESS:PORT",
        "client: where to wait for the requests of the server, an address it can reach. The "
        "certificate shown there is that of --cert.",
    ),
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
    for name in ("suite", "transports", "versions"):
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
    _suites.cache_clear()
    _suites()
    for name in dict.fromkeys(option for suite in SUITES for option in suite.options):
        of = [suite.key for suite in SUITES if name in suite.options]
        if option(name) is not None and not any(map(asks_suite, of)):
            raise OptionError(f"--{name} is only for --suite {','.join(of)}")
    for name, most in (("file-size", MAX_FILE_SIZE), ("concurrency", MAX_CONCURRENCY)):
        given = option(name)
        if given and not (given.isascii() and given.isdigit() and 1 <= int(given) <= most):
            raise OptionError(f"--{name} {given}: a number from 1 to {most}")
    if option("listen") is not None and listen_address() is None:
        raise OptionError(f"--listen {option('listen')}: an IP address and a port")
    for name, other in (
        ("policy-signers", "policy"),
        ("to-port", "to-host"),
        ("to-ca", "to-host"),
        ("to-cert", "to-host"),
        ("to-key", "to-host"),
        ("to-profile", "to-host"),
        ("to-cert", "to-key"),
        ("to-key", "to-cert"),
    ):
        if option(name) is not None and option(other) is None:
            raise OptionError(f"--{name} needs --{other}")


@cache
def _suites() -> tuple[tuple[str, str | None], ...]:
    """The suites --suite asks for, each with its part if it names one."""
    asked: list[tuple[str, str | None]] = []
    vendor = option("vendor") is not None
    for name in option_list("suite") or ["kmip", *(["vendor"] if vendor else [])]:
        if name == "all":
            asked += [(suite.key, None) for suite in SUITES if vendor or suite.key != "vendor"]
            continue
        key, colon, part = name.partition(":")
        if key in ONLY_RUST:
            raise OptionError(
                f"--suite {name}: only the program of Rust has it (verifications/runners/rust)"
            )
        suite = next((suite for suite in SUITES if suite.key == key), None)
        if suite is None:
            known = ", ".join(suite.key for suite in SUITES)
            raise OptionError(f"--suite {name}: it is one of {known}, or all")
        parts = [known for known, _ in suite.parts]
        if key == "vendor" and not vendor:
            products = ", ".join(known for known in parts if known != "cases")
            raise OptionError(f"--suite {name} needs --vendor NAME: {products}")
        if colon and part not in parts:
            raise OptionError(f"--suite {name}: the parts of {key} are {', '.join(parts)}")
        if key == "vendor" and part not in ("", "cases") and not vendor_is(part):
            raise OptionError(f"--suite {name} needs --vendor {part}")
        asked.append((key, part if colon else None))
    return tuple(asked)


def vendor_is(product: str) -> bool:
    """Whether --vendor names this product, which is a part of `vendor`."""
    vendor = option("vendor")
    known = vendor_product(vendor) if vendor is not None else None
    return known is not None and known.lower().startswith(product)


def asks_suite(suite: str) -> bool:
    """Whether the run is asked for something of this suite."""
    return any(key == suite for key, _ in _suites())


def asks_in(suite: str, table: Table, row: str) -> bool:
    """Whether a row counts in this suite, in a part that the run asks for."""
    # Of the products, only the one the server is.
    if table.suite == "vendor" and table.part != "cases" and not vendor_is(table.part):
        return False
    return any(
        key == suite and any(asked in ((key, None), (key, part)) for asked in _suites())
        for key, part in places(table, row)
    )


def asks(area: Area, row: str) -> bool:
    """Whether the run is asked for a row: some suite of it is, and --only does
    not leave it out."""
    only = option("only")
    table = table_of(area)
    return (only is None or only in row) and any(asks_in(suite.key, table, row) for suite in SUITES)


def number(name: str, default: int) -> int:
    """A number given in an option, which was checked when they were read."""
    return int(option(name) or default)


def listen_address() -> tuple[str, int] | None:
    """The address and the port of --listen; None if it is not one."""
    host, _, port = (option("listen") or "").rpartition(":")
    try:
        # An IPv6 address is between brackets.
        bare = str(IPv6Address(host[1:-1])) if host.startswith("[") else host
        if ip_address(bare).version == 6 and not host.startswith("["):
            return None
    except ValueError:
        return None
    if not (port.isascii() and port.isdigit() and 0 < int(port) <= 65535):
        return None
    return bare, int(port)


def suites_text() -> str:
    """The text of --list-suites: that of verifications/catalog/suites.txt."""
    lines = [
        "The suites of --suite LIST, separated by commas. SUITE:PART runs one part.",
        "The default is kmip, and vendor too with --vendor. all is every suite but load, and has",
        "vendor only with --vendor.",
    ]
    for suite in SUITES:
        lines += ["", suite.key, f"  {suite.tries}", f"  Needs of the server: {suite.needs}."]
        if suite.options:
            lines.append(f"  Options of its own: {' '.join(f'--{one}' for one in suite.options)}")
        lines += [f"    {part}: {tries}" for part, tries in suite.parts]
    return "\n".join(lines) + "\n"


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
def profile(name: str = "profile") -> Profile | None:
    """The profile in the file --profile names (or --to-profile, for the second
    server), at the newest version it lists; None if the option is not set. Read
    once."""
    path = option(name)
    if path is None:
        return None
    try:
        Profile.load(path)
    except InvalidArgument as error:
        reason = error.message.removeprefix(LIBRARY_PREFIX)
        raise OptionError(f"--{name} {path}: {reason}") from None
    # Profile.load does not say which versions the file lists, but they are
    # now among those the library knows: the newest the file accepts is its
    # newest.
    known = {one.version for one in Profile.all()}
    for version in sorted(known, key=_version_key, reverse=True):
        try:
            return Profile.from_file(path, version)
        except InvalidArgument:
            continue
    raise OptionError(f"--{name} {path}: it lists no version")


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
