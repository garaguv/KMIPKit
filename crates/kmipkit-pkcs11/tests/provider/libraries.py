# A TLS server and its client, in memory, with the key of a file: tests/provider.rs.
# It calls the libraries of an `openssl` program, whichever its version, and not the
# module `ssl`. The arguments are that program, the folder of the files and the
# names of the keys.
import ctypes
import glob
import os
import subprocess
import sys

program, folder, *names = sys.argv[1:]
place = os.path.dirname(os.path.realpath(program))
if sys.platform == "win32":
    os.add_dll_directory(place)
    files = [glob.glob(f"{place}/lib{name}-*.dll")[0] for name in ("crypto", "ssl")]
elif sys.platform == "darwin":
    files = [f"{place}/../lib/lib{name}.dylib" for name in ("crypto", "ssl")]
else:
    lines = subprocess.check_output(["ldd", program], text=True).splitlines()
    # `libssl.so.3 => /a place/libssl.so.3 (0x00007f...)`
    found = [line.strip().split(" => ", 1) for line in lines if " => /" in line]
    used = {name.split(".so")[0]: path.rsplit(" (", 1)[0] for name, path in found}
    files = [used["libcrypto"], used["libssl"]]
crypto, ssl = [ctypes.CDLL(file) for file in files]


def of(library, name, result, *arguments):
    found = getattr(library, name)
    found.restype, found.argtypes = result, arguments
    return found


P, N, S, L = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_long
loaded = of(crypto, "OpenSSL_version", S, N)(0).decode()
print(program, loaded, flush=True)
# Without the configuration, which is for the handshakes.
plain = {name: value for name, value in os.environ.items() if name != "OPENSSL_CONF"}
said = subprocess.check_output([program, "version"], text=True, env=plain)
# A program that runs with another library than it was built with names both.
mark = "Library: OpenSSL "
runs_with = said.split(mark)[1].split()[0] if mark in said else said.split()[1]
if runs_with != loaded.split()[1]:
    sys.exit(f"the program is of another OpenSSL: {said}")


def checked(given):
    if not given or given == -1:
        of(crypto, "ERR_print_errors_cb", None, P, P)(ctypes.cast(tell, P), None)
        raise RuntimeError("refused")
    return given


@ctypes.CFUNCTYPE(N, S, ctypes.c_size_t, P)
def tell(text, length, _):
    print("  ", text.decode().strip())
    return 1


def end(name, version, serves):
    context = checked(of(ssl, "SSL_CTX_new", P, P)(of(ssl, "TLS_method", P)()))
    for setting in (123, 124):  # the least and the most version
        checked(of(ssl, "SSL_CTX_ctrl", L, P, N, L, P)(context, setting, version, None))
    if serves:
        checked(
            of(ssl, "SSL_CTX_use_certificate_file", N, P, S, N)(
                context, f"{folder}/{name}.pem".encode(), 1
            )
        )
        checked(
            of(ssl, "SSL_CTX_use_PrivateKey_file", N, P, S, N)(
                context, f"{folder}/{name}.key".encode(), 1
            )
        )
        checked(of(ssl, "SSL_CTX_check_private_key", N, P)(context))
    else:
        checked(of(ssl, "SSL_CTX_load_verify_file", N, P, S)(context, f"{folder}/ca.pem".encode()))
        of(ssl, "SSL_CTX_set_verify", None, P, N, P)(context, 1, None)
    made = checked(of(ssl, "SSL_new", P, P)(context))
    of(ssl, "SSL_set_accept_state" if serves else "SSL_set_connect_state", None, P)(made)
    return made


def handshake(version, name):
    server, client = end(name, version, True), end(name, version, False)
    ends = P(), P()
    checked(
        of(crypto, "BIO_new_bio_pair", N, P, ctypes.c_size_t, P, ctypes.c_size_t)(
            ctypes.byref(ends[0]), 0, ctypes.byref(ends[1]), 0
        )
    )
    for made, bio in zip((server, client), ends):
        of(ssl, "SSL_set_bio", None, P, P, P)(made, bio, bio)
    waiting = [client, server]
    while waiting:
        for made in list(waiting):
            result = of(ssl, "SSL_do_handshake", N, P)(made)
            if result == 1:
                waiting.remove(made)
            elif of(ssl, "SSL_get_error", N, P, N)(made, result) != 2:
                checked(0)
    hello, answer = b"hello, " + name.encode(), ctypes.create_string_buffer(100)
    checked(of(ssl, "SSL_write", N, P, S, N)(server, hello, len(hello)))
    checked(of(ssl, "SSL_read", N, P, P, N)(client, answer, 100))
    print("answered", of(ssl, "SSL_get_version", S, P)(client).decode(), answer.value.decode())


def makes_keys():
    """The default provider makes the new keys, also once this one has read some."""
    for name, curve in ((b"RSA", None), (b"EC", b"P-256")):
        context = checked(of(crypto, "EVP_PKEY_CTX_new_from_name", P, P, S, S)(None, name, None))
        checked(of(crypto, "EVP_PKEY_keygen_init", N, P)(context) == 1)
        if curve:
            checked(of(crypto, "EVP_PKEY_CTX_set_group_name", N, P, S)(context, curve) == 1)
        checked(of(crypto, "EVP_PKEY_generate", N, P, P)(context, ctypes.byref(P())) == 1)


failed = 0
for name in names:
    for version in (0x304, 0x303):
        try:
            handshake(version, name)
            makes_keys()
        except RuntimeError as why:
            print("failed", name, hex(version), why)
            failed = 1
sys.exit(failed)
