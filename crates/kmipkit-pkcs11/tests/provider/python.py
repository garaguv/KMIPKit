# A TLS server and its client, in memory, with the key of a file: tests/provider.rs.
# The arguments are the folder of the files and the names of the keys.
import os
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor

print(sys.version.split()[0], sys.executable, ssl.OPENSSL_VERSION, flush=True)


def server_of(folder, name):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(f"{folder}/{name}.pem", f"{folder}/{name}.key")
    # Whose keys, one for each handshake, the default provider makes, and not this one.
    server.set_ecdh_curve("prime256v1")
    return server


def handshake(server, version, folder, name):
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(f"{folder}/ca.pem")
    client.minimum_version = client.maximum_version = version
    up, down = ssl.MemoryBIO(), ssl.MemoryBIO()
    ends = [
        client.wrap_bio(down, up, server_hostname="localhost"),
        server.wrap_bio(up, down, server_side=True),
    ]
    waiting = list(ends)
    for _ in range(20):
        for end in list(waiting):
            try:
                end.do_handshake()
                waiting.remove(end)
            except ssl.SSLWantReadError:
                pass
        if not waiting:
            break
    ends[1].write(b"hello, " + name.encode())
    return f"{ends[0].version()} {ends[0].read(100).decode()}"


failed = 0
folder, *names = sys.argv[1:]
for name in names:
    try:
        server = server_of(folder, name)
        for version in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
            print("answered", handshake(server, version, folder, name), flush=True)
        one = (server, ssl.TLSVersion.TLSv1_3, folder, name)
        if hasattr(os, "fork"):
            child = os.fork()
            if child == 0:
                try:
                    handshake(*one)
                    os._exit(0)
                except BaseException as why:
                    print("failed in a child", type(why).__name__, why, flush=True)
                    os._exit(1)
            if os.waitpid(child, 0)[1] != 0:
                raise RuntimeError("the child failed")
        with ThreadPoolExecutor(8) as threads:
            for made in [threads.submit(handshake, *one) for _ in range(24)]:
                made.result()
    except Exception as why:
        print("failed", name, type(why).__name__, why, flush=True)
        failed = 1
sys.exit(failed)
