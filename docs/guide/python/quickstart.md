# Python Quickstart

The `kmipkit` Python package wraps `kmipkit_c` via `ctypes` with **zero third-party runtime dependencies**, full type annotations (`py.typed`), and prebuilt wheels carrying the native library and OpenSSL for Linux, macOS, and Windows.

## Install

Requires **Python 3.10+**:

```bash
pip install kmipkit
# Optional SQLAlchemy encrypted columns:
pip install "kmipkit[sqlalchemy]"
# Optional crypto-agility policies:
pip install kmipkit-agility
```

Verify the native library loads:

```python
import kmipkit

kmipkit.load_library()
print("package:", kmipkit.__version__, "native:", kmipkit.library_version())
```

## First request

Connect with mTLS, create an AES-256 key on the KMS, activate it, and encrypt data:

```python
from kmipkit import Client, CryptographicParameters, Options
from kmipkit.constants import BlockCipherMode, CryptographicUsageMask

options = Options(
    host="kms.example.com",
    ca_file="ca.pem",
    certificate_file="client.pem",
    key_file="client.key",
)

with Client(options) as client:
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = client.create_aes_key(256, name="payments", usage=usage).unique_identifier
    client.activate(key)  # newly created keys start Pre-Active

    gcm = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,
        tag_length=16,
        random_iv=True,
    ).to_item()
    encrypted = client.encrypt(key, b"sensitive payload", cryptographic_parameters=gcm)
```

## Try it locally without a KMIP server

From a clone of the repository:

```bash
# Terminal 1
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
# prints: ready <tls-port> <https-port>

# Terminal 2
export KMIP_PORT=<tls-port>
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem
export KMIP_KEY=/tmp/kmipkit-certs/client.key
python bindings/python/examples/quickstart.py
```

**Next:** [Python Usage Guide](guide.md) · [Runnable examples](../../../bindings/python/examples/README.md)
