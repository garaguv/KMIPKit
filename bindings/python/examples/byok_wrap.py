"""Take a key of the KMS to AWS KMS without having it in clear: the KMS wraps it
with the public key AWS gives, and the program writes the file that
`aws kms import-key-material` takes. For Azure and Google it is the same call
with another `Cloud` (docs/byok.md has the commands of each). From 1.3.0 on.

`WRAPPING_KEY` names the file with the public key; the result is written beside
it.

    WRAPPING_KEY=WrappingPublicKey.bin python examples/byok_wrap.py
"""

from __future__ import annotations

import sys
from pathlib import Path

from _common import create_aes_key, retire, run, unique_name, variable

from kmipkit import Client, byok
from kmipkit.constants import Cloud, CryptographicUsageMask


def example(client: Client) -> None:
    file = variable("WRAPPING_KEY")
    if file is None:
        sys.exit("WRAPPING_KEY is not set: the file with the public key the cloud gave")
    wrapping_key = Path(file).read_bytes()

    # The key to take to the cloud; yours is there already.
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = create_aes_key(client, unique_name("byok"), usage)
    try:
        wrapped = byok.wrap(client, key, Cloud.AWS, wrapping_key)
    finally:
        retire(client, key)

    Path(file).with_name("EncryptedKeyMaterial.bin").write_bytes(wrapped)
    print(f"wrote {len(wrapped)} bytes for AWS KMS")


if __name__ == "__main__":
    sys.exit(run(example))
