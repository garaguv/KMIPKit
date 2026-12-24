"""The examples (bindings/python-agility/examples) run against the fake
server, each in a Python of its own as a reader would run it, printing what
the C and Java examples print."""

from __future__ import annotations

import importlib
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from .conftest import ROOT, Server

EXAMPLES = ROOT / "bindings" / "python-agility" / "examples"


def run(server: Server, name: str, *arguments: str, port: int = 0) -> list[str]:
    """Runs the example `name` from the root of the repository: what it printed."""
    environment = dict(os.environ)
    environment.update(
        KMIP_HOST="localhost",
        KMIP_PORT=str(port or server.port),
        KMIP_CA=str(server.file("ca.pem")),
        KMIP_CERT=str(server.file("client.pem")),
        KMIP_KEY=str(server.file("client.key")),
        CENTRAL_CERT=str(server.file("server.pem")),
        CENTRAL_KEY=str(server.file("server.key")),
    )
    for variable in ("KMIP_PROFILE", "KMIP_TRACE"):
        environment.pop(variable, None)
    done = subprocess.run(
        [sys.executable, str(EXAMPLES / name), *arguments],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, f"{name}:\n{done.stdout}{done.stderr}"
    return done.stdout.splitlines()


def test_a_file_in_use_is_replaced_a_moment_later(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(EXAMPLES))
    write = importlib.import_module("_common").write
    replace, in_use = Path.replace, [True, True]

    def replace_later(self: Path, target: Path) -> Path:
        if in_use:
            in_use.pop()
            raise PermissionError(13, "Access is denied")  # What Windows says.
        return replace(self, target)

    monkeypatch.setattr(Path, "replace", replace_later)
    write(tmp_path, "format: 1\n")
    assert not in_use
    assert [file.name for file in tmp_path.iterdir()] == ["payments.yaml"]


def test_the_policy(server: Server) -> None:
    made, refused = run(server, "policy.py")
    assert made.startswith("made ") and made.endswith(" as the recipe payments-dek says")
    assert refused.startswith("refused, as the policy says: ") and "no-des" in refused


def test_the_rollout(server: Server) -> None:
    lines = run(server, "policy_rollout.py")
    refused = (
        "Cryptographic Length 128 is not allowed (allowed: at least 256): "
        "128-bit keys are being retired"
    )
    assert len(lines) == 6, lines
    assert lines[0] == f"policy strict, rule aes-256: refused (would be, once enforced): {refused}"
    assert lines[1].startswith("warn mode: made ")
    assert lines[2] == f"policy strict, rule aes-256: refused: {refused}"
    assert lines[3].startswith("enforced: refused: ")
    assert lines[3].endswith(f'policy "strict", rule "aes-256": {refused}')
    assert lines[4] == (
        "policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged"
    )
    assert lines[5].startswith("policy relaxed: made ")


def test_the_signed_policies(server: Server, tmp_path: Path) -> None:
    signing, trusted = tmp_path / "signing.pem", tmp_path / "trusted.pem"
    openssl = ["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(signing)]
    subprocess.run(openssl, check=True, capture_output=True)
    openssl = ["openssl", "pkey", "-in", str(signing), "-pubout", "-out", str(trusted)]
    subprocess.run(openssl, check=True, capture_output=True)
    lines = run(server, "policy_signed.py", str(signing), str(trusted))
    assert len(lines) == 5, lines
    assert lines[0].startswith("made ") and lines[0].endswith(" as the signed recipe says")
    assert lines[1].startswith("the store says: ") and "signature" in lines[1]
    assert lines[2] == "AES-128 is still refused"
    assert lines[3] == "the store says of the new signed version: APPLIED"
    assert lines[4].startswith("the store says of the older signed version: ")
    assert "serial 1 is not above 2" in lines[4]


def test_the_store(server: Server) -> None:
    lines = run(server, "store.py")
    assert len(lines) == 6, lines
    applied = "the store put a new version of payments in force"
    assert lines[0] == applied
    assert lines[1].startswith("made ")
    assert lines[2] == applied
    assert lines[3].startswith("refused, as the new version says: ") and "ChaCha20" in lines[3]
    assert lines[4].startswith("the store says of payments: ")
    assert lines[5].startswith("made ")


def test_the_asynchronous_pool(server: Server) -> None:
    made, refused = run(server, "policy_async.py")
    assert made.startswith("made ") and made.endswith(" as the recipe payments-dek says")
    assert refused.startswith("refused: ") and "no-des" in refused


def test_the_mark(server: Server) -> None:
    policy, made, found = run(server, "policy_tag.py")
    says = re.fullmatch(r'policy "payments", version ([0-9a-f]{16}), serial 1', policy)
    assert says, policy
    key, _, mark = made.partition(" was made under ")
    assert f'"version":"{says[1]}"' in mark and '"recipe":"payments-dek"' in mark
    # The server is shared by the tests: other keys may have the mark.
    assert re.fullmatch(
        rf"a Locate by it finds [1-9]\d* key\(s\), {re.escape(key)} among them: True", found
    ), found


def test_the_policy_on_the_kms(server: Server) -> None:
    read, made, replaced, refused = run(server, "policy_from_kmip.py")
    assert read.startswith("the store read the policy from the object ")
    assert made.startswith("made ")
    assert replaced == "the store says of the policy: APPLIED"
    assert refused.startswith("refused, as the new version says: ") and "ChaCha20" in refused


def test_the_targeting(server: Server) -> None:
    lines = run(server, "policy_targeting.py")
    applied = lines.pop(1)
    assert applied.startswith("the store: orders APPLIED: fingerprint orders-")
    assert lines == [
        "given: ['payments']",
        "given: ['orders', 'payments']",
        "the store: orders WITHDRAWN: no longer given; no longer applied",
        "given: ['payments']",
    ]


def test_the_deprecated_policy(server: Server) -> None:
    lines = run(server, "policy_deprecate.py")
    assert lines[0].startswith("made "), lines
    assert lines[1].endswith("payments.yaml: deprecated")
    assert lines[2] == "the store: payments DEPRECATED"
    assert lines[3].startswith("refused: ") and "payments-dek" in lines[3]
    assert lines[4] == "what the server knows:"
    assert '"state": "deprecated"' in "\n".join(lines), lines
    assert lines[-2] == "the store: payments APPLIED"
    assert lines[-1].startswith("made ") and lines[-1].endswith(" again")


def test_the_check(server: Server) -> None:
    # The fake server does not say what it is: no recipe is a yes.
    lines = run(server, "policy_check.py")
    assert len(lines) == 12, lines
    assert lines[0].startswith("'next-dek': unknown, '")
    assert lines[2].startswith("'next-signing': no, ")
    assert lines[3] == "'client': checked"
    assert lines[4] == "  'main': KMIP 2.1" and lines[8] == "  'backup': KMIP 2.1"


def test_the_rotation(server: Server) -> None:
    lines = run(server, "policy_rotate.py")
    assert lines[:5] == [
        "rotated because it was due: False",
        "rotated: the new key is ACTIVE, the old one ACTIVE",
        "the name leads to the new key: True",
        "the old order is read: True",
        "every page was read: True",
    ]
    assert sorted(lines[5:-1]) == [
        "the new key, ACTIVE: made under 'in force', allowed today, due: False",
        "the old key, ACTIVE: made under 'in force', allowed today, due: False",
    ]
    assert lines[-1] == "the CBOM is CycloneDX 1.6: True"


def test_the_migration(server: Server) -> None:
    common = [
        "migrated, with 0 problems",
        "there is nothing more to migrate: True",
        "the letter is read with the new key: True",
        "the two signatures: valid, valid",
        "with one altered, refused: invalid, valid",
        "if one is enough: invalid, valid",
    ]
    assert run(server, "policy_migrate.py", port=server.pairs) == common
    needs = ["the server needs the plaintext to come to the program"]
    assert run(server, "policy_migrate.py", port=server.forgets) == common[:2] + needs + common[2:]


def test_the_certificates(server: Server) -> None:
    port = server.certificates()
    expires, unknown = run(server, "certificate_expiry.py", port=port)
    assert expires.startswith("expires: 'fake-3', 'CN=web.example.com, O=Example', at 20")
    assert unknown.startswith("not known: 'fake-5': ")
    renewed = run(server, "certificate_expiry.py", "fake-3", port=port)
    assert renewed == ["renewed: 'fake-6' replaces 'fake-3'"]
    assert len(run(server, "certificate_expiry.py", port=port)) == 1


def test_the_cbom(server: Server) -> None:
    printed = "\n".join(run(server, "kms_cbom.py", port=server.certificates()))
    assert '"specVersion": "1.6"' in printed
    assert '"assetType": "certificate"' in printed
    assert '"name": "web-key"' in printed


def test_the_central_server(server: Server) -> None:
    lines = run(server, "central.py")
    assert lines[0].startswith("the central server listens on 127.0.0.1:"), lines
    assert lines[1].startswith("made ") and lines[1].endswith(" as the recipe says")
    # None if its own thread, which reads the folder every second, was first.
    assert lines[2] in ("the server pushed 1 new version(s)", "the server pushed 0 new version(s)")
    assert lines[3].startswith("refused, as the new version says: ") and "ChaCha20" in lines[3]
    assert lines[4] == "what the server knows:"
    assert '"payments"' in "\n".join(lines), lines
