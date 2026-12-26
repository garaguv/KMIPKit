"""Prints the SBOM (CycloneDX 1.6, JSON) of the provider's program: the Go
modules it is built from, as the go command resolves them, and the C library
inside it. The library has an SBOM of its own (terraform-build.yml)."""

import json
import re
import subprocess
import time
import uuid
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parent.parent


def component(kind: str, name: str, version: str) -> dict[str, str]:
    # The purl of a Go module is in lower case.
    ref = f"pkg:{kind}/{name.lower() if kind == 'golang' else name}@{version}"
    return {"type": "library", "bom-ref": ref, "name": name, "version": version, "purl": ref}


def stated(file: str, pattern: str) -> str:
    found = re.search(pattern, (ROOT / file).read_text(encoding="utf-8"), re.MULTILINE)
    assert found, f"no version in {file}"
    return found[1]


modules = subprocess.run(
    ["go", "list", "-deps", "-tags", "kmipkit_manual,kmipkit_no_async,kmipkit_no_probe", "-f", "{{with .Module}}{{.Path}} {{.Version}}{{end}}", "."],
    cwd=HERE, check=True, capture_output=True, text=True,
).stdout.split("\n")
# The provider's own module has no version there.
needs = [component("golang", *line.split()) for line in sorted(set(modules)) if len(line.split()) == 2]
needs.append(component("generic", "kmipkit_c", stated("crates/kmipkit-ffi/Cargo.toml", r'^version = "(.*)"')))
program = component(
    "golang", "github.com/garaguv/KMIPKit/bindings/go-terraform",
    "v" + stated("bindings/go-terraform/main.go", r'^const version = "(.*)"'),
)
program |= {"type": "application", "name": "terraform-provider-kmip", "licenses": [{"license": {"id": "Apache-2.0"}}]}
print(json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "component": program},
    "components": needs,
    "dependencies": [{"ref": program["bom-ref"], "dependsOn": [one["bom-ref"] for one in needs]}],
}, indent=2))
