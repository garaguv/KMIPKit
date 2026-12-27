"""Writes to its output the licence of every Go module inside the
provider's program, for the platform of GOOS and GOARCH, and where its source
is. Run it after a build, which leaves the modules in Go's cache."""

import json
import re
import subprocess
import sys
from pathlib import Path

# As `make dist` builds it. KMIPKit's own are the main module and a replaced one.
modules = subprocess.run(
    ["go", "list", "-deps", "-tags", "kmipkit_manual,kmipkit_no_async,kmipkit_no_probe",
     "-f", "{{with .Module}}{{if not (or .Main .Replace)}}[\"{{.Path}}\", \"{{.Version}}\", {{printf \"%q\" .Dir}}]{{end}}{{end}}", "."],
    cwd=Path(__file__).parent, check=True, capture_output=True, text=True,
).stdout.splitlines()
sys.stdout.reconfigure(encoding="utf-8")
with sys.stdout as out:
    out.write(
        "The Go modules inside this program that are not KMIPKit's, unchanged, each with its\n"
        "licence. The source code of each is at the address beside its name, at no charge. That of\n"
        "the modules under the Mozilla Public License 2.0 is governed by that licence, whose text\n"
        "is with each of them and at https://mozilla.org/MPL/2.0/.\n"
    )
    for path, version, sources in map(json.loads, sorted(set(filter(None, modules)))):
        # The proxy writes a capital as ! and the small letter.
        address = re.sub("[A-Z]", lambda capital: "!" + capital[0].lower(), f"{path}/@v/{version}.zip")
        out.write(f"\n======== {path} {version}: https://proxy.golang.org/{address} ========\n")
        texts = [file for file in sorted(Path(sources).iterdir()) if re.match("licen[cs]e|copying|notice", file.name, re.IGNORECASE)]
        assert texts, f"{path} has no licence"
        for file in texts:
            out.write(file.read_text(encoding="utf-8", errors="replace"))
