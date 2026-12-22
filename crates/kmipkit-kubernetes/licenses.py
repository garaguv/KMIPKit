"""Writes the licences that go in the image to the directory given:
KMIPKit's, that of OpenSSL, and those of every crate the program can have
inside. Run it after a build, which leaves the sources in cargo's registry."""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
to = Path(sys.argv[1])

metadata = subprocess.run(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--features", "vendored-openssl",
     "--filter-platform", "x86_64-unknown-linux-musl"],
    cwd=HERE, check=True, capture_output=True, text=True,
).stdout
shutil.copy(HERE / "LICENSE", to / "LICENSE")
with open(to / "LICENSE-third-party.txt", "w", encoding="utf-8") as out:
    for crate in json.loads(metadata)["packages"]:
        if crate["source"] is None:
            continue
        sources = Path(crate["manifest_path"]).parent
        if crate["name"] == "openssl-src":
            shutil.copy(sources / "openssl" / "LICENSE.txt", to / "LICENSE-OpenSSL.txt")
        out.write(f"\n======== {crate['name']} {crate['version']}: {crate['license']} ========\n")
        for file in sorted(sources.iterdir()):
            if file.is_file() and re.match("licen[cs]e|copying|copyright|notice", file.name, re.IGNORECASE):
                out.write(file.read_text(encoding="utf-8", errors="replace"))
assert (to / "LICENSE-OpenSSL.txt").exists()
