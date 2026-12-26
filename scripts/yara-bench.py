"""Count matches of rules/yara on files that are treated as honest. Files are read, never run.

    npm run corpus:fetch                 the plugins and themes in test/corpus/manifest.json
    python3 -I scripts/yara-bench.py     scans them, then the packages in test/yara/clean-packages.json

Packages are downloaded to memory, checked against their SHA-256 and unpacked there.
Extra files or folders can be given as arguments.
"""
import hashlib
import io
import json
import pathlib
import sys
import tarfile
import urllib.request

import yara

ROOT = pathlib.Path(__file__).resolve().parents[1]
RULES = yara.compile(str(ROOT / "rules" / "yara" / "discord-token-stealers.yar"))


def scan(label: str, files) -> None:
    n, hits = 0, []
    for name, data in files:
        n += 1
        found = sorted(m.rule for m in RULES.match(data=data))
        if found:
            hits.append((name, found))
    print(f"{label}: {n} files, {len(hits)} matched")
    for name, found in hits:
        print(f"  {name}: {', '.join(found)}")


def corpus(groups):
    for e in json.loads((ROOT / "test/corpus/manifest.json").read_text())["entries"]:
        if e["group"] not in groups:
            continue
        data = (ROOT / "corpus-cache" / e["file"]).read_bytes()
        if hashlib.sha256(data).hexdigest() != e["sha256"]:
            sys.exit(f"SHA-256 mismatch: {e['name']}")
        yield e["name"], data


def packages():
    for p in json.loads((ROOT / "test/yara/clean-packages.json").read_text())["packages"]:
        req = urllib.request.Request(p["url"], headers={"user-agent": "plugscan-corpus"})
        blob = urllib.request.urlopen(req).read()
        if hashlib.sha256(blob).hexdigest() != p["sha256"]:
            sys.exit(f"SHA-256 mismatch: {p['name']}")
        with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
            for member in tar:
                if member.isfile():
                    yield f"{p['name']} {member.name}", tar.extractfile(member).read()


def tree(root: pathlib.Path):
    for f in [root] if root.is_file() else sorted(root.rglob("*")):
        if f.is_file() and not f.is_symlink():
            yield str(f), f.read_bytes()


scan("BetterDiscord plugins", corpus({"plugin"}))
scan("Themes", corpus({"theme"}))
scan("Control libraries", corpus({"control"}))
scan("Look-alike packages", packages())
for arg in sys.argv[1:]:
    scan(arg, tree(pathlib.Path(arg)))
