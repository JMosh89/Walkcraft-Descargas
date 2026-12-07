#!/usr/bin/env python3
"""Verify that the signed APK contains exactly the tested web changes."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from delta import ASSET, BASE_SHA, sha_file


WEB = "assets/www/"
UPDATER = "update-config251.js"
REMOVED_DEMO_TEXT = (
    "Añadir 300 de comida de prueba",
    "En esta prueba puedes recargar la reserva",
    "Añadidas 300 unidades de comida de prueba",
)
SIGNATURE_FILES = {"META-INF/ANDROIDD.RSA", "META-INF/ANDROIDD.SF", "META-INF/MANIFEST.MF"}


def files(archive):
    entries = archive.infolist()
    result = {entry.filename: entry for entry in entries}
    if len(result) != len(entries):
        raise ValueError(f"{archive.filename} contains duplicate members")
    return result


def checked_changes(baseline, candidate, expected):
    if not expected or UPDATER not in expected:
        raise ValueError("Missing hashes for the tested web changes")
    if sha_file(baseline) != BASE_SHA or Path(candidate).name != ASSET:
        raise ValueError("Unexpected baseline or candidate APK")
    with zipfile.ZipFile(baseline) as old, zipfile.ZipFile(candidate) as new:
        old_items, new_items = files(old), files(new)
        name_set = old_items.keys() | new_items.keys()
        observed = set()
        for name in sorted(name_set):
            before, after = old_items.get(name), new_items.get(name)
            if before and after and before.file_size == after.file_size and before.CRC == after.CRC:
                # Check signed native code byte for byte even if metadata agrees.
                if name.endswith(".dex") and old.read(name) != new.read(name):
                    raise ValueError(f"Native code changed: {name}")
                continue
            observed.add(name)
        permitted = {WEB + path for path in expected} | {"AndroidManifest.xml"}
        content_changes = observed - SIGNATURE_FILES
        if content_changes != permitted:
            raise ValueError({
                "unexpected": sorted(content_changes - permitted),
                "missing": sorted(permitted - content_changes),
            })
        with tempfile.TemporaryDirectory() as work:
            for path, digest in expected.items():
                member = WEB + path
                if digest is None and member not in new_items:
                    continue
                body = new.read(member)
                if hashlib.sha256(body).hexdigest() != digest:
                    raise ValueError(f"APK does not contain the tested file: {path}")
                if path.endswith((".js", ".html")):
                    code = body.decode("utf-8")
                    if any(phrase in code for phrase in REMOVED_DEMO_TEXT):
                        raise ValueError(f"Public APK still contains a test food grant in {path}")
                if path.endswith(".js"):
                    f = Path(work) / ("asset-" + Path(path).name)
                    f.write_bytes(body)
                    subprocess.run(["node", "--check", str(f)], check=True)
            for path in ("taller/workshop-production-model.js", "taller/workshop-market.js"):
                code = new.read(WEB + path).decode("utf-8")
                if any(phrase in code for phrase in REMOVED_DEMO_TEXT):
                    raise ValueError(f"Public APK still contains a test food grant in {path}")
    return sorted(expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("candidate")
    parser.add_argument("start")
    args = parser.parse_args()
    start = json.loads(Path(args.start).read_text())
    if sha_file(args.candidate) != start["output"]["sha256"]:
        raise ValueError("Candidate SHA-256 differs from the intended release")
    verified = checked_changes(args.baseline, args.candidate, start["web_changes"])
    print(json.dumps({"apk": start["output"]["name"], "verified_web_files": verified}))
