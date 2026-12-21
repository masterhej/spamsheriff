#!/usr/bin/env python3
"""Check the embedded SpamSheriff update channel and the matching zsync file."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def digest(path, algorithm):
    result = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def verify_sidecar(image):
    sidecar = image.with_suffix(".AppImage.zsync")
    fields = {}
    with sidecar.open("rb") as stream:
        for line in stream:
            if line == b"\n":
                break
            key, sep, value = line.decode("utf-8").rstrip("\n").partition(": ")
            if not sep or key in fields:
                raise ValueError("malformed or duplicate zsync header")
            fields[key] = value
        else:
            raise ValueError("missing zsync header separator")
        table_size = sidecar.stat().st_size - stream.tell()

    length = image.stat().st_size
    if not fields["zsync"] or fields["Filename"] != image.name or fields["URL"] != image.name:
        raise ValueError("zsync must identify the local image by basename")
    if not length or int(fields["Length"]) != length or fields["SHA-1"] != digest(image, "sha1"):
        raise ValueError("zsync length or digest mismatch")
    block = int(fields["Blocksize"])
    sequence, weak, strong = map(int, fields["Hash-Lengths"].split(","))
    if block <= 0 or block & (block - 1) or sequence not in (1, 2):
        raise ValueError("invalid zsync block parameters")
    if not (1 <= weak <= 4 and 1 <= strong <= 16):
        raise ValueError("invalid zsync checksum sizes")
    if table_size != ((length + block - 1) // block) * (weak + strong):
        raise ValueError("incorrect zsync checksum table length")
    return sidecar


def verify(image, expected_channel=None):
    image = image.resolve(strict=True)
    match = re.fullmatch(r"spamsheriff-\d+\.\d+\.\d+(?:-[\w.-]+)?-(x86_64|aarch64)\.AppImage", image.name)
    if not match:
        raise ValueError("expected a versioned SpamSheriff AppImage")
    channel = ("gh-releases-zsync|masterhej|spamsheriff|latest|"
               f"spamsheriff-*-{match.group(1)}.AppImage.zsync")
    env = os.environ.copy()
    env.pop("APPIMAGE_EXTRACT_AND_RUN", None)
    actual = subprocess.check_output([str(image), "--appimage-updateinformation"],
                                     env=env, timeout=30, text=True).strip()
    if actual != (expected_channel or channel):
        raise ValueError(f"unexpected update channel {actual!r}")
    sidecar = verify_sidecar(image)
    # The release workflow installs zsync for a full reconstruction from a local seed.
    if shutil.which("zsync"):
        with tempfile.TemporaryDirectory() as directory:
            rebuilt = Path(directory) / image.name
            subprocess.run(["zsync", "-i", image, "-o", rebuilt, sidecar],
                           cwd=directory, check=True, timeout=120)
            if digest(rebuilt, "sha256") != digest(image, "sha256"):
                raise ValueError("zsync reconstruction mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--expected-channel")
    args = parser.parse_args()
    try:
        verify(args.image, args.expected_channel)
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"AppImage verification failed: {error}\n")
