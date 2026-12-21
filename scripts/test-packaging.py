#!/usr/bin/env python3
"""Offline regression checks for release manifests and zsync metadata."""

import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

scripts = Path(__file__).parent
manifest = runpy.run_path(str(scripts / "nsis-manifest.py"))
generate = manifest["generate"]
verify = runpy.run_path(str(scripts / "check-appimage-update.py"))["verify"]


class PackagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.manifest = self.root / "uninstall.nsh"

    def test_manifest_only_removes_payload_and_empty_parents(self):
        folder = self.stage / "data" / "子 folder"
        folder.mkdir(parents=True)
        (folder / "rules.txt").touch()
        generate(self.stage, self.manifest)
        self.assertEqual(self.manifest.read_text(encoding="utf-8-sig").splitlines(), [
            r'Delete "$INSTDIR\data\子 folder\rules.txt"',
            r'RMDir "$INSTDIR\data\子 folder"',
            r'RMDir "$INSTDIR\data"',
        ])

    def test_manifest_rejects_reserved_names_and_collisions(self):
        with self.assertRaises(ValueError):
            generate(self.stage, self.stage / "manifest")
        for name in ("con.txt", "COM1", "x*", "a\\b", "$0", "x.", "x "):
            with self.subTest(name=name), self.assertRaises(ValueError):
                manifest["validate_name"](name)
        reserved = self.stage / "Uninstall.exe"
        reserved.touch()
        with self.assertRaises(ValueError):
            generate(self.stage, self.manifest)
        reserved.unlink()
        (self.stage / "foo").touch()
        other = self.stage / "FOO"
        if not other.exists():
            other.touch()
            with self.assertRaises(ValueError):
                generate(self.stage, self.manifest)
            other.unlink()

    def test_manifest_rejects_links(self):
        try:
            (self.stage / "link").symlink_to(self.root, target_is_directory=True)
        except OSError as error:
            self.skipTest(str(error))
        with self.assertRaises(ValueError):
            generate(self.stage, self.manifest)

    @patch("shutil.which", return_value=None)
    @patch("subprocess.check_output")
    def test_channel_and_sidecar(self, query, _which):
        image = self.root / "spamsheriff-0.2.0-x86_64.AppImage"
        image.write_bytes(b"payload")
        sidecar = image.with_suffix(".AppImage.zsync")
        digest = hashlib.sha1(image.read_bytes()).hexdigest()
        valid = (f"zsync: 0.6.2\nFilename: {image.name}\nURL: {image.name}\n"
                 f"SHA-1: {digest}\nLength: 7\nBlocksize: 2048\nHash-Lengths: 1,2,3\n\n12345").encode()
        sidecar.write_bytes(valid)
        query.return_value = "gh-releases-zsync|masterhej|spamsheriff|latest|spamsheriff-*-x86_64.AppImage.zsync"
        verify(image)
        for content in (valid[:-1], valid.replace(b"2048", b"0"), valid.replace(b"1,2,3", b"1,9,3"),
                        valid.replace(b"URL: ", b"URL: other-"), b"Length: 7\n" + valid,
                        valid.replace(digest.encode(), b"bad"), valid.replace(b"\n\n", b"\n")):
            sidecar.write_bytes(content)
            with self.assertRaises(ValueError):
                verify(image)
        sidecar.write_bytes(valid)
        query.return_value = query.return_value.replace("x86_64", "aarch64")
        with self.assertRaises(ValueError):
            verify(image)


if __name__ == "__main__":
    unittest.main()
