#!/usr/bin/env python3
"""Generate NSIS uninstall instructions limited to the files in a release."""

import argparse
from pathlib import Path
import re
import stat
import unicodedata


def mode(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"link or reparse point in payload: {path}")
    return info.st_mode


def validate_name(name):
    device = name.split(".", 1)[0].rstrip()
    if (name.endswith((" ", ".")) or any(unicodedata.category(c) == "Cc" for c in name)
            or any(c in name for c in '\\/:*?"<>|$')
            or re.fullmatch(r"CON|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³]", device, re.I)):
        raise ValueError(f"unsafe or reserved payload name: {name!r}")


def generate(stage, output):
    if not stat.S_ISDIR(mode(stage)) or output.resolve().is_relative_to(stage.resolve()):
        raise ValueError("expected a staging directory and an external output file")

    lines = []

    def visit(parent):
        seen = set()
        for child in sorted(parent.iterdir()):
            name = child.name
            key = name.casefold()
            validate_name(name)
            if key in seen or (parent == stage and key == "uninstall.exe"):
                raise ValueError(f"colliding payload name: {name!r}")
            seen.add(key)
            relative = str(child.relative_to(stage)).replace("/", "\\")
            dest = f'"$INSTDIR\\{relative}"'
            kind = mode(child)
            if stat.S_ISDIR(kind):
                visit(child)
                lines.append(f"RMDir {dest}")
            elif stat.S_ISREG(kind):
                lines.append(f"Delete {dest}")
            else:
                raise ValueError(f"unsupported file type: {child}")

    visit(stage)
    output.write_text("\n".join(lines) + "\n", encoding="utf-8-sig")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        generate(args.stage, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Manifest generation failed: {error}\n")
