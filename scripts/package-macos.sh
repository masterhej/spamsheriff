#!/bin/sh
set -eu
. "$(dirname -- "$0")/package-common.sh"

architectures=${CMAKE_OSX_ARCHITECTURES:-$(uname -m)}
case $architectures in
    arm64|x86_64) arch=$architectures ;;
    'arm64;x86_64'|'x86_64;arm64') arch=universal ;;
    *) echo "Unsupported macOS architectures: $architectures" >&2; exit 2 ;;
esac

icons="$build/SpamSheriff.iconset"
mkdir -p "$icons"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        pixels=$((size * scale))
        suffix=
        if [ "$scale" = 2 ]; then suffix=@2x; fi
        sips -z "$pixels" "$pixels" "$root/docs/assets/spamsheriff-icon.png" \
            --out "$icons/icon_${size}x${size}${suffix}.png" >/dev/null
    done
done
iconutil -c icns "$icons" -o "$build/SpamSheriff.icns"
build_release -DBUILD_TESTING=ON "-DCMAKE_OSX_ARCHITECTURES=$architectures" \
    "-DSPAMSHERIFF_MACOS_ICON=$build/SpamSheriff.icns" \
    "-DSPAMSHERIFF_BUNDLE_VERSION=${version%%-*}" \
    "-DSPAMSHERIFF_FETCH_CARES=${SPAMSHERIFF_FETCH_CARES:-ON}" \
    -DCMAKE_EXE_LINKER_FLAGS=-Wl,-headerpad_max_install_names
ctest --test-dir "$build" --output-on-failure
cmake --install "$build" --prefix "$work/install"

mkdir "$work/dmg"
app="$work/dmg/SpamSheriff.app"
mv "$work/install/SpamSheriff.app" "$app"
contents="$app/Contents"
cp "$work/install/bin/spamsheriff-cli" "$contents/MacOS/"
cp -R "$work/install/share/spamsheriff/tools" "$contents/Resources/"
cp "$root/LICENSE" "$root/README.md" "$root/packaging/THIRD_PARTY_NOTICES.md" "$contents/Resources/"
test -x "$contents/Helpers/whodis-gui-engine"
test -s "$contents/Resources/data/public_suffix_list.dat"
test -s "$contents/Resources/SpamSheriff.icns"

python3 - "$contents" <<'PY'
from pathlib import Path
import re
import shutil
import subprocess
import sys

contents = Path(sys.argv[1])
frameworks = contents / "Frameworks"
frameworks.mkdir(exist_ok=True)
prefixes = ("/opt/homebrew/", "/usr/local/")
executables = [contents / "MacOS" / "SpamSheriff", contents / "MacOS" / "spamsheriff-cli",
               contents / "Helpers" / "whodis-gui-engine"]
sources = {}
pending = [(path, path) for path in executables]


def otool(option, binary):
    return subprocess.check_output(["otool", option, binary], text=True)


def rpaths(binary):
    return set(re.findall(r"cmd LC_RPATH\s+cmdsize \d+\s+path (.+?) \(offset ",
                          otool("-l", binary)))


def loads(binary):
    # Ignore architecture headings and deduplicate matching universal slices.
    return set(re.findall(r"^\s+(.+?) \(compatibility version ", otool("-L", binary), re.M))


while pending:
    target, source = pending.pop()
    library = target.parent == frameworks
    base = "@loader_path/" if library else "@executable_path/../Frameworks/"
    edits = []
    ids = set()
    if library:
        ids = {line.strip() for line in otool("-D", source).splitlines()}
        edits.extend(["-id", base + target.name])
    search = sorted(rpaths(source))
    for path in search:
        if path.startswith(prefixes):
            edits.extend(["-delete_rpath", path])
    for dep in sorted(loads(source) - ids):
        if dep.startswith(("/usr/lib/", "/System/Library/")):
            continue
        path = Path(dep.replace("@loader_path", str(source.parent)))
        if dep.startswith("@rpath/"):
            candidates = [Path(p.replace("@loader_path", str(source.parent))) / dep[7:]
                          for p in search + [prefix + "lib" for prefix in prefixes]]
            path = next((p for p in candidates if p.is_file()), path)
        if not str(path).startswith(prefixes) or not path.is_file():
            raise SystemExit(f"Unresolved dependency {dep} of {source}")
        origin = path.resolve()
        name = path.name
        if name in sources and sources[name] != origin:
            raise SystemExit(f"Conflicting dylibs for {name}")
        if name not in sources:
            sources[name] = origin
            copy = frameworks / name
            shutil.copy2(origin, copy)
            copy.chmod(0o755)
            pending.append((copy, origin))
        edits.extend(["-change", dep, base + name])
    if edits:
        subprocess.run(["install_name_tool", *edits, target], check=True)

for binary in executables + list(frameworks.iterdir()):
    for path in loads(binary) | rpaths(binary):
        if path.startswith(prefixes):
            raise SystemExit(f"Non-relocatable reference {path} in {binary}")
PY

if [[ -n "${SPAMSHERIFF_MAC_IDENTITY:-}" ]]; then
    : "${SPAMSHERIFF_NOTARY_PROFILE:?Specify a notarytool keychain profile for a signed build}"
    sign=(codesign --force --options runtime --timestamp --sign "$SPAMSHERIFF_MAC_IDENTITY")
    for binary in "$contents"/Frameworks/*.dylib "$contents"/Helpers/* "$contents"/MacOS/*; do
        [[ -f "$binary" ]] || continue
        "${sign[@]}" "$binary"
    done
    "${sign[@]}" "$app"
else
    codesign --force --deep --sign - "$app"
fi
codesign --verify --deep --strict "$app"
test "$("$contents/MacOS/spamsheriff-cli" --version)" = "SpamSheriff $version"
ln -s /Applications "$work/dmg/Applications"
dmg="spamsheriff-$version-macos-$arch.dmg"
hdiutil create -volname SpamSheriff -format UDZO -srcfolder "$work/dmg" "$work/$dmg"
if [[ -n "${SPAMSHERIFF_MAC_IDENTITY:-}" ]]; then
    codesign --force --timestamp --sign "$SPAMSHERIFF_MAC_IDENTITY" "$work/$dmg"
    xcrun notarytool submit "$work/$dmg" --keychain-profile "$SPAMSHERIFF_NOTARY_PROFILE" --wait
    xcrun stapler staple "$work/$dmg"
    xcrun stapler validate "$work/$dmg"
fi
mv -f "$work/$dmg" "$out/"
