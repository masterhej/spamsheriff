#!/bin/sh
set -eu
. "$(dirname -- "$0")/package-common.sh"

linuxdeploy=$(command -v "${LINUXDEPLOY:-linuxdeploy}") || {
    echo 'linuxdeploy is required' >&2; exit 1
}
case $linuxdeploy in /*) ;; *) linuxdeploy="$PWD/$linuxdeploy" ;; esac
testing=OFF
if [ "${RUN_TESTS:-0}" = 1 ]; then testing=ON; fi
build_release -DCMAKE_INSTALL_PREFIX=/usr "-DBUILD_TESTING=$testing"
if [ "$testing" = ON ]; then ctest --test-dir "$build" --output-on-failure; fi
stage_linux
desktop-file-validate "$desktop"
appstreamcli validate --no-net "$metadata"

# Stage before linuxdeploy adjusts ELF search paths for the AppImage.
portable="$work/portable"
mkdir "$portable"
cp "$prefix/bin/spamsheriff" "$prefix/bin/spamsheriff-cli" \
    "$prefix/libexec/spamsheriff/whodis-gui-engine" "$licenses/LICENSE" \
    "$licenses/THIRD_PARTY_NOTICES.md" "$root/README.md" "$portable/"
cp -R "$prefix/share/spamsheriff/data" "$prefix/share/spamsheriff/tools" "$portable/"
test -x "$portable/whodis-gui-engine"
test "$("$portable/spamsheriff-cli" --version)" = "SpamSheriff $version"
archive="spamsheriff-$version-linux-$arch.tar.gz"
tar -czf "$work/$archive" -C "$portable" spamsheriff spamsheriff-cli whodis-gui-engine \
    data tools LICENSE README.md THIRD_PARTY_NOTICES.md

image="spamsheriff-$version-$arch.AppImage"
channel="gh-releases-zsync|masterhej|spamsheriff|latest|spamsheriff-*-$arch.AppImage.zsync"
# zsyncmake writes into its working directory. Keep the two files together.
(
    cd "$work"
    NO_STRIP=1 LDAI_VERSION="$version" LDAI_OUTPUT="$work/$image" \
        LDAI_UPDATE_INFORMATION="$channel" "$linuxdeploy" --appdir "$appdir" \
        --desktop-file "$desktop" --icon-file "$icon" --output appimage
)
python3 "$root/scripts/check-appimage-update.py" "$work/$image" --expected-channel "$channel"
test "$(APPIMAGE_EXTRACT_AND_RUN=1 "$work/$image" --version)" = "SpamSheriff $version"
mv -f "$work/$image" "$work/$image.zsync" "$work/$archive" "$out/"
