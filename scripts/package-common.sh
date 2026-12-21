#!/bin/sh
# Shared by the three Unix packaging entry points. Paths are relative to the caller.
set -eu
umask 022

if [ "$#" -ne 3 ] || [ -z "$2" ] || [ -z "$3" ]; then
    echo "usage: $0 <version> <build-dir> <output-dir>" >&2
    exit 2
fi
version=${1#v}
case $version in
    *[!A-Za-z0-9.-]*|'') echo 'Invalid release version' >&2; exit 2 ;;
esac
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$' || {
    echo "Invalid release version: $version" >&2
    exit 2
}
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p -- "$2" "$3"
build=$(CDPATH= cd -- "$2" && pwd)
out=$(CDPATH= cd -- "$3" && pwd)
work=$(mktemp -d "$out/.spamsheriff.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

build_release() {
    if [ "${SPAMSHERIFF_NO_CCACHE:-0}" != 1 ]; then
        launcher=$(command -v sccache 2>/dev/null || command -v ccache 2>/dev/null || true)
        if [ -n "$launcher" ]; then
            if [ -n "${SPAMSHERIFF_CACHE_DIR:-}" ]; then
                mkdir -p "$SPAMSHERIFF_CACHE_DIR"
                case $(basename "$launcher") in
                    sccache) export SCCACHE_DIR="${SCCACHE_DIR:-$SPAMSHERIFF_CACHE_DIR/sccache}" ;;
                    ccache) export CCACHE_DIR="${CCACHE_DIR:-$SPAMSHERIFF_CACHE_DIR/ccache}" ;;
                esac
            fi
            set -- "-DCMAKE_C_COMPILER_LAUNCHER=$launcher" "-DCMAKE_CXX_COMPILER_LAUNCHER=$launcher" "$@"
        fi
    fi
    if [ -n "${SPAMSHERIFF_CACHE_DIR:-}" ]; then
        mkdir -p "$SPAMSHERIFF_CACHE_DIR/fetchcontent"
        set -- "-DFETCHCONTENT_BASE_DIR=$SPAMSHERIFF_CACHE_DIR/fetchcontent" "$@"
    fi
    cmake -S "$root" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        "-DSPAMSHERIFF_VERSION=$version" -DSPAMSHERIFF_DEV_PATHS=OFF \
        -DSPAMSHERIFF_PORTABLE_LAYOUT=OFF -DSPAMSHERIFF_BUILD_WHODIS_ENGINE=ON \
        -DSPAMSHERIFF_REQUIRE_PINNED_NUSKI=ON -DSPAMSHERIFF_REQUIRE_PINNED_WHODIS=ON \
        "-DNUSKI_DIR=${NUSKI_DIR:-}" "-DWHODIS_DIR=${WHODIS_DIR:-}" \
        "-DSPAMSHERIFF_PREBUILT_WHODIS_ENGINE=${SPAMSHERIFF_PREBUILT_WHODIS_ENGINE:-}" "$@"
    cmake --build "$build" --parallel
    test -x "$build/bin/whodis-gui-engine"
}

stage_linux() {
    case $(uname -m) in
        x86_64|amd64) arch=x86_64 ;;
        aarch64|arm64) arch=aarch64 ;;
        *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
    esac
    appdir="$work/AppDir"
    DESTDIR="$appdir" cmake --install "$build" --prefix /usr
    prefix="$appdir/usr"
    licenses="$prefix/share/licenses/spamsheriff"
    id=com.cyberfracture.spamsheriff
    desktop="$prefix/share/applications/$id.desktop"
    metadata="$prefix/share/metainfo/$id.metainfo.xml"
    icon="$prefix/share/icons/hicolor/512x512/apps/spamsheriff.png"
    for file in "$prefix/bin/spamsheriff" "$prefix/bin/spamsheriff-cli" \
        "$prefix/libexec/spamsheriff/whodis-gui-engine" "$licenses/LICENSE" \
        "$licenses/THIRD_PARTY_NOTICES.md" "$prefix/share/spamsheriff/data/public_suffix_list.dat" \
        "$desktop" "$metadata" "$icon"; do
        test -s "$file" || { echo "Missing or empty package file: $file" >&2; exit 1; }
    done
    test "$("$prefix/bin/spamsheriff-cli" --version)" = "SpamSheriff $version"
}
