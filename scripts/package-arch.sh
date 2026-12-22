#!/bin/sh
set -eu
export LC_ALL=C
from_build=false
if [ "${1:-}" = --from-build ]; then
    from_build=true
    shift
fi
. "$(dirname -- "$0")/package-common.sh"

pkgver=$(printf '%s' "$version" | tr '-' '.')
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || echo 0)}
case $epoch in ''|*[!0-9]*) echo 'Invalid SOURCE_DATE_EPOCH' >&2; exit 2 ;; esac
export SOURCE_DATE_EPOCH="$epoch"
if [ "$from_build" = false ]; then
    build_release -DCMAKE_INSTALL_PREFIX=/usr -DBUILD_TESTING=OFF
fi
stage_linux
mkdir -p "$prefix/lib"
mv "$prefix/libexec/spamsheriff" "$prefix/lib/"
rmdir "$prefix/libexec"
strip --strip-unneeded "$prefix/bin/spamsheriff" "$prefix/bin/spamsheriff-cli"
test "$("$prefix/bin/spamsheriff-cli" --version)" = "SpamSheriff $version"
for exe in "$prefix/bin/spamsheriff" "$prefix/bin/spamsheriff-cli" \
    "$prefix/lib/spamsheriff/whodis-gui-engine"; do
    test -x "$exe"
    readelf -d "$exe" > "$work/dynamic"
    if grep -E 'NEEDED.*(libsystemd|libQt)' "$work/dynamic" >&2; then
        echo "Unexpected systemd or Qt dependency in $exe" >&2
        exit 1
    fi
    sed -n 's/.*(NEEDED).*\[\([^]]*\)\].*/\1/p' "$work/dynamic" >> "$work/needed"
done

# Arch provides versioned sonames. A build linked to libssl.so.3 needs
# that ABI even when the default openssl package has moved on to .so.4.
sed -nE 's/^(libssl|libcrypto|libstdc\+\+|libgcc_s)\.so\.([0-9]+)$/depend = \1.so=\2-64/p' \
    "$work/needed" | sort -u > "$work/abi-deps"
if grep -q '^libcares\.so\.' "$work/needed"; then
    echo 'depend = c-ares' >> "$work/abi-deps"
fi

cd "$appdir"
find usr -type f -printf '%s\n' > "$work/sizes"
size=$(awk '{ n += $1 } END { printf "%.0f", n }' "$work/sizes")
cat >.PKGINFO <<PKGINFO
pkgname = spamsheriff
pkgbase = spamsheriff
pkgver = $pkgver-1
pkgdesc = Trace spam and prepare abuse reports
url = https://cyberfracture.com/software/spamsheriff/
builddate = $epoch
packager = SpamSheriff
size = $size
arch = $arch
license = AGPL-3.0-only
depend = glibc
depend = hicolor-icon-theme
depend = sqlite
depend = curl
depend = libidn2
depend = zlib
PKGINFO
cat "$work/abi-deps" >>.PKGINFO
cat >>.PKGINFO <<'PKGINFO'
optdepend = wayland: Wayland window support
optdepend = libxcb: X11 window support
optdepend = libxkbcommon: Keyboard layout support
optdepend = vulkan-icd-loader: Hardware rendering
optdepend = ttf-dejavu: Desktop fonts
PKGINFO

# Use the same sorted, non-recursive file list and metadata in both archives.
find usr -exec touch -h -d "@$epoch" {} + -print > "$work/files"
sort "$work/files" > "$work/sorted"
printf '%s\n' .PKGINFO > "$work/mtree-list"
cat "$work/sorted" >> "$work/mtree-list"
touch -d "@$epoch" .PKGINFO
set -- --uid 0 --gid 0 --uname root --gname root
bsdtar -cnf "$work/mtree" --format=mtree \
    --options='!all,use-set,type,uid,gid,mode,time,size,sha256,link' \
    "$@" -T "$work/mtree-list"
gzip -nc "$work/mtree" >.MTREE
touch -d "@$epoch" .MTREE
package="spamsheriff-$pkgver-1-$arch.pkg.tar.zst"
printf '%s\n' .PKGINFO .MTREE > "$work/package-list"
cat "$work/sorted" >> "$work/package-list"
bsdtar --no-fflags -cnf "$work/package.tar" "$@" -T "$work/package-list"
zstd -q -19 -c "$work/package.tar" > "$work/$package"
zstd -qt "$work/$package"
bsdtar -tf "$work/$package" >/dev/null
mv -f "$work/$package" "$out/"
