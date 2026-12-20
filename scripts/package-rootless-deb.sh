#!/usr/bin/env bash
set -euo pipefail

BUILD_DIR="${1:-build}"
PKG_ROOT="${BUILD_DIR}/pkg_rootless"
DEB_OUT="${BUILD_DIR}/com.macbox.runtime_0.1.0_iphoneos-arm64.deb"

rm -rf "${PKG_ROOT}"
mkdir -p "${PKG_ROOT}/DEBIAN"
mkdir -p "${PKG_ROOT}/var/jb/usr/bin"
mkdir -p "${PKG_ROOT}/var/jb/usr/lib"
mkdir -p "${PKG_ROOT}/var/jb/var/cache/macbox"
mkdir -p "${PKG_ROOT}/var/jb/var/macbox/rootfs"

cp "${BUILD_DIR}/macbox" "${PKG_ROOT}/var/jb/usr/bin/macbox"
cp "${BUILD_DIR}/libmacshim.dylib" "${PKG_ROOT}/var/jb/usr/lib/libmacshim.dylib"
chmod 0755 "${PKG_ROOT}/var/jb/usr/bin/macbox"
chmod 0755 "${PKG_ROOT}/var/jb/usr/lib/libmacshim.dylib"

cat > "${PKG_ROOT}/DEBIAN/control" << 'EOF'
Package: com.macbox.runtime
Name: MacBox Runtime
Version: 0.1.0
Architecture: iphoneos-arm64
Description: Native ARM64 macOS userland container runtime for jailbroken iOS (A12+/XNU)
Maintainer: MacBox Contributors
Section: System
Depends: ldid
EOF

if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -Zgzip --build "${PKG_ROOT}" "${DEB_OUT}"
    echo "Packaged: ${DEB_OUT}"
else
    echo "dpkg-deb not found; staged rootless layout at ${PKG_ROOT}"
fi
