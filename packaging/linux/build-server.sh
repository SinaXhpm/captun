#!/bin/bash
# Builds Captun's server packages (.deb and .rpm) from built programs: the
# service and the web version as system services, with no window libraries,
# for a computer without a desktop (a server, a Raspberry Pi, a mini PC).
#
#   packaging/linux/build-server.sh <rust target> <dir with captun-daemon and captun-web> \
#       <xray program> <built pages (apps/desktop/dist)> <output dir>
#
# The target is x86_64-unknown-linux-gnu or aarch64-unknown-linux-gnu. Needs
# dpkg-deb, and rpmbuild for the .rpm. Build the programs on the oldest system
# the packages should run on (see the README).
set -euo pipefail
TARGET=${1:?rust target}
BIN=${2:?dir with captun-daemon and captun-web}
XRAY=${3:?xray program}
WEB=${4:?built pages}
OUT=${5:?output dir}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
VERSION=$(grep -m1 '^version = ' "$ROOT/Cargo.toml" | cut -d'"' -f2)
case "$TARGET" in
  x86_64-unknown-linux-gnu) DEB_ARCH=amd64 RPM_ARCH=x86_64 ;;
  aarch64-unknown-linux-gnu) DEB_ARCH=arm64 RPM_ARCH=aarch64 ;;
  *) echo "not a target the server packages are made for: $TARGET" >&2; exit 1 ;;
esac
[ -f "$WEB/index.html" ] || { echo "no built pages in $WEB (npm run build)" >&2; exit 1; }
mkdir -p "$OUT"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# The files, laid out as installed.
STAGE="$WORK/root"
install -D -m 755 "$BIN/captun-daemon" "$STAGE/usr/bin/captun-daemon"
install -D -m 755 "$BIN/captun-web" "$STAGE/usr/bin/captun-web"
install -D -m 755 "$XRAY" "$STAGE/usr/bin/xray"
mkdir -p "$STAGE/usr/share/captun"
cp -r "$WEB" "$STAGE/usr/share/captun/web"
install -D -m 644 "$HERE/captun.service" "$STAGE/lib/systemd/system/captun.service"
install -D -m 644 "$HERE/captun-web.service" "$STAGE/lib/systemd/system/captun-web.service"

DESCRIPTION="Captun: share this computer's internet with devices, managed from a browser"
LONG="Shares a computer's internet with the devices on its network cable, Wi-Fi
 hotspot or a phone over USB, each with its own way out (a network adapter, a
 proxy or a VPN link), speed limit and data allowance. This package runs it as
 system services with no desktop, managed from a browser at port 7373."

# What both package systems run: an account for the web version, then the
# services on (only where systemd runs; in a container nothing is started).
ACCOUNT='getent passwd captun >/dev/null || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin captun'
START='if [ -d /run/systemd/system ]; then systemctl daemon-reload; systemctl enable --now captun.service captun-web.service || true; fi'
# An upgrade starts the services that run again, from the new files (enable
# --now would leave the old programs running); ones an admin stopped or
# turned off stay so.
RESTART='if [ -d /run/systemd/system ]; then systemctl daemon-reload; systemctl try-restart captun.service captun-web.service || true; fi'
STOP='if [ -d /run/systemd/system ]; then systemctl disable --now captun-web.service captun.service || true; fi'
RELOAD='if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi'

# ---- .deb
mkdir -p "$STAGE/DEBIAN"
cat > "$STAGE/DEBIAN/control" <<EOF
Package: captun-server
Version: $VERSION
Architecture: $DEB_ARCH
Maintainer: Captun <https://github.com/SinaXhpm/captun>
Homepage: https://captun.sinaxhpm.com
Section: net
Priority: optional
Depends: iproute2, iptables, procps, libudev1, passwd, systemd
Recommends: iw, hostapd, network-manager, dnsmasq-base
Conflicts: captun
Description: $DESCRIPTION
 $LONG
EOF
# dpkg names the version being upgraded from in $2; a first install has none.
printf '#!/bin/sh\nset -e\nif [ "$1" = configure ]; then\n  %s\n  if [ -n "$2" ]; then\n    %s\n  else\n    %s\n  fi\nfi\n' "$ACCOUNT" "$RESTART" "$START" > "$STAGE/DEBIAN/postinst"
printf '#!/bin/sh\nset -e\nif [ "$1" = remove ]; then\n  %s\nfi\n' "$STOP" > "$STAGE/DEBIAN/prerm"
printf '#!/bin/sh\nset -e\n%s\n' "$RELOAD" > "$STAGE/DEBIAN/postrm"
chmod 755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"
DEB="$OUT/captun-server_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$DEB" >/dev/null
rm -rf "$STAGE/DEBIAN"
echo "made $DEB"

# ---- .rpm
if ! command -v rpmbuild >/dev/null; then
  echo "no rpmbuild here: the .rpm is left out"
  exit 0
fi
TOP="$WORK/rpm"
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS,BUILDROOT}
FILES=$(cd "$STAGE" && find . -type f | sed 's|^\.||' | sort)
{
  cat <<EOF
Name: captun-server
Version: $VERSION
Release: 1
Summary: $DESCRIPTION
License: See https://github.com/SinaXhpm/captun
URL: https://captun.sinaxhpm.com
Requires: iproute iptables procps systemd shadow-utils
Recommends: iw hostapd NetworkManager dnsmasq
Conflicts: captun
AutoReqProv: no
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

%description
$(echo "$LONG" | sed 's/^ //')

%install
mkdir -p %{buildroot}
cp -a $STAGE/. %{buildroot}/

%pre
$ACCOUNT

%post
# rpm counts the copies installed once this one is: 2 or more on an upgrade.
if [ \$1 -ge 2 ]; then
  $RESTART
else
  $START
fi

%preun
if [ \$1 -eq 0 ]; then
  $STOP
fi

%postun
$RELOAD

%files
EOF
  echo "$FILES"
} > "$TOP/SPECS/captun-server.spec"
rpmbuild --quiet --define "_topdir $TOP" --target "$RPM_ARCH" -bb "$TOP/SPECS/captun-server.spec" >/dev/null 2>"$WORK/rpm.log" \
  || { tail -20 "$WORK/rpm.log" >&2; exit 1; }
cp "$TOP"/RPMS/*/captun-server-*.rpm "$OUT/"
echo "made $(ls "$OUT"/captun-server-*"$RPM_ARCH".rpm)"
