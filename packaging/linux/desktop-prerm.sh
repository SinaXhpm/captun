#!/bin/sh
# Runs before the desktop package (.deb or .rpm) is removed. Where Captun's
# service was set to start with the computer (Settings, "Start with the
# computer"), it is stopped and taken out of what the system starts, by the
# service program itself, while that is still there. An upgrade keeps it:
# the package's post-install script starts it again from the new files.
#
# dpkg passes "remove" (or "upgrade"); rpm passes 0 when the package goes
# for good and 1 on an upgrade.
set -e
case "$1" in
  remove | 0)
    if [ -x /usr/bin/captun-daemon ] && [ -d /run/systemd/system ]; then
      /usr/bin/captun-daemon --remove-service > /dev/null 2>&1 || true
    fi
    ;;
esac
exit 0
