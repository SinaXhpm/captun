#!/bin/sh
# Runs after the desktop package (.deb or .rpm) is installed or upgraded.
# A service that was set to start with the computer and is running still
# runs the files from before: it is started again, from the new ones. One
# that is not running, or was never set up, is left alone.
set -e
if [ -d /run/systemd/system ]; then
  systemctl try-restart captun.service > /dev/null 2>&1 || true
fi
exit 0
