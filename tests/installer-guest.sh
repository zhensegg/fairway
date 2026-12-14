#!/bin/bash
set -eu
grep -qw fairway.vm=1 /proc/cmdline || exit 1
trap 'journalctl -b -u fairway -u fairway-agent -u fairway-release --no-pager -n 40; echo FAIRWAY_VM_FAILED; systemctl poweroff' ERR
python3 -u installer.py
if [ -e complete ]; then
 echo FAIRWAY_VM_SUCCESS
 systemctl poweroff
else
 systemctl reboot
fi
