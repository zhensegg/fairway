#!/bin/sh
# The Cloud command pins this installer and the entire distribution independently.
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
die() { echo "$1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Run with sudo."
[ "$(uname -sm)" = "Linux x86_64" ] || die "Requires Linux x86_64."
[ -d /run/systemd/system ] || die "A systemd host is required."
[ "$#" = 2 ] || die "Expected Cloud HTTPS origin and bundle digest."
for cmd in curl python3 systemctl useradd userdel getent tar sha256sum runuser flock; do
    command -v "$cmd" >/dev/null || die "Missing $cmd"
done
/usr/bin/python3 -I -c 'import re,sys
if sys.version_info < (3,10) or not re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?",sys.argv[1]) or not re.fullmatch("[0-9a-f]{64}",sys.argv[2]):
    sys.exit("Requires Python 3.10+, HTTPS origin and SHA-256")' "$1" "$2"
exec 9>/run/fairwayctl.lock
flock -n 9 || die "Another Fairway operation is running."
work=$(mktemp -d /var/tmp/fairway.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
curl -q --fail --silent --show-error --proto '=https' --max-time 180 --max-filesize 67108864 "$1/dist/fairway-linux-x86_64.tar.gz" -o bundle
printf '%s  bundle\n' "$2" | sha256sum -c -
# Use a fixed destination. The manager validates all archive names and types.
tar -xOzf bundle fairwayctl > fairwayctl
/usr/bin/python3 -I -B fairwayctl install "$1" "$2"
