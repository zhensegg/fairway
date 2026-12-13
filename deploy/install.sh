#!/bin/sh
# Fresh systemd hosts only. The installer receives a public origin and SHA-256, never a secret.
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
die() { echo "$1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Run with sudo."
[ "$(uname -sm)" = "Linux x86_64" ] || die "Requires Linux x86_64."
[ -d /run/systemd/system ] || die "A systemd host is required."
[ "$#" = 2 ] || die "Expected Cloud HTTPS origin and bundle digest."
printf '%s' "$1" | grep -Eq '^https://[a-zA-Z0-9.-]+(:[0-9]+)?$' || die "Invalid origin."
printf '%s' "$2" | grep -Eq '^[0-9a-f]{64}$' || die "Invalid digest."
for cmd in curl python3 systemctl useradd getent tar sha256sum install; do
    command -v "$cmd" >/dev/null || die "Missing $cmd"
done
for file in /etc/fairway /var/lib/fairway /var/lib/fairway-agent /usr/local/lib/fairway \
            /etc/systemd/system/fairway.service /etc/systemd/system/fairway-agent.service; do
    if [ -e "$file" ] || [ -L "$file" ]; then die "Existing installation at $file. Nothing replaced."; fi
done
for user in fairway fairway-agent; do
    if getent passwd "$user" >/dev/null || getent group "$user" >/dev/null || systemctl cat "$user.service" >/dev/null 2>&1; then
        die "Existing service or account: $user"
    fi
done
work=$(mktemp -d /var/tmp/fairway.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
curl --fail --silent --show-error --proto '=https' --max-time 180 "$1/dist/fairway-linux-x86_64.tar.gz" -o bundle
printf '%s  bundle\n' "$2" | sha256sum -c -
tar --no-same-owner -xzf bundle
chmod 0700 fairway
/usr/bin/python3 -E -s -B bootstrap.py "$1"
for user in fairway fairway-agent; do
    useradd --system --user-group --home-dir "/var/lib/$user" --no-create-home --shell /usr/sbin/nologin "$user"
    install -d -m 0700 -o "$user" -g "$user" "/var/lib/$user"
done
install -d -m 0755 /usr/local/lib/fairway
install -m 0755 fairway /usr/local/lib/fairway/
install -m 0644 agent.py /usr/local/lib/fairway/
install -d -m 0750 -g fairway /etc/fairway
install -m 0640 -g fairway config.toml /etc/fairway/
install -m 0600 -o fairway-agent -g fairway-agent admin.token identity.json /var/lib/fairway-agent/
install -m 0644 fairway-managed.service /etc/systemd/system/fairway.service
install -m 0644 fairway-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now fairway.service
curl -fsS --noproxy '*' --retry 5 --retry-connrefused --max-time 5 http://127.0.0.1:9999/healthz >/dev/null
systemctl enable --now fairway-agent.service
echo "Fairway installed. Check the first heartbeat in Cloud."
