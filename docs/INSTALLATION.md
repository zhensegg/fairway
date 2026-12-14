# Managed Fairway on Linux

This guide covers a dedicated x86-64 systemd host with Python 3.10+ and
a compatible glibc. CI uses Ubuntu 24.04. A standalone binary, an earlier
unversioned install or a Compose deployment stays under its existing
management. The installer refuses conflicting accounts, services, ports
and installation paths. It does not import, replace or purge those systems.

## Install

1. Publish a trusted CI artifact through the [Cloud backend](MANAGEMENT.md#bootstrapping-the-panel-backend).
   Keep the installer, archive and hashes from the same build. Provide
   sudo, curl, a CA store, tar, sha256sum, flock, runuser and system account
   tools. Reserve TCP 443 and loopback TCP 9999.
2. Follow [Add server](MANAGEMENT.md#add-server). Run the generated command
   and enter the one-use ticket separately. The command pins both downloads.
   The initial installer and its bundle run with root privileges. Verify
   the source of the command. A hash copied from an untrusted source
   cannot establish authenticity.
3. Check both local services, the first Cloud heartbeat and each public
   site once DNS and certificates are ready.

~~~sh
sudo fairwayctl status
sudo systemctl status fairway fairway-agent
sudo journalctl -u fairway-release -u fairway -u fairway-agent -b
~~~

If installation fails after the ticket exchange, revoke the incomplete
node in Cloud. Use a fresh ticket for a fresh attempt. No production
Cloud origin or public release is provisioned by this repository.

## Update and roll back

Back up `/etc/fairway`, `/var/lib/fairway`, `/var/lib/fairway-agent` and
`/usr/local/lib/fairway` privately. Plan a maintenance window. Switching
builds restarts the services and can interrupt connections.

Obtain the **archive** SHA-256 from the trusted release's `SHA256SUMS`.
The argument is 64 lowercase hex characters. Choose one update source.

~~~sh
# Download from the original HTTPS origin.
sudo fairwayctl update "$SHA256"

# Or use an archive already on the host.
sudo fairwayctl update "$SHA256" --file /path/to/fairway-linux-x86_64.tar.gz
~~~

~~~sh
sudo fairwayctl status
sudo fairwayctl rollback
~~~

The update replaces the proxy and agent together. It checks the package,
runs preflight under the service users and keeps the previous release.
It accepts only compatible v1 packages. New privileged scripts and systemd
units in an update never replace the installed manager or units. Changes
to those or to on-disk formats require a separate migration. Keep the
agent's scope, approved apps and OS privileges under local control.

During a switch the manager stops synchronization, checks the authenticated
local state and selects the trial under `/run/fairway-active`. It checks
the HTTPS listener, compares the revision, plan, app list and automatic
HTTPS setting, verifies that previously loaded certificates remain available,
and checks that service PIDs stay alive. Failed activation
triggers an attempt to start the prior build. A disabled, stopped agent
stays stopped. Repeating rollback swaps the two builds. Settings, site
edits, certificates and identity remain in place. Use the revision API
for undoing a site edit. Keep independent backups for data recovery.

After a successful switch, verify the Cloud heartbeat and public HTTPS
response. Local checks cannot establish public DNS or upstream availability.
If an app starts later than Fairway, traffic can return 503 until the next
successful probe, normally within a 10-second probe cycle.

## Recovery

One exclusive host lock serializes changes. The manager commits both
release references by replacing one synced, root-owned state file. Each
boot selects the committed release and verifies file hashes. An interrupted
trial cannot become the next boot default. After a killed operation, check
the selected and committed digests and run the recovery command.

~~~sh
sudo fairwayctl recover
~~~

Recovery restarts the committed release and the enabled agent offline.
If that release fails its integrity check, recovery uses the verified
previous build when available. If neither copy is usable, or private state
is corrupt, restore a known-good backup. Inspect the host before trusting
it again after unexpected file changes.

## Uninstall

~~~sh
sudo fairwayctl uninstall --yes
~~~

This stops and disables services, removes the installed units and command,
and moves the software to a root-only recovery directory. The dedicated
accounts, configuration, node identity and certificate cache remain.
Choose **one** follow-up action.

~~~sh
# Restore even when Cloud is unavailable.
sudo /usr/local/lib/fairway.removed/fairwayctl restore

# Permanently delete the retained local installation, including secrets.
sudo /usr/local/lib/fairway.removed/fairwayctl purge --yes
~~~

For immediate permanent removal of an installed server, use
`sudo fairwayctl uninstall --yes --purge`. This deletes all contents of
the three private configuration and state directories, local builds,
and installation accounts. Never store unrelated files there. This action
cannot be rolled back. It leaves external backups, system journals and
Cloud records alone. Revoke a retired node in Cloud with
`DELETE /v1/nodes/{node}`. Restoring a revoked node requires re-enrollment.

## Verification

After [building the distribution](MANAGEMENT.md#bootstrapping-the-panel-backend),
run `bash tests/installer-vm.sh` on Linux with Docker BuildKit, gzip and
qemu-system-x86. The guest has its own disposable disk, no host shares and
no external network. It runs the generated curl command against a local
HTTPS control service and reboots with real systemd. The suite uses a
local cached site certificate and a test upstream. The separate Pebble
suite covers actual ACME issuance and renewal. Before public rollout,
test the target VPS provider, DNS, firewall and public CA independently.
