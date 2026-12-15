Fairway is a reverse proxy for self-hosted applications. This build targets Linux x86-64 and uses the Tokio engine.

### What's included

- Per-domain routing, automatic HTTPS, managed configuration revisions and monitoring.
- A Cloud agent and a systemd installer with offline recovery, rollback and reversible uninstall.
- Independent worker CPU affinity, shared HTTP/2 upstream connections and idle socket cleanup.
- Up to ten seconds to finish active HTTP/1 and HTTP/2 responses on shutdown.

### Try it

Download the four assets to an empty directory and verify the checksums. The Docker archive can be loaded without a registry account.

~~~sh
sha256sum --check SHA256SUMS
docker load -i fairway-docker-linux-amd64.tar.gz
tar -xzf fairway-linux-x86_64.tar.gz fairway
./fairway --version
~~~

For Docker, mount your own configuration at `/etc/fairway/config.toml` and persist `/var/lib/fairway`. The built-in configuration expects the Compose example backends. Managed installation requires a Cloud backend and a one-time enrollment ticket.

### Test scope

Use a test server for this beta. Updates restart services and can interrupt traffic. The release includes the reference control service in source form. A hosted dashboard is outside this release. The experimental io_uring engine is available from source.

See the [installation guide](https://github.com/zhensegg/fairway/blob/main/docs/INSTALLATION.md) and [load test report](https://github.com/zhensegg/fairway/blob/main/docs/LOAD.md).
