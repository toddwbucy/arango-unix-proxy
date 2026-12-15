# Systemd Service Files

These service files provide production-ready systemd integration for the ArangoDB Unix socket proxies.

## Prerequisites

1. Create a dedicated service user:

```bash
sudo useradd -r -s /usr/sbin/nologin arango-proxy
```

2. Add the service user to the arangodb group (for socket access):

```bash
sudo usermod -a -G arangodb arango-proxy
```

3. Install the proxy binaries:

```bash
sudo cp bin/roproxy /usr/local/bin/
sudo cp bin/rwproxy /usr/local/bin/
sudo chmod 755 /usr/local/bin/roproxy /usr/local/bin/rwproxy
```

## Installation

```bash
# Copy service files
sudo cp *.service /etc/systemd/system/

# Reload systemd
sudo systemctl daemon-reload

# Enable and start services
sudo systemctl enable --now arango-roproxy
sudo systemctl enable --now arango-rwproxy
```

## Managing Services

```bash
# Check status
sudo systemctl status arango-roproxy
sudo systemctl status arango-rwproxy

# View logs
sudo journalctl -u arango-roproxy -f
sudo journalctl -u arango-rwproxy -f

# Restart
sudo systemctl restart arango-roproxy
sudo systemctl restart arango-rwproxy
```

## Socket Access

After starting the services, the sockets will be available at:

- **Read-only**: `/run/arango-roproxy/readonly.sock`
- **Read-write**: `/run/arango-rwproxy/readwrite.sock`

Each proxy has its own runtime directory (mode `0755`, only reachable); the
socket mode is the gate. Connecting to a Unix socket needs write permission on
it, so a group member needs mode `0660` (the units set it). Create one group
per socket, name it in `LISTEN_SOCKET_GROUP`, and make the proxy's own user a
member (a failed group change stops the proxy at startup, naming the group):

```bash
sudo groupadd arango-ro-clients
sudo groupadd arango-rw-clients
sudo usermod -a -G arango-ro-clients,arango-rw-clients arango-proxy
sudo usermod -a -G arango-ro-clients  reader-user
sudo usermod -a -G arango-rw-clients  writer-user
```

Do not add a client to the `arangodb` group (the server socket's group) or to
`arango-proxy` (the proxies' own group): either bypasses the proxies. The
units use `Wants=arangodb3.service`, not `Requires=`, so a database restart
does not take the proxies down with it.

Refusals carry the header `X-Arango-Proxy: refused` (status 403, body
unchanged); a failure to reach ArangoDB answers 502 with
`X-Arango-Proxy: upstream-unavailable`. A 403 without the header came from
ArangoDB.

## Security Notes

The service files include comprehensive security hardening:

- `NoNewPrivileges`: Prevents privilege escalation
- `ProtectSystem=strict`: Read-only filesystem except explicit paths
- `PrivateTmp`: Isolated /tmp
- `RestrictAddressFamilies=AF_UNIX`: Only Unix sockets allowed
- `MemoryDenyWriteExecute`: Prevents code injection

## Customization

To customize the configuration, create an override file:

```bash
sudo systemctl edit arango-roproxy
```

Add your overrides:

```ini
[Service]
Environment=PROXY_CLIENT_TIMEOUT_SECONDS=300
```
