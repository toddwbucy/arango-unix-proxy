# arango-unix-proxy

Unix socket reverse proxy for ArangoDB with configurable access control policies.

## Overview

This project provides two proxy binaries that sit between clients and ArangoDB, enforcing access control through Unix socket permissions and request filtering:

- **roproxy** (Read-Only Proxy): Allows only read operations
- **rwproxy** (Read-Write Proxy): Allows read operations plus document CRUD, imports, collection/index management, and a short list of exact routes (graph create/delete, stream transactions, database creation on `_system`); see the Security Model

## Why Unix Sockets?

**Because sub-millisecond latency matters.**

When you're running ArangoDB locally for GraphRAG, vector search, or any latency-sensitive workload, every millisecond counts. TCP/IP adds overhead you don't need when the database is on the same machine:

| Connection Type | Typical Latency | Why |
|-----------------|-----------------|-----|
| TCP localhost | 0.1-0.5ms | Loopback still traverses the full network stack |
| Unix socket | 0.01-0.05ms | Direct IPC, no network stack overhead |

That's roughly **10x faster** for each round-trip. For a GraphRAG query that makes dozens of graph traversals and vector lookups, this adds up fast.

### Real-World Use Case: Local GraphRAG

If you're running an AI agent that:
- Retrieves context from a knowledge graph
- Performs vector similarity searches
- Traverses relationships to build context
- Does all of this multiple times per user query

...then you want the absolute lowest latency path to your database. Unix sockets eliminate the network stack entirely, giving you bare-metal IPC performance.

### But Why a Proxy?

ArangoDB exposes its Unix socket directly, so why add a proxy? **Access control.**

- Give your AI agent read-only access (can't accidentally `DROP` your knowledge base)
- Give your ingestion pipeline read-write access to specific APIs
- Use Unix file permissions to control which processes can connect
- Block dangerous operations at the proxy level, not just in application code

Defense in depth, with negligible overhead.

## Installation

```bash
go install github.com/toddwbucy/arango-unix-proxy/cmd/roproxy@latest
go install github.com/toddwbucy/arango-unix-proxy/cmd/rwproxy@latest
```

Or build from source:

```bash
git clone https://github.com/toddwbucy/arango-unix-proxy.git
cd arango-unix-proxy
go build -o bin/roproxy ./cmd/roproxy
go build -o bin/rwproxy ./cmd/rwproxy
```

## Configuration

The example units under `examples/systemd/` define the HADES layout:
`/run/arango-roproxy/readonly.sock` and `/run/arango-rwproxy/readwrite.sock`.
That is where HADES looks. The binary defaults are the older single-directory
layout (`/run/arango-proxy/`), used only when `LISTEN_SOCKET` is unset; they
are kept so an existing deployment does not move.

Both proxies are configured via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `LISTEN_SOCKET` | binary default `/run/arango-proxy/readonly.sock` (ro) or `/run/arango-proxy/readwrite.sock` (rw); the example units set `/run/arango-roproxy/readonly.sock` and `/run/arango-rwproxy/readwrite.sock` | Path for the proxy socket |
| `UPSTREAM_SOCKET` | `/run/arangodb3/arangodb.sock` | Path to ArangoDB's Unix socket |
| `LISTEN_SOCKET_MODE` | `0660` (ro), `0600` (rw) | Octal socket mode |
| `LISTEN_SOCKET_GROUP` | unset | Group name that owns the socket |
| `PROXY_CLIENT_TIMEOUT_SECONDS` | `120` | HTTP client timeout (0 to disable) |
| `PROXY_DIAL_TIMEOUT_SECONDS` | `10` | Socket dial timeout |

## Security Model

### Every request, both proxies

Checked before any route is tried:

- **Content-Encoding**: any value other than identity is refused, so the
  proxy never inspects a body it cannot read.
- **Path**: the upstream receives exactly the escaped path the client sent,
  never a re-encoded one. Refused are an encoded `/` or a NUL anywhere, any
  `%` in the `_db` segment, the database name, the API root and the handler
  name, empty, `.` and `..` segments, a trailing `/`, and a nested `_db` root.
  Database names contain only letters, digits, `_` and `-`.
- **`/_api/user` and `/_admin`**: every method, GET included, including the
  web UI at `/_admin/aardvark`. Operators use the server socket for that.
- **Replication and friends**: every method on `/_api/replication`,
  `/_api/wal`, `/_api/dump`, `/_api/tasks`, `/_api/aqlfunction`,
  `/_api/foxx` and `/_api/job`, under any database prefix or none. The global
  WAL tail (`/_api/wal/tail?global=true`) and replication state answered 200
  for a user with rw on `_system` on ArangoDB 3.12.14 and expose every
  database.
- **Method override**: any request carrying `X-HTTP-Method-Override`,
  `X-HTTP-Method` or `X-Method-Override` (ArangoDB can honour them, turning a
  GET into a DELETE).
- **Content-Type**: for bodies the proxy inspects (cursor POSTs on roproxy and
  on rwproxy `_system`, database creation), a present `Content-Type` other
  than `application/json` is refused (parameters such as charset are fine).
- **Failed or oversized body reads**: answered 413 (no `X-Arango-Proxy`
  header; the spec limits the marker to 403 and 502) and nothing is forwarded.
  An unread body goes upstream with the client's own `Content-Length`.

Refusals answer 403 with the header `X-Arango-Proxy: refused` and the same
body text as before. An unreachable ArangoDB answers 502 with
`X-Arango-Proxy: upstream-unavailable`, set only when the connection to the
upstream socket failed; a timeout or a reset after the request was sent is a
502 without the marker, because the request may have run. A 403 without the header is
ArangoDB's own (a missing grant). The proxy deletes the header from
upstream responses, so only it can set it.

#### Why the path rule differs from the design spec

The design spec said to refuse any request whose `RawPath` is set. That was
amended (rulings S8 and S10): ArangoDB 3.12.14 routes the `/_db/` root, the
database name, the API root and the handler name on the raw path, and decodes
route parameters after them once (checked live). Refusing every escape would
break legitimate keys such as `a%20b`; forwarding a re-encoded path would let
`%2575ser` become `%75ser`, which ArangoDB reads as `user`. So the proxy
forwards the client's escaping unchanged and refuses an escape only in the
segments ArangoDB decides on from the raw path.

### Read-Only Proxy (roproxy)

- **GET, HEAD, OPTIONS**: allowed (except `/_api/user` and `/_admin`)
- **POST to cursor API**: allowed only if the AQL query contains no write keywords
- **DELETE to cursor API**: allowed for cursor cleanup

Blocked AQL keywords: `INSERT`, `UPDATE`, `UPSERT`, `REMOVE`, `REPLACE`, `TRUNCATE`, `DROP`

#### How the cursor query is inspected

For a `POST` to the cursor API, the proxy reads up to 128 KB of the body. The
body must be exactly one valid JSON object; anything else is refused (there
is no raw-byte fallback scan any more: it failed open on bodies a different
parser would read). The `query` field is tokenized and refused if any token
matches a blocked keyword (case-insensitively). A body larger than the limit
is answered 413 and nothing is forwarded. That 413 carries no `X-Arango-Proxy` header: the marker is only for the proxy's 403 refusals and its 502, which is all HADES reads.

To prevent **parser-differential write smuggling**, a cursor body is rejected
when it contains more than one top-level `query` key, including case variants
such as `query` together with `Query`. A `query` key nested inside another
field (for example `bindVars`) is unaffected.

Socket mode: `0660` by default. A group member needs write permission to
connect to a Unix socket, so the old `0640` ("group read") never worked.

### Read-Write Proxy (rwproxy)

Read-only operations, plus:

- **POST/PUT/PATCH/DELETE** on `/_api/document`, `/_api/collection`, `/_api/index`
- **POST** on `/_api/import`
- **POST** on the cursor API (all queries, including writes) on databases other than `_system`
- Exact routes, matched by method and whole segments, never by prefix:
  `POST /_api/gharial`, `DELETE /_api/gharial/{graph}`,
  `POST /_api/transaction/begin`, `PUT` and `DELETE /_api/transaction/{id}`
  (digits only). These need a `/_db/{db}` prefix.
- `POST /_api/database` on `_system` only, with a body of at most 64 KiB that
  is one JSON object whose only key is `name`, a string.

On `_system` (a `/_db/_system/` prefix, or no prefix) that database creation
is the only write. A `_system` cursor POST gets the keyword scan like the
read-only proxy, with a 1 MiB peek (over that: 413).

Socket mode: `0600` by default in the binary; the example unit sets `0660` and `LISTEN_SOCKET_GROUP=arango-rw` so group members can connect.

### Socket mode and group

| Variable | Default | Meaning |
|----------|---------|---------|
| `LISTEN_SOCKET_MODE` | `0660` (ro), `0600` (rw) | Octal mode of the socket |
| `LISTEN_SOCKET_GROUP` | unset | Group name to own the socket; the proxy user must belong to it, or the proxy exits naming the group |

Clients join that group. Never put a client in the server socket's group or
the proxies' own group.

## Deployment

See `examples/systemd/` for production systemd service files with security hardening.

### Basic Usage

```bash
# Start read-only proxy
UPSTREAM_SOCKET=/run/arangodb3/arangodb.sock \
LISTEN_SOCKET=/run/arango-roproxy/readonly.sock \
./bin/roproxy

# Start read-write proxy
UPSTREAM_SOCKET=/run/arangodb3/arangodb.sock \
LISTEN_SOCKET=/run/arango-rwproxy/readwrite.sock \
./bin/rwproxy
```

### Client Connection

Clients connect via the proxy socket instead of directly to ArangoDB:

```bash
# Using curl with Unix socket
curl --unix-socket /run/arango-roproxy/readonly.sock \
  http://localhost/_api/version

# Using arangosh
arangosh --server.protocol unix \
  --server.endpoint unix:///run/arango-roproxy/readonly.sock
```

## Architecture

```
                    +-----------------+
  Client --------> | Read-Only Proxy | ------+
 (group member)    | (0660 in unit)  |       |
                   +-----------------+       |      +------------+
                                             +----> | ArangoDB   |
                   +-----------------+       |      | (upstream) |
  Client --------> | Read-Write Proxy| ------+      +------------+
 (group arango-rw) | (0600 default,  |
                   |  0660 in unit)  |
                   +-----------------+
```

## Testing

```bash
# Run all tests
go test ./...

# Run tests with coverage
go test -cover ./...

# Run tests with verbose output
go test -v ./...
```

## License

MIT License - see [LICENSE](LICENSE) for details.
