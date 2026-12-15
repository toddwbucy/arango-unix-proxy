// Command rwproxy runs the read-write ArangoDB Unix socket proxy.
//
// The proxy listens on a Unix socket and forwards requests to ArangoDB,
// allowing document CRUD operations, imports, and collection/index management,
// plus exact routes for graph create/delete, stream transactions and database
// creation. On _system the only write is database creation. Replication, WAL,
// tasks, users and /_admin are refused on both proxies.
//
// Environment variables:
//   - LISTEN_SOCKET: Path for the proxy socket (default: /run/arango-proxy/readwrite.sock; the example unit sets /run/arango-rwproxy/readwrite.sock)
//   - LISTEN_SOCKET_MODE: Octal socket mode (default: 0600)
//   - LISTEN_SOCKET_GROUP: Group name to own the socket (default: the process group)
//   - UPSTREAM_SOCKET: Path to ArangoDB socket (default: /run/arangodb3/arangodb.sock)
//   - PROXY_CLIENT_TIMEOUT_SECONDS: HTTP client timeout (default: 120, 0 to disable)
//   - PROXY_DIAL_TIMEOUT_SECONDS: Socket dial timeout (default: 10)
package main

import (
	"log"

	proxy "github.com/toddwbucy/arango-unix-proxy"
)

func main() {
	if err := proxy.RunReadWriteProxy(); err != nil {
		log.Fatal(err)
	}
}
