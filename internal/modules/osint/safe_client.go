// Package osint holds the collectors that look at authorized targets: DNS,
// Certificate Transparency, and an HTTP/TLS probe.
package osint

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"csn-vigil/internal/todo"
)

// Limits from NFR-SEC-03 and docs/architecture.md section 5.
const (
	RequestTimeout = 10 * time.Second
	MaxBodyBytes   = 2 << 20
	MaxRedirects   = 5
)

// ErrBlockedAddress is returned for a connection to a non-public address.
var ErrBlockedAddress = errors.New("osint: address is not public")

// IsBlockedAddr reports whether collectors must not connect to addr.
//
// Spec: NFR-SEC-02.
//
// TODO:
//   - Unmap first, or ::ffff:127.0.0.1 gets through.
//   - Block loopback, private (RFC 1918 and fc00::/7), link-local, multicast,
//     unspecified and the rest of 0.0.0.0/8, CGNAT (100.64.0.0/10), and
//     broadcast.
//   - Block the zero netip.Addr too.
//   - NAT64 (64:ff9b::/96) can wrap a private IPv4 address. Check the inner one.
func IsBlockedAddr(addr netip.Addr) bool {
	panic(todo.NotImplemented("osint.IsBlockedAddr"))
}

// DialControl is the net.Dialer.Control hook. It runs after DNS resolution and
// before the connection, so a name that resolves to a private address is caught.
//
// TODO: parse address with netip.ParseAddrPort, and return an error that wraps
// ErrBlockedAddress. An address that does not parse is blocked.
func DialControl(network, address string, _ syscall.RawConn) error {
	panic(todo.NotImplemented("osint.DialControl"))
}

// NewSafeClient returns the only http.Client that may be used on targets.
//
// Spec: NFR-SEC-02, NFR-SEC-03.
//
// TODO:
//   - Give the transport a net.Dialer with DialControl, and the client
//     RequestTimeout.
//   - Set Transport.Proxy to nil. Through a proxy, DialControl would only ever
//     see the proxy's address.
//   - CheckRedirect: refuse the hop after MaxRedirects, any scheme except http
//     and https, and a literal blocked IP. DialControl catches names.
func NewSafeClient() *http.Client {
	panic(todo.NotImplemented("osint.NewSafeClient"))
}

// ReadCapped reads at most MaxBodyBytes. A longer body is cut, not an error.
func ReadCapped(r io.Reader) ([]byte, error) {
	panic(todo.NotImplemented("osint.ReadCapped"))
}
