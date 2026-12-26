package tlspolicy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"gamevault/internal/domain/errkind"
)

// ErrNotPublic refuses a connection to this machine or the local network made for a user who is not
// the owner: they choose addresses (webhooks, ntfy servers, cover images), and the server can reach
// services that they cannot.
var ErrNotPublic = errkind.New(errkind.Invalid, "only the owner of this Game Vault may use addresses of this machine or the local network")

type publicOnlyKey struct{}

// PublicOnly marks a context whose requests may reach only public addresses, when they go through
// Transports.
func PublicOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, publicOnlyKey{}, true)
}

// Transports sends each request through one of two transports, by its context. They share no
// connection, so a request that may reach only public addresses never gets one opened for another.
type Transports struct {
	any    http.RoundTripper
	public http.RoundTripper
}

// PublicOnlyTransport returns t (where the policy is installed) together with a copy that refuses
// addresses that are not public.
func (p *Policy) PublicOnlyTransport(t *http.Transport) *Transports {
	// Checked on the address dialed: a name may resolve to anything, and a redirect lead anywhere.
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			a, err := netip.ParseAddrPort(address)
			if err != nil || !isPublic(a.Addr()) {
				return fmt.Errorf("%w (%s)", ErrNotPublic, address)
			}

			return nil
		},
	}

	public := t.Clone()
	public.DialContext = dialer.DialContext
	public.DialTLSContext = p.dialTLS(dialer)

	return &Transports{
		any:    t,
		public: public,
	}
}

// RoundTrip implements http.RoundTripper.
func (t *Transports) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Context().Value(publicOnlyKey{}) != nil {
		return t.public.RoundTrip(r)
	}

	return t.any.RoundTrip(r)
}

// carrierNAT is the shared address space of RFC 6598, which VPNs use too.
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func isPublic(a netip.Addr) bool {
	a = a.Unmap()

	return a.IsGlobalUnicast() && !a.IsPrivate() && !carrierNAT.Contains(a)
}
