package tlspolicy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransports(t *testing.T) {
	served := 0
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ })
	plain := httptest.NewServer(handler)
	t.Cleanup(plain.Close)

	secure := httptest.NewTLSServer(handler)
	t.Cleanup(secure.Close)

	base := secure.Client().Transport.(*http.Transport).Clone()
	client := http.Client{Transport: Install(base).PublicOnlyTransport(base)}

	for _, url := range []string{plain.URL, secure.URL, strings.Replace(plain.URL, "127.0.0.1", "localhost", 1)} {
		t.Run("GIVEN a server on this machine at "+url, func(t *testing.T) {
			served = 0

			// First the allowed request, so a kept-alive connection is there to be reused by mistake.
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
			require.NoError(t, err)

			res, err := client.Do(req)
			require.NoError(t, err)
			require.NoError(t, res.Body.Close())

			t.Run("THEN a request for public addresses only does not reach it", func(t *testing.T) {
				res, err := client.Do(req.WithContext(PublicOnly(t.Context())))
				if err == nil {
					_ = res.Body.Close()
				}

				require.ErrorIs(t, err, ErrNotPublic)
				assert.Equal(t, 1, served)
			})
		})
	}
}

func TestIsPublic(t *testing.T) {
	for _, a := range []string{"8.8.8.8", "2606:4700::1111"} {
		assert.True(t, isPublic(netip.MustParseAddr(a)), a)
	}

	for _, a := range []string{
		"127.0.0.1", "::1", "0.0.0.0", "::", "10.42.0.7", "172.16.1.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"fc00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "224.0.0.1", "255.255.255.255",
	} {
		assert.False(t, isPublic(netip.MustParseAddr(a)), a)
	}
}
