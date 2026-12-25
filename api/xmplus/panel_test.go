package xmplus

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/XMPlusDev/XMPlus/api"
)

type panelTransport func(*http.Request) (*http.Response, error)

func (f panelTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestSharedPanelAuthentication(t *testing.T) {
	t.Setenv("XMPLUS_SHARED", "1")
	t.Setenv("XMPLUS_ORIGIN", "https://panel.test")
	t.Setenv("XMPLUS_PANEL_KEY", "test-panel-key")
	for _, id := range []int{1, 2} {
		token := "ref_" + strings.Repeat(string(rune('a'+id)), 64)
		c := New(&api.Config{NodeID: id, APIHost: "https://panel.test", Key: "test-panel-key", ManagementToken: token})
		if c.Describe().Key != token {
			t.Fatal("missing private management token")
		}
		c.Debug()
		if c.client.Debug {
			t.Fatal("request logging enabled for a shared worker")
		}
		c.client.SetTransport(panelTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.RawQuery != "" || r.Header.Get("X-XM-Panel-Key") != "test-panel-key" || r.Header.Get("X-XM-Node-Key") != "" {
				t.Fatal("unexpected API authentication")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: make(http.Header)}, nil
		}))
		if _, err := c.client.R().Get("/api/server/test"); err != nil {
			t.Fatal(err)
		}
	}
}
