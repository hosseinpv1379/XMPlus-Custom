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
		c := New(&api.Config{NodeID: id, APIHost: "https://panel.test", Key: "test-panel-key"})
		if c.Describe().Key != "test-panel-key" {
			t.Fatal("unexpected client key")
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

func TestDirectPanelAuthentication(t *testing.T) {
	t.Setenv("XMPLUS_SHARED", "")
	c := New(&api.Config{NodeID: 312, APIHost: "https://panel.test", Key: "only-key"})
	c.client.SetTransport(panelTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.RawQuery != "" || r.Header.Get("X-XM-Panel-Key") != "only-key" || r.Header.Get("X-XM-Registration") != "" || r.Header.Get("X-XM-Node-Key") != "" {
			t.Fatal("unexpected direct headers")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: make(http.Header)}, nil
	}))
	if _, err := c.client.R().Get("/api/server/312"); err != nil {
		t.Fatal(err)
	}
}

func TestReportAcknowledgement(t *testing.T) {
	c := New(&api.Config{NodeID: 7, APIHost: "https://panel.test", Key: "test"})
	for _, tc := range []struct {
		status int
		body   string
		accept bool
	}{
		{400, `{"ret":1}`, false}, {200, `{"ret":0}`, false}, {200, `{}`, false}, {200, `{"ret":1,"data":"ok"}`, true},
	} {
		c.client.SetTransport(panelTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
		}))
		if err := c.ReportSubscriptionTraffic(&[]api.SubscriptionTraffic{{UID: 23, Upload: 11, Download: 17}}); (err == nil) != tc.accept {
			t.Fatal("traffic acknowledgement", tc, err)
		}
		if err := c.ReportNodeOnlineIPs(&[]api.OnlineIP{{UID: 23, IP: "192.0.2.1"}}); (err == nil) != tc.accept {
			t.Fatal("online acknowledgement", tc, err)
		}
		if (c.LastReportOnline[23] == 1) != tc.accept {
			t.Fatal("incorrect last accepted device count")
		}
	}
}
