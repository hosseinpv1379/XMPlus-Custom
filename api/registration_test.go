package api

import (
	"net/http"
	"testing"
)

func TestSharedRequestsRequirePanelOrigin(t *testing.T) {
	t.Setenv("XMPLUS_SHARED", "1")
	t.Setenv("XMPLUS_ORIGIN", "https://panel.test")
	t.Setenv("XMPLUS_PANEL_KEY", "test-panel-key")
	key := "test-panel-key"
	for _, origin := range []string{"https://panel.test", "https://another.test", "http://panel.test"} {
		req, _ := http.NewRequest("GET", origin+"/api/routing/9", nil)
		ManagementHeaders(req, key)
		if origin == "https://panel.test" {
			if req.Header.Get("X-XM-Registration") != "" || req.Header.Get("X-XM-Panel-Key") != "test-panel-key" || req.Header.Get("X-XM-Node-Key") != "" || req.URL.RawQuery != "" {
				t.Fatal("incorrect shared credentials")
			}
		} else if len(req.Header) != 0 {
			t.Fatal("sent credentials to a different origin")
		}
	}
}
