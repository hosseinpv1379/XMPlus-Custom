package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/XMPlusDev/XMPlus/api/xmplus"
	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
	"github.com/XMPlusDev/XMPlus/utility/limiter"
	"github.com/XMPlusDev/XMPlus/utility/rule"
	xstats "github.com/xtls/xray-core/app/stats"
)

func TestPanelAccounting(t *testing.T) {
	users := []api.SubscriptionInfo{{UID: 23, Email: "test@example.org"}}
	manager, err := xstats.NewManager(t.Context(), &xstats.Config{})
	check(t, err)
	c := &Controller{Tag: "Vless_443_7", nodeInfo: &api.NodeInfo{NodeID: 7, NodeType: "Vless", Transport: "tcp"}, subscriptionList: &users, stm: manager, dispatcher: &xdispatcher.DefaultDispatcher{Limiter: limiter.New(), RuleManager: rule.New()}}
	check(t, c.AddInboundLimiter(c.Tag, 0, &users, nil))
	email := c.buildUserTag(&users[0])
	up, err := c.stm.GetOrRegisterCounter("user>>>" + email + ">>>traffic>>>uplink")
	check(t, err)
	down, err := c.stm.GetOrRegisterCounter("user>>>" + email + ">>>traffic>>>downlink")
	check(t, err)
	up.Add(11)
	down.Add(17)
	c.dispatcher.Limiter.GetUserBucket(c.Tag, email, "192.0.2.1")
	traffic, online := 0, 0
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/traffic/7":
			traffic++
			var body struct{ Data []xmplus.SubscriptionTraffic }
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Data) != 1 || body.Data[0].UID != 23 {
				t.Error("wrong traffic payload")
				return
			}
			if traffic == 1 {
				up.Add(7)
				down.Add(9)
			} else if traffic == 2 {
				fmt.Fprint(w, `{"ret":0}`)
				return
			}
		case "/api/onlineip/7":
			online++
			if online == 1 {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"ret":0}`)
				return
			}
		default:
			t.Error("unexpected request")
		}
		fmt.Fprint(w, `{"ret":1,"data":"ok"}`)
	}))
	defer panel.Close()
	c.apiClient = xmplus.New(&api.Config{APIHost: panel.URL, Key: "test", NodeID: 7})
	check(t, c.userInfoMonitor())
	if up.Value() != 7 || down.Value() != 9 {
		t.Errorf("bytes during POST lost: %d / %d", up.Value(), down.Value())
	}
	up.Add(1)
	check(t, c.userInfoMonitor())
	if up.Value() != 8 || down.Value() != 9 {
		t.Errorf("rejected traffic lost: %d / %d", up.Value(), down.Value())
	}
	check(t, c.userInfoMonitor())
	if up.Value() != 0 || down.Value() != 0 || traffic != 3 || online != 2 {
		t.Errorf("wrong retries: traffic=%d online=%d", traffic, online)
	}
}

type usagePanel struct {
	api.API
	traffic func(*[]api.SubscriptionTraffic) error
	online  func(*[]api.OnlineIP) error
}

func (p usagePanel) ReportSubscriptionTraffic(v *[]api.SubscriptionTraffic) error {
	return p.traffic(v)
}
func (p usagePanel) ReportNodeOnlineIPs(v *[]api.OnlineIP) error { return p.online(v) }

func TestUsageAcrossReports(t *testing.T) {
	users := []api.SubscriptionInfo{{UID: 23, Email: "a"}}
	manager, err := xstats.NewManager(t.Context(), &xstats.Config{})
	check(t, err)
	c := &Controller{Tag: "in", nodeInfo: &api.NodeInfo{NodeID: 7, NodeType: "Vless", Transport: "tcp"}, subscriptionList: &users, stm: manager, dispatcher: &xdispatcher.DefaultDispatcher{Limiter: limiter.New(), RuleManager: rule.New()}}
	check(t, c.AddInboundLimiter(c.Tag, 0, &users, nil))
	email := c.buildUserTag(&users[0])
	up, err := manager.GetOrRegisterCounter("user>>>" + email + ">>>traffic>>>uplink")
	check(t, err)
	down, err := manager.GetOrRegisterCounter("user>>>" + email + ">>>traffic>>>downlink")
	check(t, err)
	up.Add(11)
	down.Add(17)
	_, release, deny := c.dispatcher.Limiter.Acquire(c.Tag, email, "192.0.2.1")
	if deny || release == nil {
		t.Fatal("missing connection")
	}
	round := 0
	c.apiClient = usagePanel{
		traffic: func(v *[]api.SubscriptionTraffic) error {
			if len(*v) != 1 || (*v)[0].UID != 23 {
				t.Fatal("unexpected subscription")
			}
			u := (*v)[0]
			if round == 1 {
				if u.Upload != 11 || u.Download != 17 {
					t.Fatal("incorrect first report")
				}
				up.Add(7)
				down.Add(9)
			} else if round > 3 || u.Upload != 7 || u.Download != 9 {
				t.Fatalf("round %d: unexpected traffic %+v", round, u)
			}
			if round == 2 {
				return fmt.Errorf("rejected")
			}
			return nil
		},
		online: func(v *[]api.OnlineIP) error {
			if round > 3 || len(*v) != 1 || (*v)[0] != (api.OnlineIP{UID: 23, IP: "192.0.2.1"}) {
				t.Fatal("wrong IP snapshot", round, *v)
			}
			if round == 1 {
				return fmt.Errorf("rejected")
			}
			return nil
		},
	}
	for round = 1; round <= 4; round++ {
		if round == 4 {
			release()
		}
		check(t, c.userInfoMonitor())
		want := int64(7)
		if round >= 3 {
			want = 0
		}
		if up.Value() != want {
			t.Fatal("incorrect outstanding traffic", round, up.Value())
		}
	}
}
