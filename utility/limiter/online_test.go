package limiter

import (
	"github.com/XMPlusDev/XMPlus/api"
	"testing"
)

func TestOnlineAcrossIntervals(t *testing.T) {
	l := New()
	users := []api.SubscriptionInfo{{UID: 23, Email: "a", DeviceLimit: 2}}
	if err := l.AddInboundLimiter("node", 0, &users, nil); err != nil {
		t.Fatal(err)
	}
	open := func(ip string) func() {
		_, end, deny := l.Acquire("node", "node|a|23", ip)
		if deny || end == nil {
			t.Fatal("unexpected rejection")
		}
		return end
	}
	snapshot := func(n int) {
		list, err := l.GetOnlineDevice("node")
		if err != nil || len(*list) != n {
			t.Fatalf("expected %d devices, got %v, %v", n, list, err)
		}
		for _, d := range *list {
			if d.UID != 23 {
				t.Fatal("wrong subscription")
			}
		}
	}
	first := open("192.0.2.1")
	second := open("192.0.2.1")
	third := open("2001:db8::1")
	snapshot(2)
	first()
	snapshot(2)
	if _, _, deny := l.Acquire("node", "node|a|23", "192.0.2.2"); !deny {
		t.Fatal("live device limit lost")
	}
	second()
	snapshot(1)
	third()
	snapshot(0)
	open("192.0.2.3")()
	snapshot(1)
	snapshot(0)
}
