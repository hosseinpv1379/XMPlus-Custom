// Package livequic shares a credential table across a node's QUIC listeners.
package livequic

import (
	"context"
	"sync"

	"github.com/sagernet/quic-go"
)

type Users[U comparable] struct {
	mu          sync.Mutex
	credentials map[string]U
	sessions    map[*quic.Conn]string
}

// Authenticate and register under one lock so revocation cannot miss a handshake.
func (u *Users[U]) Authenticate(password string, conn *quic.Conn) (U, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	user, ok := u.credentials[password]
	if !ok {
		return user, false
	}
	if u.sessions == nil {
		u.sessions = make(map[*quic.Conn]string)
	}
	u.sessions[conn] = password
	context.AfterFunc(conn.Context(), func() {
		u.mu.Lock()
		delete(u.sessions, conn)
		u.mu.Unlock()
	})
	return user, true
}

// Replace takes ownership of next. Keep sessions only for unchanged identities.
func (u *Users[U]) Replace(next map[string]U) {
	var revoked []*quic.Conn
	u.mu.Lock()
	for conn, password := range u.sessions {
		if name, ok := next[password]; !ok || name != u.credentials[password] {
			revoked = append(revoked, conn)
			delete(u.sessions, conn)
		}
	}
	u.credentials = next
	u.mu.Unlock()
	for _, conn := range revoked {
		_ = conn.CloseWithError(0, "subscription revoked")
	}
}
