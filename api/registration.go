package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
)

// RegistrationID identifies an installation. It is never authentication.
func Reference(key string) bool {
	if len(key) != 68 || !strings.HasPrefix(key, "ref_") {
		return false
	}
	_, err := hex.DecodeString(key[4:])
	return err == nil
}
func Binding(key string) string {
	if Reference(key) {
		return key[4:]
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}
func Managed(key string) bool {
	return Reference(key) || (strings.HasPrefix(key, "xm3_") && len(key) == 68)
}
func ManagementHeaders(req *http.Request, key string) {
	if !Reference(key) {
		req.Header.Set("X-XM-Node-Key", key)
		return
	}
	origin := os.Getenv("XMPLUS_ORIGIN")
	if os.Getenv("XMPLUS_SHARED") == "1" && req.URL.Scheme == "https" && "https://"+req.URL.Host == origin && req.URL.User == nil {
		req.Header.Set("X-XM-Panel-Key", os.Getenv("XMPLUS_PANEL_KEY"))
		req.Header.Set("X-XM-Registration", key)
	}
}
