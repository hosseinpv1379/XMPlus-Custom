package controller

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"github.com/xtls/xray-core/infra/conf"
	"strings"
)

// Check both halves before opening a listener. Xray parser errors can contain
// the complete private setting, so never return them to the application log.
func validatePair(secret, public string) error {
	if secret == "none" && (public == "" || public == "none") {
		return nil
	}
	invalid := errors.New("VLESS: check ControllerConfig.VLESSDecryption and networkSettings.encryption; expected a matching pair")
	if secret == "none" || public == "" || public == "none" {
		return invalid
	}
	server, err := (&conf.VLessInboundConfig{Decryption: secret}).Build()
	if err != nil || server == nil {
		return invalid
	}
	a, b := strings.Split(secret, "."), strings.Split(public, ".")
	if len(a) < 4 || len(b) < 4 || a[0] != b[0] || a[1] != b[1] || (b[2] != "0rtt" && b[2] != "1rtt") {
		return invalid
	}
	keys := func(parts []string) [][]byte {
		var values [][]byte
		for _, s := range parts[3:] {
			if len(s) < 20 {
				continue
			} // optional Xray padding parameters
			raw, e := base64.RawURLEncoding.DecodeString(s)
			if e != nil {
				return nil
			}
			values = append(values, raw)
		}
		return values
	}
	priv, pub := keys(a), keys(b)
	if len(priv) == 0 || len(priv) != len(pub) {
		return invalid
	}
	for i, raw := range priv {
		var want []byte
		switch len(raw) {
		case 32:
			key, e := ecdh.X25519().NewPrivateKey(raw)
			if e != nil {
				return invalid
			}
			want = key.PublicKey().Bytes()
		case mlkem.SeedSize:
			key, e := mlkem.NewDecapsulationKey768(raw)
			if e != nil {
				return invalid
			}
			want = key.EncapsulationKey().Bytes()
		default:
			return invalid
		}
		if !bytes.Equal(want, pub[i]) {
			return invalid
		}
	}
	return nil
}
