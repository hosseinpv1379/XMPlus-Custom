package controller

import (
	"encoding/json"
	"fmt"
	"github.com/XMPlusDev/XMPlus/api"
	"github.com/xtls/xray-core/infra/conf"
)

func xhttpConfig(raw json.RawMessage, client bool) (*conf.SplitHTTPConfig, error) {
	var cfg conf.SplitHTTPConfig
	if len(raw) == 0 {
		return &cfg, nil
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("xhttp settings: %w", err)
	}
	if client {
		var options struct {
			ClientExtra json.RawMessage `json:"clientExtra"`
		}
		if err := json.Unmarshal(raw, &options); err != nil {
			return nil, err
		}
		if len(options.ClientExtra) > 0 {
			cfg.Extra = options.ClientExtra
		}
	}
	return &cfg, nil
}

func validateUpdate(cfg *Config, node *api.NodeInfo) error {
	if node.NodeType == "Vless" {
		secret := cfg.VLESSDecryption
		if secret == "" {
			secret = "none"
		}
		if err := validatePair(secret, node.Encryption); err != nil {
			return err
		}
	}
	if node.Transport == "xhttp" || node.Transport == "splithttp" {
		x, err := xhttpConfig(node.XHTTP, false)
		if err != nil {
			return err
		}
		if _, err = x.Build(); err != nil {
			return fmt.Errorf("invalid XHTTP settings: %w", err)
		}
	}
	return nil
}
