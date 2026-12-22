package controller

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"regexp"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/wireguard"
)

var wgName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

// Never opt legacy documents into a privileged mode, even with noKernelTun=false.
func configureWireGuard(cfg *conf.OutboundDetourConfig, stream bool, kernel func([]string) bool, native func(string) bool) error {
	var options struct {
		Engine    string
		Interface string
		Address   []string
	}
	raw := *cfg.Settings
	var settings map[string]json.RawMessage
	bad := errors.New("outbound")
	if json.Unmarshal(raw, &options) != nil || json.Unmarshal(raw, &settings) != nil {
		return bad
	}
	if options.Engine == "native" {
		// Bind only to a verified WireGuard link. Panel-supplied socket options
		// and transport overrides must never replace this binding.
		if stream || !wgName.MatchString(options.Interface) || !allowedFields(raw, "engine interface") {
			return bad
		}
		if !native(options.Interface) {
			return errors.New("wg-native")
		}
		cfg.Protocol = "freedom"
		*cfg.Settings = json.RawMessage(`{}`)
		cfg.StreamSetting = &conf.StreamConfig{SocketSettings: &conf.SocketConfig{Interface: options.Interface}}
		return nil
	}
	if _, ok := settings["interface"]; ok || !validEndpoints("wireguard", raw) {
		return bad
	}
	delete(settings, "engine")
	switch options.Engine {
	case "", "builtin":
		settings["noKernelTun"] = json.RawMessage("true")
	case "kernel":
		if !kernel(options.Address) {
			return errors.New("wg-kernel")
		}
		settings["noKernelTun"] = json.RawMessage("false")
	default:
		return bad
	}
	*cfg.Settings, _ = json.Marshal(settings)
	return nil
}

// Xray writes zero to global sysctls on TUN creation. Do not let a panel
// update change host-wide policy. Require the host to be prepared first.
func kernelReady(addresses []string) bool {
	if ok, err := wireguard.KernelTunSupported(); !ok || err != nil {
		return false
	}
	if addresses == nil {
		addresses = []string{"10.0.0.1", "fd59::1"}
	}
	if len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		ip, err := netip.ParseAddr(address)
		if err != nil {
			prefix, err := netip.ParsePrefix(address)
			if err != nil {
				return false
			}
			ip = prefix.Addr()
		}
		paths := []string{"ipv4/conf/all/rp_filter"}
		if ip.Is6() {
			paths = []string{"ipv6/conf/all/disable_ipv6", "ipv6/conf/all/rp_filter"}
		}
		for _, path := range paths {
			data, err := os.ReadFile("/proc/sys/net/" + path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || string(data) != "0\n" {
				return false
			}
		}
	}
	return true
}
