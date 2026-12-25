package cmd

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/XMPlusDev/XMPlus/api"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{Use: "install PANEL_URL NODE_ID", Short: "Install a managed node using a single-use token on stdin", Args: cobra.ExactArgs(2), SilenceUsage: true, RunE: func(cmd *cobra.Command, args []string) error {
		if runtime.GOOS != "linux" || os.Geteuid() != 0 {
			return errors.New("run the installer as root on Linux with systemd")
		}
		if _, err := os.Stat("/run/systemd/system"); err != nil {
			return errors.New("systemd is required")
		}
		var token string
		if _, err := fmt.Fscan(io.LimitReader(cmd.InOrStdin(), 128), &token); err != nil {
			return errors.New("missing token")
		}
		s, err := newSetup(args[0], args[1], token)
		if err != nil {
			return err
		}
		return s.install()
	}})
}

// Only a successfully started manager can signal readiness to the installer.
func notifyReady() error {
	if os.Getenv("XMPLUS_SHARED") == "1" {
		return os.WriteFile(".ready", []byte("ready"), 0600)
	}
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	conn, err := net.Dial("unixgram", path)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}

type setup struct {
	base, token, dir, units, executable, binDir string
	shared                                      bool
	id                                          int
	client                                      *http.Client
	ctl                                         func(...string) error
}
type ticket struct {
	Public, Decryption                          string
	Node                                        int
	Session, IP, Port, Network, Email, CertMode string
	Encrypt                                     bool
}

func systemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", args...).Run()
}
func newSetup(base, id, token string) (*setup, error) {
	if !validToken(token) {
		return nil, errors.New("invalid installation token")
	}
	s, err := panelSetup(base, id)
	if err == nil {
		s.token = token
	}
	return s, err
}

func nodeNumber(id string) (int64, error) {
	n, e := strconv.ParseInt(id, 10, 32)
	if e != nil || n < 1 || strconv.FormatInt(n, 10) != id {
		return 0, errors.New("invalid node ID")
	}
	return n, nil
}

func panelSetup(base, id string) (*setup, error) {
	u, e := url.Parse(base)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.ForceQuery {
		return nil, errors.New("expected HTTPS panel origin")
	}
	n, e := nodeNumber(id)
	if e != nil {
		return nil, e
	}
	exe, e := os.Executable()
	if e != nil {
		return nil, e
	}
	return &setup{base: base, id: int(n), dir: "/etc/XMPlus/" + id, units: "/etc/systemd/system", binDir: "/usr/local/bin", executable: exe, ctl: systemctl, client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func validToken(v string) bool { _, err := hex.DecodeString(v); return len(v) == 64 && err == nil }

func (s *setup) post(action string, payload map[string]string) (ticket, error) {
	var reply ticket
	ref := payload["api"]
	if api.Reference(ref) {
		delete(payload, "api")
	}
	buf, err := json.Marshal(payload)
	if err != nil {
		return reply, err
	}
	req, err := http.NewRequest("POST", fmt.Sprintf("%s/api/install/%d/%s", s.base, s.id, action), bytes.NewReader(buf))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-XM-Install", s.token)
	if api.Reference(ref) {
		panel, e := readPanel(filepath.Dir(s.dir))
		if e != nil || panel.Origin != s.base {
			return reply, badHostConfig
		}
		req.Header.Set("X-XM-Panel-Key", panel.Key)
		req.Header.Set("X-XM-Registration", ref)
	}
	res, err := s.client.Do(req)
	if err != nil {
		return reply, fmt.Errorf("panel %s request failed: %w", action, err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(&reply) != nil || reply.Node != s.id {
		return reply, fmt.Errorf("panel rejected %s (HTTP %d), check URL, API and token", action, res.StatusCode)
	}
	return reply, nil
}

func checkPorts(t ticket) (string, error) {
	if net.ParseIP(t.IP) == nil {
		return "invalid_address", errors.New("invalid listening IP")
	}
	parts := strings.Split(t.Port, "-")
	start, e1 := strconv.Atoi(parts[0])
	end, e2 := strconv.Atoi(parts[len(parts)-1])
	if e1 != nil || e2 != nil || len(parts) > 2 || start < 1 || end < start || end > 65535 {
		return "invalid_port", errors.New("invalid listening port range")
	}
	for port := start; port <= end; port++ {
		addr := net.JoinHostPort(t.IP, strconv.Itoa(port))
		for _, network := range strings.Split(t.Network, ",") {
			var ln io.Closer
			var err error
			switch network {
			case "tcp":
				ln, err = net.Listen(network, addr)
			case "udp":
				ln, err = net.ListenPacket(network, addr)
			default:
				return "network", errors.New("unsupported network")
			}
			if err != nil {
				reason := "bind_failed"
				if errors.Is(err, syscall.EADDRINUSE) {
					reason = "port_busy"
				}
				return fmt.Sprintf("%s:%s:%d", reason, network, port), err
			}
			ln.Close()
		}
	}
	return "", nil
}

func exclusive(path string, mode os.FileMode, source io.Reader) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, source)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		os.Remove(path)
		return errors.Join(err, closeErr)
	}
	return nil
}

func (s *setup) install() (err error) {
	t, err := s.post("claim", map[string]string{"keyVersion": "1"})
	if err != nil {
		return err
	}
	if !validToken(t.Session) {
		return errors.New("invalid install session")
	}
	s.token = t.Session
	service := fmt.Sprintf("XMPlus-%d.service", s.id)
	unit := filepath.Join(s.units, service)
	reason := "setup_failed"
	defer func() {
		if err != nil {
			if _, e := s.post("fail", map[string]string{"reason": reason}); e != nil {
				fmt.Fprintln(os.Stderr, "Could not report installation error to the panel")
			}
		}
	}()
	shared := s.shared || os.Getenv("XMPLUS_SHARED") == "1"
	if _, e := os.Lstat(unit); !os.IsNotExist(e) || s.ctl("cat", service) == nil {
		reason = "already_exists"
		return errors.New("service already exists, no changes made")
	}
	if why, e := checkPorts(t); e != nil {
		reason = why
		return e
	}
	if t.CertMode == "dns" {
		reason = "dns_credentials"
		return errors.New("DNS credentials require manual configuration")
	}
	if e := os.MkdirAll(filepath.Dir(s.dir), 0755); e != nil {
		return e
	}
	if e := os.Mkdir(s.dir, 0700); e != nil {
		if os.IsExist(e) {
			reason = "already_exists"
		}
		return e
	}
	// Only remove files created by this invocation. Never overwrite another installation.
	defer func() {
		if err != nil {
			for _, n := range []string{"config.yml", "rulelist", "geoip.dat", "geosite.dat", ".geo-version", ""} {
				os.Remove(filepath.Join(s.dir, n))
			}
			if shared && regular(filepath.Join(filepath.Dir(s.dir), "config.yml")) {
				if e := syncHost(filepath.Dir(s.dir)); e != nil {
					fmt.Fprintln(os.Stderr, "Run xmplus config-sync to refresh the host YAML.")
				}
			}
		}
	}()
	rulePath := ""
	if shared {
		if e := seedGeo(s.dir); e != nil {
			return e
		}
		if regular(nodeHome + "/rulelist") {
			rulePath = filepath.Join(s.dir, "rulelist")
			data, e := os.ReadFile(nodeHome + "/rulelist")
			if e != nil {
				return e
			}
			if e = exclusive(rulePath, 0600, bytes.NewReader(data)); e != nil {
				return e
			}
		}
	}
	binary := filepath.Join(s.binDir, fmt.Sprintf("XMPlus-%d", s.id))
	if !shared {
		src, e := os.Open(s.executable)
		if e != nil {
			return e
		}
		defer src.Close()

		if e = os.MkdirAll(s.binDir, 0755); e != nil {
			return e
		}
		if e = exclusive(binary, 0755, src); e != nil {
			return e
		}
		defer func() {
			if err != nil {
				os.Remove(binary)
			}
		}()
	}
	secret, public, e := t.installKeys()
	if e != nil {
		reason = "key_mismatch"
		return e
	}
	var keys [64]byte
	size := 64
	if shared {
		size = 32
	}
	if _, e = rand.Read(keys[:size]); e != nil {
		return e
	}
	keyField, apiKey := "RegistrationID", "ref_"+hex.EncodeToString(keys[:32])
	route := ""
	if !shared {
		keyField, apiKey = "ApiKey", "xm3_"+hex.EncodeToString(keys[:32])
		route = hex.EncodeToString(keys[32:])
	}
	cert := map[string]string{"Email": t.Email, "CertFile": fmt.Sprintf("/etc/XMPlus/certs/%d.crt", s.id), "KeyFile": fmt.Sprintf("/etc/XMPlus/certs/%d.key", s.id)}
	if t.CertMode == "file" {
		for _, file := range []string{cert["CertFile"], cert["KeyFile"]} {
			if _, e = os.Stat(file); e != nil {
				reason = "cert_missing"
				return e
			}
		}
	}
	// The supervisor and panel recovery tools require a private JSON registration.
	// Shared workers load their editable settings from the host YAML.
	control := map[string]any{"VLESSDecryption": secret, "EnableFallback": false, "CertConfig": cert, "IPLimit": map[string]bool{"Enable": false}}
	if !shared {
		control["RoutingToken"] = route
	}
	config := map[string]any{"Log": map[string]string{"Level": "warning"}, "Nodes": []any{map[string]any{
		"ApiConfig":        map[string]any{"ApiHost": s.base, keyField: apiKey, "NodeID": s.id, "Timeout": 30, "RuleListPath": rulePath},
		"ControllerConfig": control,
	}}}
	content, e := json.MarshalIndent(config, "", "  ")
	if e != nil {
		return e
	}
	cfg := filepath.Join(s.dir, "config.yml")
	if e = exclusive(cfg, 0600, bytes.NewReader(content)); e != nil {
		return e
	}
	if !shared {
		unitText := fmt.Sprintf(`[Unit]
Description=XMPlus node %d
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
WorkingDirectory=%s
ExecStart=%s --config %s
TimeoutStartSec=180
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`, s.id, s.dir, binary, cfg)
		if e = exclusive(unit, 0644, strings.NewReader(unitText)); e != nil {
			return e
		}

		defer func() {
			if err != nil {
				if reason == "start_failed" {
					s.ctl("disable", "--now", service)
				}
				os.Remove(unit)
				s.ctl("daemon-reload")
			}
		}()
		if e = s.ctl("daemon-reload"); e != nil {
			return e
		}
	}
	reason = "activation_failed"
	if _, e = s.post("apply", map[string]string{"api": apiKey, "routing": route, "public": public}); e != nil {
		return e
	}
	reason = "start_failed"
	if shared {
		if e = worker("start", s.id); e != nil {
			worker("stop", s.id)
			return errors.New("shared worker failed to start")
		}
		service = "XMPlus.service"
	} else {

		reason = "start_failed"
		if e = s.ctl("enable", "--now", service); e != nil {
			return fmt.Errorf("start failed, see journalctl -u %s: %w", service, e)
		}
		if e = s.ctl("is-active", "--quiet", service); e != nil {
			return errors.New("service not active")
		}
	}
	fmt.Printf("%s ready\n", service)
	if _, e = s.post("done", map[string]string{}); e != nil {
		fmt.Fprintln(os.Stderr, "Service active, but panel confirmation failed. Check service before retrying.")
	}
	return nil
}

// A managed install may only reuse a validated panel pair. In particular a
// rebuilt VPS must never rotate a subscriber key just because its disk is empty.
func (t ticket) installKeys() (string, string, error) {
	invalid := errors.New("missing or inconsistent managed VLESS keys; import the original pair before reinstalling")
	if !t.Encrypt {
		if (t.Public != "" && t.Public != "none") || (t.Decryption != "" && t.Decryption != "none") {
			return "", "", invalid
		}
		return "none", "none", nil
	}
	const prefix = "mlkem768x25519plus.native.600s."
	if !strings.HasPrefix(t.Decryption, prefix) || len(t.Decryption) != len(prefix)+43 {
		return "", "", invalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(t.Decryption[len(prefix):])
	if err != nil {
		return "", "", invalid
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil || t.Public != "mlkem768x25519plus.native.0rtt."+base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()) {
		return "", "", invalid
	}
	return t.Decryption, t.Public, nil
}
