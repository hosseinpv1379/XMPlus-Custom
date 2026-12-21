package api

import (
	"encoding/json"
	"regexp"
	"strings"
)

const (
	SubscriptionNotModified = "subscriptions not modified"
	NodeNotModified         = "node not modified"
	RuleNotModified         = "rules not modified"
)

// Config API config
type Config struct {
	ManagementToken string `mapstructure:"ManagementToken" json:"-" yaml:"-"`
	APIHost         string `mapstructure:"ApiHost"`
	NodeID          int    `mapstructure:"NodeID"`
	Key             string `mapstructure:"ApiKey"`
	Timeout         int    `mapstructure:"Timeout"`
	RuleListPath    string `mapstructure:"RuleListPath"`
}

func HTTPHeader(path, host string) json.RawMessage {
	request := map[string]any{"path": strings.Split(path, ",")}
	if host != "" {
		request["headers"] = map[string][]string{"Host": strings.Split(host, ",")}
	}
	header, _ := json.Marshal(map[string]any{"type": "http", "request": request})
	return header
}

type SingQUIC struct {
	Idle       int  `json:"idleTimeout"`
	Keep       int  `json:"keepAlive"`
	Stream     int  `json:"streamWindow"`
	Connection int  `json:"connectionWindow"`
	Streams    int  `json:"maxStreams"`
	Packet     int  `json:"initialPacketSize"`
	NoPMTU     bool `json:"disablePathMTUDiscovery"`
}

type SingOptions struct {
	Ports       string   `json:"hopPorts"`
	Interval    int      `json:"hopInterval"`
	MaxInterval int      `json:"hopIntervalMax"`
	BBR         string   `json:"bbrProfile"`
	Ignore      bool     `json:"ignoreClientBandwidth"`
	Proxy       string   `json:"masqueradeProxy"`
	Rewrite     bool     `json:"rewriteHost"`
	QUIC        SingQUIC `json:"quic"`
	Protocol    string   `json:"protocol"`
	Up          int      `json:"upMbps"`
	Down        int      `json:"downMbps"`
	Obfs        string   `json:"obfs"`
	Masquerade  string   `json:"masquerade"`
}

type SmartPort struct {
	Sing       SingOptions `json:"singBox,omitempty"`
	Security   string      `json:"security,omitempty"`
	Host       string      `json:"host,omitempty"`
	SNI        string      `json:"sni,omitempty"`
	Dest       string      `json:"dest,omitempty"`
	PrivateKey string      `json:"privateKey,omitempty"`
	ShortID    string      `json:"shortId,omitempty"`
	Kind       string      `json:"kind"`
	Port       int         `json:"port"`
	Path       string      `json:"path,omitempty"`
}

type NodeInfo struct {
	Sing                 SingOptions
	SmartListener        bool
	SmartPorts           []SmartPort
	NodeType             string
	NodeID               int
	Port                 string
	SpeedLimit           uint64
	Transport            string
	Host                 string
	Path                 string
	TLSType              string
	CypherMethod         string
	Sniffing             bool
	RejectUnknownSNI     bool
	Fingerprint          string
	CurvePreferences     string
	Address              string
	ListenIP             string
	ProxyProtocol        bool
	CertMode             string
	CertDomain           string
	ServerKey            string
	ServiceName          string
	Authority            string
	Header               json.RawMessage
	SendIP               string
	Flow                 string
	Seed                 string
	Congestion           bool
	Dest                 string
	Show                 bool
	ServerNames          []string
	PrivateKey           string
	ShortIds             []string
	MinClientVer         string
	MaxClientVer         string
	MaxTimeDiff          uint64
	Xver                 uint64
	Relay                bool
	RelayNodeID          int
	XHTTP                json.RawMessage
	Encryption           string
	NoSSEHeader          bool
	Mode                 string
	NoGRPCHeader         bool
	HeartbeatPeriod      uint32
	DialerProxy          string
	TCPKeepAliveInterval int32
	TCPKeepAliveIdle     int32
	TCPUserTimeout       int32
	TCPMaxSeg            int32
	TcpMptcp             bool
	TCPWindowClamp       int32
	DomainStrategy       string
	SocketStatus         bool
}

type RelayNodeInfo struct {
	NodeType        string
	NodeID          int
	Port            uint32
	Transport       string
	Host            string
	Path            string
	TLSType         string
	CypherMethod    string
	Address         string
	ListenIP        string
	ProxyProtocol   bool
	SendIP          string
	ServerKey       string
	ServiceName     string
	Authority       string
	Header          json.RawMessage
	Flow            string
	Seed            string
	Alpn            string
	Congestion      bool
	Fingerprint     string
	PublicKey       string
	ShortId         string
	SpiderX         string
	Show            bool
	ServerName      string
	XHTTP           json.RawMessage
	Encryption      string
	NoSSEHeader     bool
	Mode            string
	NoGRPCHeader    bool
	HeartbeatPeriod uint32
}

type SubscriptionInfo struct {
	UID         int
	Email       string
	Passwd      string
	SpeedLimit  uint64
	DeviceLimit int
	UUID        string
}

type OnlineIP struct {
	UID int
	IP  string
}

type SubscriptionTraffic struct {
	UID      int
	Email    string
	Upload   int64
	Download int64
}

type ClientInfo struct {
	APIHost string
	NodeID  int
	Key     string
}

type DetectRule struct {
	ID      int
	Pattern *regexp.Regexp
}

type DetectResult struct {
	UID    int
	RuleID int
}
