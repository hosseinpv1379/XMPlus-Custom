package controller

import (
	"fmt"
	"log"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/XMPlusDev/XMPlus/app/xdispatcher"
	"github.com/XMPlusDev/XMPlus/utility/mylego"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	C "github.com/sagernet/sing/common"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
)

type Controller struct {
	snapshotMu       sync.RWMutex
	retryOnline      []api.OnlineIP
	sing             singListeners
	smart            map[api.SmartPort]string
	panel            routingSync
	server           *core.Instance
	config           *Config
	clientInfo       api.ClientInfo
	apiClient        api.API
	nodeInfo         *api.NodeInfo
	Tag              string
	subscriptionList *[]api.SubscriptionInfo
	tasks            []periodicTask
	ibm              inbound.Manager
	obm              outbound.Manager
	stm              stats.Manager
	dispatcher       *xdispatcher.DefaultDispatcher
	startAt          time.Time
	routerule        *router.Router
	RelayTag         string
	Relay            bool
	relaynodeInfo    *api.RelayNodeInfo
}

type periodicTask struct {
	tag string
	*task.Periodic
}

// New return a Controller service with default parameters.
func New(server *core.Instance, api api.API, config *Config) *Controller {
	controller := &Controller{
		server:     server,
		config:     config,
		apiClient:  api,
		ibm:        server.GetFeature(inbound.ManagerType()).(inbound.Manager),
		obm:        server.GetFeature(outbound.ManagerType()).(outbound.Manager),
		stm:        server.GetFeature(stats.ManagerType()).(stats.Manager),
		dispatcher: server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher),
		routerule:  server.GetFeature(routing.RouterType()).(*router.Router),
		startAt:    time.Now(),
	}

	return controller
}

// Start implement the Start() function of the service interface
func (c *Controller) Start() error {
	c.clientInfo = c.apiClient.Describe()
	if c.config.CertConfig == nil {
		base := fmt.Sprintf("/etc/XMPlus/certs/%d", c.clientInfo.NodeID)
		c.config.CertConfig = &mylego.CertConfig{CertFile: base + ".crt", KeyFile: base + ".key"}
	}

	// First fetch Node Info
	newNodeInfo, err := c.apiClient.GetNodeInfo()
	if err != nil {
		return err
	}
	c.nodeInfo = newNodeInfo
	c.recordCertPath()
	c.recoverKey()
	c.Tag = c.buildNodeTag()

	// Update Subscription
	subscriptionInfo, err := c.apiClient.GetSubscriptionList()
	if err != nil {
		return err
	}

	// sync controller subscriptionList
	c.subscriptionList = subscriptionInfo

	c.Relay = false
	// Add new Relay	tag
	if c.nodeInfo.Relay {
		newRelayNodeInfo, err := c.apiClient.GetRelayNodeInfo()
		if err != nil {
			log.Panic(err)
			return nil
		}
		c.relaynodeInfo = newRelayNodeInfo
		c.RelayTag = c.buildRNodeTag()

		err = c.addNewRelayTag(newRelayNodeInfo, subscriptionInfo)
		if err != nil {
			log.Panic(err)
			return err
		}
		c.Relay = true
	}

	// Add new tag
	err = c.addNewTag(newNodeInfo)
	if err != nil {
		log.Panic(err)
		return err
	}

	if c.config.RoutingToken != "" || api.Shared(c.clientInfo.Key) || (!api.Managed(c.clientInfo.Key) && strings.HasPrefix(c.clientInfo.APIHost, "https://")) {
		c.startRouting()
	}
	err = c.addNewSubscription(subscriptionInfo, newNodeInfo)
	if err != nil {
		c.stopRouting()
		return err
	}

	c.syncKey(c.keyPath())
	// Add Limiter
	if err := c.AddInboundLimiter(c.Tag, newNodeInfo.SpeedLimit, subscriptionInfo, c.config.IPLimit); err != nil {
		log.Print(err)
	}

	// Add Rule Manager

	if ruleList, err := c.apiClient.GetNodeRule(); err != nil {
		log.Printf("Get rule list filed: %s", err)
	} else if len(*ruleList) > 0 {
		if err := c.UpdateRule(c.Tag, *ruleList); err != nil {
			log.Print(err)
		}
	}

	c.syncSmart(nil, nil)
	if err := c.syncSing(false); err != nil {
		if isSing(c.nodeInfo.NodeType) {
			c.stopSing()
			c.stopSmart()
			c.stopRouting()
			return err
		}
		log.Print(err)
	}
	// Add periodic tasks
	c.tasks = append(c.tasks,
		periodicTask{
			tag: "server",
			Periodic: &task.Periodic{
				Interval: time.Duration(60) * time.Second,
				Execute:  c.nodeInfoMonitor,
			}},
		periodicTask{
			tag: "subscriptions",
			Periodic: &task.Periodic{
				Interval: time.Duration(60) * time.Second,
				Execute:  c.userInfoMonitor,
			}},
	)

	// Check cert service in need
	if c.nodeInfo.TLSType == "tls" && c.nodeInfo.CertMode != "none" {
		c.tasks = append(c.tasks, periodicTask{
			tag: "cert renew",
			Periodic: &task.Periodic{
				Interval: time.Duration(60) * time.Second * 60,
				Execute:  c.certMonitor,
			}})
	}

	// Start periodic tasks
	for i := range c.tasks {
		log.Printf("%s Task Scheduler for %s started", c.logPrefix(), c.tasks[i].tag)
		go c.tasks[i].Start()
	}

	return nil
}

// Close implement the Close() function of the service interface
func (c *Controller) Close() error {
	c.sing.Lock()
	c.sing.closed = true
	c.sing.Unlock()
	defer c.stopSing()
	c.stopRouting()
	for i := range c.tasks {
		if c.tasks[i].Periodic != nil {
			if err := c.tasks[i].Periodic.Close(); err != nil {
				log.Panicf("%s Task Scheduler for  %s failed to close: %s", c.logPrefix(), c.tasks[i].tag, err)
			}
		}
	}

	return nil
}

func (c *Controller) nodeInfoMonitor() (err error) {
	// delay to start
	if time.Since(c.startAt) < time.Duration(60)*time.Second {
		return nil
	}

	c.pollUpgrade()
	if c.syncKey(c.keyPath()) {
		return nil
	}
	// First fetch Node Info
	var nodeInfoChanged = true
	newNodeInfo, err := c.apiClient.GetNodeInfo()
	if err != nil {
		if err.Error() == api.NodeNotModified {
			nodeInfoChanged = false
			newNodeInfo = c.nodeInfo
		} else {
			log.Print(err)
			return nil
		}
	}

	// Updating package ports alone must not restart the primary listener.
	if nodeInfoChanged && (len(c.nodeInfo.SmartPorts) > 0 || len(newNodeInfo.SmartPorts) > 0) {
		previous := *c.nodeInfo
		previous.SmartPorts = newNodeInfo.SmartPorts
		if reflect.DeepEqual(&previous, newNodeInfo) {
			c.nodeInfo.SmartPorts = newNodeInfo.SmartPorts
			nodeInfoChanged = false
		}
	}
	// Validate new VLESS keys and XHTTP settings before tearing down a working tag.
	if nodeInfoChanged && !reflect.DeepEqual(c.nodeInfo, newNodeInfo) {
		if err := validateUpdate(c.config, newNodeInfo); err != nil {
			log.Print(err)
			return nil
		}
	}
	// Update Subscription
	var subscriptionChanged = true
	newSubscriptionInfo, err := c.apiClient.GetSubscriptionList()
	if err != nil {
		if err.Error() == api.SubscriptionNotModified {
			subscriptionChanged = false
			newSubscriptionInfo = c.subscriptionList
		} else {
			log.Print(err)
			return nil
		}
	}

	var updateRelay = false

	if subscriptionChanged || nodeInfoChanged {
		updateRelay = true
	}

	if c.Relay && updateRelay {
		err := c.RemoveRule(c.RelayTag, c.subscriptionList)
		if err != nil {
			log.Print(err)
		}
	}

	// If nodeInfo changed
	if nodeInfoChanged {
		if !reflect.DeepEqual(c.nodeInfo, newNodeInfo) {
			// Remove old tag
			c.stopSmart()
			c.stopSing()
			oldTag := c.Tag
			err := c.removeOldTag(oldTag)
			if err != nil {
				log.Print(err)
				return nil
			}
			if c.nodeInfo.NodeType == "Shadowsocks-Plugin" {
				err = c.removeOldTag(fmt.Sprintf("dokodemo-door_%s+1", c.Tag))
			}
			if err != nil {
				log.Print(err)
				return nil
			}

			// Add new tag
			c.snapshotMu.Lock()
			c.nodeInfo = newNodeInfo
			c.recordCertPath()
			c.Tag = c.buildNodeTag()
			c.snapshotMu.Unlock()
			c.moveRouting(c.Tag)
			err = c.addNewTag(newNodeInfo)
			if err != nil {
				log.Print(err)
				return nil
			}
			nodeInfoChanged = true
			// Remove Old limiter
			if err = c.DeleteInboundLimiter(oldTag); err != nil {
				log.Print(err)
				return nil
			}
		} else {
			nodeInfoChanged = false
		}
	}

	// Remove relay tag
	if c.Relay && updateRelay {
		err := c.removeRelayTag(c.RelayTag, c.subscriptionList)
		if err != nil {
			return err
		}
		c.Relay = false
	}

	// Update new Relay tag
	if c.nodeInfo.Relay && updateRelay {
		newRelayNodeInfo, err := c.apiClient.GetRelayNodeInfo()
		if err != nil {
			log.Panic(err)
			return nil
		}
		c.relaynodeInfo = newRelayNodeInfo
		c.RelayTag = c.buildRNodeTag()

		err = c.addNewRelayTag(newRelayNodeInfo, newSubscriptionInfo)
		if err != nil {
			log.Panic(err)
			return err
		}
		c.Relay = true
	}

	// Check Rule

	if ruleList, err := c.apiClient.GetNodeRule(); err != nil {
		if err.Error() != api.RuleNotModified {
			log.Printf("Get rule list filed: %s", err)
		}
	} else if len(*ruleList) > 0 {
		if err := c.UpdateRule(c.Tag, *ruleList); err != nil {
			log.Print(err)
		}
	}

	var deleted, added []api.SubscriptionInfo
	if nodeInfoChanged {
		err = c.addNewSubscription(newSubscriptionInfo, newNodeInfo)
		if err != nil {
			log.Print(err)
			return nil
		}

		// Add Limiter
		if err := c.AddInboundLimiter(c.Tag, newNodeInfo.SpeedLimit, newSubscriptionInfo, c.config.IPLimit); err != nil {
			log.Print(err)
			return nil
		}
	} else {
		if subscriptionChanged {
			deleted, added = compareSubscriptionList(c.subscriptionList, newSubscriptionInfo)
			if len(deleted) > 0 {
				deletedEmail := make([]string, len(deleted))
				for i, u := range deleted {
					deletedEmail[i] = fmt.Sprintf("%s|%s|%d", c.Tag, u.Email, u.UID)
				}
				if !isSing(c.nodeInfo.NodeType) {
					err := c.removeInboundSubscriptions(deletedEmail, c.Tag)
					if err != nil {
						log.Print(err)
					}
				}
			}
			if len(added) > 0 {
				err = c.addNewSubscription(&added, c.nodeInfo)
				if err != nil {
					log.Print(err)
				}
				// Update Limiter
				if err := c.UpdateInboundLimiter(c.Tag, &added); err != nil {
					log.Print(err)
				}
			}
		}
	}
	c.snapshotMu.Lock()
	c.subscriptionList = newSubscriptionInfo
	c.snapshotMu.Unlock()
	c.syncSmart(deleted, added)
	if err := c.syncSing(len(deleted)+len(added) > 0); err != nil {
		log.Print(err)
	}
	return nil
}

func (c *Controller) removeRelayTag(tag string, subscriptionInfo *[]api.SubscriptionInfo) (err error) {
	for _, subscription := range *subscriptionInfo {
		err = c.removeOutbound(fmt.Sprintf("%s_%d", tag, subscription.UID))
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) RemoveRule(tag string, subscriptionInfo *[]api.SubscriptionInfo) (err error) {
	for _, subscription := range *subscriptionInfo {
		err = c.RemoveRouterRule(fmt.Sprintf("%s_%d", tag, subscription.UID))
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) addNewRelayTag(newRelayNodeInfo *api.RelayNodeInfo, subscriptionInfo *[]api.SubscriptionInfo) (err error) {
	if newRelayNodeInfo.NodeType != "Shadowsocks-Plugin" {
		for _, subscription := range *subscriptionInfo {
			var Key string
			if C.Contains(shadowaead_2022.List, strings.ToLower(newRelayNodeInfo.CypherMethod)) {
				userKey, err := c.checkShadowsocksPassword(subscription.Passwd, newRelayNodeInfo.CypherMethod)
				if err != nil {
					newError(fmt.Errorf("[UID: %d] %s", subscription.UID, err))
					continue
				}
				Key = fmt.Sprintf("%s:%s", newRelayNodeInfo.ServerKey, userKey)
			} else {
				Key = subscription.Passwd
			}

			RelayTagConfig, err := OutboundRelayBuilder(newRelayNodeInfo, c.RelayTag, &subscription, Key)
			if err != nil {
				return err
			}

			err = c.addOutbound(RelayTagConfig)
			if err != nil {
				return err
			}

			RouterConfig, err := RouterBuilder(c.Tag, c.RelayTag, &subscription)
			if err != nil {
				return err
			}

			err = c.AddRouterRule(RouterConfig, true)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Controller) removeOldTag(oldTag string) (err error) {
	if isSing(c.nodeInfo.NodeType) {
		return c.removeOutbound(oldTag)
	}
	err = c.removeInbound(oldTag)
	if err != nil {
		return err
	}
	err = c.removeOutbound(oldTag)
	if err != nil {
		return err
	}
	return nil
}

func (c *Controller) addNewTag(newNodeInfo *api.NodeInfo) (err error) {
	if newNodeInfo.NodeType != "Shadowsocks-Plugin" {
		if !isSing(newNodeInfo.NodeType) {
			inboundConfig, err := InboundBuilder(c.config, newNodeInfo, c.Tag)
			if err != nil {
				return err
			}
			err = c.addInbound(inboundConfig)
			if err != nil {
				return err
			}
		}
		outBoundConfig, err := OutboundBuilder(c.config, newNodeInfo, c.Tag)
		if err != nil {
			return err
		}
		err = c.addOutbound(outBoundConfig)
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) addNewSubscription(subscriptionInfo *[]api.SubscriptionInfo, nodeInfo *api.NodeInfo) (err error) {
	subscriptions := make([]*protocol.User, 0)
	switch nodeInfo.NodeType {
	case "hysteria", "hysteria2":
		return nil
	case "Vless":
		subscriptions = c.buildVlessUser(subscriptionInfo, nodeInfo.Flow)
	case "Vmess":
		subscriptions = c.buildVmessUser(subscriptionInfo)
	case "Trojan":
		subscriptions = c.buildTrojanUser(subscriptionInfo)
	case "Shadowsocks":
		subscriptions = c.buildSSUser(subscriptionInfo, nodeInfo.CypherMethod)
	default:
		return fmt.Errorf("unsupported node type: %s", nodeInfo.NodeType)
	}

	err = c.addInboundSubscriptions(subscriptions, c.Tag)
	if err != nil {
		return err
	}

	return nil
}

func compareSubscriptionList(old, new *[]api.SubscriptionInfo) (deleted, added []api.SubscriptionInfo) {
	mSrc := make(map[api.SubscriptionInfo]byte)
	mAll := make(map[api.SubscriptionInfo]byte)

	var set []api.SubscriptionInfo

	for _, v := range *old {
		mSrc[v] = 0
		mAll[v] = 0
	}

	for _, v := range *new {
		l := len(mAll)
		mAll[v] = 1
		if l != len(mAll) {
			l = len(mAll)
		} else {
			set = append(set, v)
		}
	}

	for _, v := range set {
		delete(mAll, v)
	}

	for v := range mAll {
		_, exist := mSrc[v]
		if exist {
			deleted = append(deleted, v)
		} else {
			added = append(added, v)
		}
	}

	return deleted, added
}

func (c *Controller) userInfoMonitor() (err error) {
	// The node and usage timers can overlap. Keep one consistent set of keys
	// for this report without blocking node refresh during the HTTP request.
	c.snapshotMu.RLock()
	tag, users, prefix := c.Tag, c.subscriptionList, c.logPrefix()
	c.snapshotMu.RUnlock()
	var traffic []api.SubscriptionTraffic
	type sample struct {
		counter stats.Counter
		bytes   int64
	}
	var samples []sample
	for _, u := range *users {
		up, down, uc, dc := c.getTraffic(userTag(tag, &u))
		if up == 0 && down == 0 {
			continue
		}
		traffic = append(traffic, api.SubscriptionTraffic{UID: u.UID, Email: u.Email, Upload: up, Download: down})
		if uc != nil {
			samples = append(samples, sample{uc, up})
		}
		if dc != nil {
			samples = append(samples, sample{dc, down})
		}
	}
	if len(traffic) > 0 {
		if err := c.apiClient.ReportSubscriptionTraffic(&traffic); err != nil {
			log.Print(err)
		} else {
			// New bytes may have arrived while waiting for the panel.
			for _, s := range samples {
				s.counter.Add(-s.bytes)
			}
		}
	}

	if current, err := c.GetOnlineDevice(tag); err != nil {
		log.Print(err)
	} else if len(*current)+len(c.retryOnline) > 0 {
		// Retry missed short connections once, without double-counting active IPs.
		seen := make(map[api.OnlineIP]bool)
		devices := make([]api.OnlineIP, 0, len(*current)+len(c.retryOnline))
		for _, list := range [][]api.OnlineIP{*current, c.retryOnline} {
			for _, d := range list {
				if !seen[d] {
					seen[d] = true
					devices = append(devices, d)
				}
			}
		}
		if err := c.apiClient.ReportNodeOnlineIPs(&devices); err != nil {
			c.retryOnline = *current
			log.Print(err)
		} else {
			c.retryOnline = nil
			log.Printf("%s Report %d online IPs", prefix, len(devices))
		}
	}

	// Report Illegal user
	if detectResult, err := c.GetDetectResult(tag); err != nil {
		log.Print(err)
	} else if len(*detectResult) > 0 {
		log.Printf("%s blocked %d access by detection rules", prefix, len(*detectResult))
	}

	return nil
}

func (c *Controller) buildNodeTag() string {
	return fmt.Sprintf("%s_%s_%d", c.nodeInfo.NodeType, c.nodeInfo.Port, c.nodeInfo.NodeID)
}

func (c *Controller) buildRNodeTag() string {
	return fmt.Sprintf("Relay_%d_%s_%d_%d", c.nodeInfo.NodeID, c.relaynodeInfo.NodeType, c.relaynodeInfo.Port, c.relaynodeInfo.NodeID)
}

func (c *Controller) logPrefix() string {
	transportProtocol := conf.TransportProtocol(c.nodeInfo.Transport)
	networkType, err := transportProtocol.Build()
	if err != nil {
		return fmt.Sprintf("[%s] %s(NodeID=%d)", c.clientInfo.APIHost, c.nodeInfo.NodeType, c.nodeInfo.NodeID)
	}

	return fmt.Sprintf("[%s] %s(NodeID=%d) [Transport=%s]", c.clientInfo.APIHost, c.nodeInfo.NodeType, c.nodeInfo.NodeID, networkType)
}

// Check Cert
func (c *Controller) certMonitor() error {
	switch c.nodeInfo.CertMode {
	case "dns", "http":
		lego, err := mylego.New(c.config.CertConfig)
		if err != nil {
			log.Print(err)
		}
		_, _, _, err = lego.RenewCert(c.nodeInfo.CertMode, c.nodeInfo.CertDomain)
		if err != nil {
			log.Print(err)
		}
	}

	return nil
}
