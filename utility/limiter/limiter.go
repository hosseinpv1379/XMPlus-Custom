// Package limiter is to control the links that go into the dispatcher
package limiter

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/XMPlusDev/XMPlus/api"
	"github.com/eko/gocache/lib/v4/cache"
	"github.com/eko/gocache/lib/v4/marshaler"
	"github.com/eko/gocache/lib/v4/store"
	goCacheStore "github.com/eko/gocache/store/go_cache/v4"
	redisStore "github.com/eko/gocache/store/redis/v4"
	goCache "github.com/patrickmn/go-cache"
	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"
)

type SubscriptionInfo struct {
	UID         int
	SpeedLimit  uint64
	DeviceLimit int
}

type device struct {
	uid         int
	connections int
	seen        bool
}

type InboundInfo struct {
	Tag              string
	NodeSpeedLimit   uint64
	SubscriptionInfo *sync.Map // Key: Email value: SubscriptionInfo
	BucketHub        *sync.Map // key: Email, value: *rate.Limiter
	onlineMu         sync.Mutex
	online           map[string]map[string]*device
	GlobalIPLimit    struct {
		config         *IPLimit
		globalOnlineIP *marshaler.Marshaler
	}
}

type Limiter struct {
	InboundInfo *sync.Map // Key: Tag, Value: *InboundInfo
}

func New() *Limiter {
	return &Limiter{
		InboundInfo: new(sync.Map),
	}
}

func (l *Limiter) AddInboundLimiter(tag string, nodeSpeedLimit uint64, serviceList *[]api.SubscriptionInfo, globalLimit *IPLimit) error {
	inboundInfo := &InboundInfo{
		Tag:            tag,
		NodeSpeedLimit: nodeSpeedLimit,
		BucketHub:      new(sync.Map),
		online:         make(map[string]map[string]*device),
	}

	if globalLimit != nil && globalLimit.Enable {
		inboundInfo.GlobalIPLimit.config = globalLimit

		// init local store
		gs := goCacheStore.NewGoCache(goCache.New(time.Duration(globalLimit.Expiry)*time.Second, 1*time.Minute))

		// init redis store
		rs := redisStore.NewRedis(redis.NewClient(
			&redis.Options{
				Network:  globalLimit.RedisNetwork,
				Addr:     globalLimit.RedisAddr,
				Username: globalLimit.RedisUsername,
				Password: globalLimit.RedisPassword,
				DB:       globalLimit.RedisDB,
			}),
			store.WithExpiration(time.Duration(globalLimit.Expiry)*time.Second))

		// init chained cache. First use local go-cache, if go-cache is nil, then use redis cache
		cacheManager := cache.NewChain[any](
			cache.New[any](gs), // go-cache is priority
			cache.New[any](rs),
		)
		inboundInfo.GlobalIPLimit.globalOnlineIP = marshaler.New(cacheManager)
	}

	serviceMap := new(sync.Map)
	for _, u := range *serviceList {
		serviceMap.Store(fmt.Sprintf("%s|%s|%d", tag, u.Email, u.UID), SubscriptionInfo{
			UID:         u.UID,
			SpeedLimit:  u.SpeedLimit,
			DeviceLimit: u.DeviceLimit,
		})
	}
	inboundInfo.SubscriptionInfo = serviceMap
	l.InboundInfo.Store(tag, inboundInfo) // Replace the old inbound info
	return nil
}

func (l *Limiter) UpdateInboundLimiter(tag string, updatedServiceList *[]api.SubscriptionInfo) error {
	if value, ok := l.InboundInfo.Load(tag); ok {
		inboundInfo := value.(*InboundInfo)
		// Update User info
		for _, u := range *updatedServiceList {
			inboundInfo.SubscriptionInfo.Store(fmt.Sprintf("%s|%s|%d", tag, u.Email, u.UID), SubscriptionInfo{
				UID:         u.UID,
				SpeedLimit:  u.SpeedLimit,
				DeviceLimit: u.DeviceLimit,
			})
			// Update old limiter bucket
			limit := determineRate(inboundInfo.NodeSpeedLimit, u.SpeedLimit)
			if limit > 0 {
				if bucket, ok := inboundInfo.BucketHub.Load(fmt.Sprintf("%s|%s|%d", tag, u.Email, u.UID)); ok {
					limiter := bucket.(*rate.Limiter)
					limiter.SetLimit(rate.Limit(limit))
					limiter.SetBurst(int(limit))
				}
			} else {
				inboundInfo.BucketHub.Delete(fmt.Sprintf("%s|%s|%d", tag, u.Email, u.UID))
			}
		}
	} else {
		return fmt.Errorf("no such inbound in limiter: %s", tag)
	}
	return nil
}

func (l *Limiter) DeleteInboundLimiter(tag string) error {
	l.InboundInfo.Delete(tag)
	return nil
}

// A short connection is reported once. Live connections stay in every snapshot
// until the last dispatch for this subscription and source IP returns.
func (l *Limiter) GetOnlineDevice(tag string) (*[]api.OnlineIP, error) {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		return nil, fmt.Errorf("no such inbound in limiter: %s", tag)
	}
	in := value.(*InboundInfo)
	var devices []api.OnlineIP
	in.onlineMu.Lock()
	defer in.onlineMu.Unlock()
	for email, ips := range in.online {
		for ip, d := range ips {
			devices = append(devices, api.OnlineIP{UID: d.uid, IP: ip})
			d.seen = false
			if d.connections == 0 {
				delete(ips, ip)
			}
		}
		if len(ips) == 0 {
			delete(in.online, email)
		}
	}
	in.BucketHub.Range(func(key, _ any) bool {
		if len(in.online[key.(string)]) == 0 {
			in.BucketHub.Delete(key)
		}
		return true
	})
	return &devices, nil
}

func (in *InboundInfo) open(email, ip string, u SubscriptionInfo) (func(), bool) {
	in.onlineMu.Lock()
	defer in.onlineMu.Unlock()
	ips := in.online[email]
	if ips == nil {
		ips = make(map[string]*device)
		in.online[email] = ips
	}
	d := ips[ip]
	if d == nil {
		if u.DeviceLimit > 0 && len(ips) >= u.DeviceLimit {
			return nil, false
		}
		d = &device{uid: u.UID}
		ips[ip] = d
	}
	d.connections++
	d.seen = true
	return func() {
		in.onlineMu.Lock()
		defer in.onlineMu.Unlock()
		d.connections--
		if d.connections == 0 && !d.seen {
			delete(ips, ip)
			if len(ips) == 0 {
				delete(in.online, email)
			}
		}
	}, true
}

// Acquire links the per-user limiter to the lifetime of one accepted dispatch.
func (l *Limiter) Acquire(tag, email, ip string) (*rate.Limiter, func(), bool) {
	value, ok := l.InboundInfo.Load(tag)
	if !ok {
		return nil, nil, false
	}
	in := value.(*InboundInfo)
	v, ok := in.SubscriptionInfo.Load(email)
	if !ok {
		return nil, nil, false
	}
	u := v.(SubscriptionInfo)
	if cfg := in.GlobalIPLimit.config; cfg != nil && cfg.Enable && globalLimit(in, email, u.UID, ip, u.DeviceLimit) {
		return nil, nil, true
	}
	release, ok := in.open(email, ip, u)
	if !ok {
		return nil, nil, true
	}
	limit := determineRate(in.NodeSpeedLimit, u.SpeedLimit)
	if limit == 0 {
		return nil, release, false
	}
	bucket, _ := in.BucketHub.LoadOrStore(email, rate.NewLimiter(rate.Limit(limit), int(limit)))
	return bucket.(*rate.Limiter), release, false
}

func (l *Limiter) GetUserBucket(tag, email, ip string) (*rate.Limiter, bool, bool) {
	bucket, release, reject := l.Acquire(tag, email, ip)
	if release != nil {
		release()
	}
	return bucket, bucket != nil, reject
}

// Global device limit
func globalLimit(inboundInfo *InboundInfo, email string, uid int, ip string, deviceLimit int) bool {

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(inboundInfo.GlobalIPLimit.config.Timeout)*time.Second)
	defer cancel()

	// reformat email for unique key
	uniqueKey := strings.Replace(email, inboundInfo.Tag, strconv.Itoa(deviceLimit), 1)

	v, err := inboundInfo.GlobalIPLimit.globalOnlineIP.Get(ctx, uniqueKey, new(map[string]int))
	if err != nil {
		if _, ok := err.(*store.NotFound); ok {
			// If the email is a new device
			go pushIP(inboundInfo, uniqueKey, &map[string]int{ip: uid})
		} else {
			newError("cache service").Base(err)
		}
		return false
	}

	ipMap := v.(*map[string]int)
	// Reject device reach limit directly
	if deviceLimit > 0 && len(*ipMap) > deviceLimit {
		return true
	}

	// If the ip is not in cache
	if _, ok := (*ipMap)[ip]; !ok {
		(*ipMap)[ip] = uid
		go pushIP(inboundInfo, uniqueKey, ipMap)
	}

	return false
}

// push the ip to cache
func pushIP(inboundInfo *InboundInfo, uniqueKey string, ipMap *map[string]int) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(inboundInfo.GlobalIPLimit.config.Timeout)*time.Second)
	defer cancel()

	if err := inboundInfo.GlobalIPLimit.globalOnlineIP.Set(ctx, uniqueKey, ipMap); err != nil {
		newError("cache service").Base(err)
	}
}

// determineRate returns the minimum non-zero rate
func determineRate(nodeLimit, userLimit uint64) uint64 {
	// Zero means unbounded for that side only.
	if nodeLimit == 0 || (userLimit > 0 && userLimit < nodeLimit) {
		return userLimit
	}
	return nodeLimit
}
