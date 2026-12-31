// Package redis provides a Redis 6.2+ implementation of coord.Coordinator
// supporting Standalone, Sentinel, and Cluster topologies via go-redis UniversalClient.
package redis

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastiam/coord"
	"github.com/fastabc/fastkit/syncx"
	goredis "github.com/redis/go-redis/v9"
)

// Options configures a Redis-backed Coordinator.
type Options struct {
	// Client optionally supplies a caller-managed UniversalClient (Standalone, Sentinel, or Cluster).
	// When set, Coordinator does not close Client on Close().
	Client goredis.UniversalClient
	// Universal optionally opens a dedicated UniversalClient (Cluster/Sentinel/Failover) owned by Coordinator.
	Universal *goredis.UniversalOptions
	// Redis configures a single-primary client when Client and Universal are nil.
	Redis        goredis.Options
	Prefix       string
	KeyNamespace string // defaults to "iam"
	PollInterval time.Duration
	Logger       *slog.Logger
}

type channelHub struct {
	mu     sync.Mutex
	last   int64
	subs   map[chan int64]struct{}
	cancel context.CancelFunc
}

// Coordinator implements coord.Coordinator over any goredis.UniversalClient.
type Coordinator struct {
	db       goredis.UniversalClient
	owned    bool
	prefix   string
	poll     time.Duration
	logger   *slog.Logger
	ctx      context.Context
	cancel   context.CancelFunc
	once     sync.Once
	closeErr error

	hubMu sync.Mutex
	hubs  map[coord.RevisionChannel]*channelHub
	hubWG sync.WaitGroup
}

var _ coord.Coordinator = (*Coordinator)(nil)
var prefixRE = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,80}$")

// New constructs a Coordinator backed by Redis Standalone, Sentinel, or Cluster.
// Dedicated clients disable silent retries on ambiguous writes.
func New(ctx context.Context, o Options) (*Coordinator, error) {
	if !prefixRE.MatchString(o.Prefix) || o.PollInterval < 0 {
		return nil, coord.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if o.PollInterval == 0 {
		o.PollInterval = 500 * time.Millisecond
	}
	if o.PollInterval < 10*time.Millisecond {
		return nil, coord.ErrInvalidInput
	}
	ns := o.KeyNamespace
	if ns == "" {
		ns = "iam"
	}
	if !prefixRE.MatchString(ns) {
		return nil, coord.ErrInvalidInput
	}

	var (
		db    goredis.UniversalClient
		owned bool
	)
	switch {
	case o.Client != nil:
		db = o.Client
		owned = false
	case o.Universal != nil:
		if len(o.Universal.Addrs) == 0 {
			return nil, coord.ErrInvalidInput
		}
		uo := *o.Universal
		uo.MaxRetries = -1
		uo.ContextTimeoutEnabled = true
		db = goredis.NewUniversalClient(&uo)
		owned = true
	default:
		if o.Redis.Addr == "" {
			return nil, coord.ErrInvalidInput
		}
		ro := o.Redis
		ro.MaxRetries = -1
		ro.ContextTimeoutEnabled = true
		db = goredis.NewClient(&ro)
		owned = true
	}

	if err := db.Ping(ctx).Err(); err != nil {
		if owned {
			_ = db.Close()
		}
		return nil, err
	}
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	life, cancel := context.WithCancel(context.Background())
	return &Coordinator{
		db:     db,
		owned:  owned,
		prefix: ns + ":" + o.Prefix + ":",
		poll:   o.PollInterval,
		logger: log,
		ctx:    life,
		cancel: cancel,
		hubs:   make(map[coord.RevisionChannel]*channelHub),
	}, nil
}

func (c *Coordinator) Ephemeral() coord.EphemeralStore      { return c }
func (c *Coordinator) Limiter() coord.Limiter               { return c }
func (c *Coordinator) Revisions() coord.RevisionBroadcaster { return c }

func (c *Coordinator) Close() error {
	c.once.Do(func() {
		c.cancel()
		c.hubMu.Lock()
		for ch, hub := range c.hubs {
			hub.cancel()
			hub.mu.Lock()
			for sub := range hub.subs {
				delete(hub.subs, sub)
				close(sub)
			}
			hub.mu.Unlock()
			delete(c.hubs, ch)
		}
		c.hubMu.Unlock()
		if c.owned && c.db != nil {
			c.closeErr = c.db.Close()
		}
		c.hubWG.Wait()
	})
	return c.closeErr
}

func (c *Coordinator) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.ctx.Err() != nil {
		return coord.ErrClosed
	}
	return nil
}

func valid(k string) bool {
	return len(k) > 0 && len(k) <= coord.MaxKeyBytes && !strings.ContainsRune(k, 0)
}

// Length-prefix the namespace before hashing to prevent (a, b:c) / (a:b, c) collisions.
func (c *Coordinator) key(kind, ns, k string) string {
	return fmt.Sprintf("%s%s:%x", c.prefix, kind, sha256.Sum256([]byte(strconv.Itoa(len(ns))+":"+ns+k)))
}

func (c *Coordinator) revKey(channel coord.RevisionChannel) string {
	return c.key("revision", "", string(channel))
}

func (c *Coordinator) pubsubChannel(channel coord.RevisionChannel) string {
	return c.key("revpub", "", string(channel))
}

func (c *Coordinator) Set(ctx context.Context, ns, k string, v []byte, ttl time.Duration) error {
	if !valid(ns) || !valid(k) || len(v) > coord.MaxValueBytes || ttl < time.Millisecond {
		return coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	return c.db.Set(ctx, c.key("state", ns, k), v, ttl).Err()
}

func (c *Coordinator) GetAndDelete(ctx context.Context, ns, k string) ([]byte, bool, error) {
	if !valid(ns) || !valid(k) {
		return nil, false, coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return nil, false, err
	}
	v, err := c.db.GetDel(ctx, c.key("state", ns, k)).Bytes()
	if errors.Is(err, goredis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return v, true, nil
}

const takeScriptSrc = `
local ttl = redis.call("PTTL", KEYS[1])
if ttl == -2 then
 redis.call("HSET", KEYS[1], "limit", ARGV[1], "window", ARGV[2], "used", "1")
 redis.call("PEXPIRE", KEYS[1], ARGV[3])
 return 0
end
if ttl < 0 then return redis.error_reply("invalid limiter TTL") end
local v = redis.call("HMGET", KEYS[1], "limit", "window", "used")
if v[1] ~= ARGV[1] or v[2] ~= ARGV[2] then
 redis.call("HSET", KEYS[1], "limit", ARGV[1], "window", ARGV[2], "used", "1")
 redis.call("PEXPIRE", KEYS[1], ARGV[3])
 return 0
end
if not v[3] or not string.match(v[3], "^[1-9]%d*$") then return redis.error_reply("invalid limiter counter") end
if #v[3] > #ARGV[1] or (#v[3] == #ARGV[1] and v[3] >= ARGV[1]) then return math.max(ttl, 1) end
redis.call("HINCRBY", KEYS[1], "used", 1)
return 0
`

// Single-key atomic rate limiter: resets bucket cleanly when limit or window config changes
// (matching coord.Memory semantics and remaining Redis Cluster hash-slot safe).
var takeScript = goredis.NewScript(takeScriptSrc)

func (c *Coordinator) Take(ctx context.Context, k string, limit int, window time.Duration) (bool, time.Duration, error) {
	if !valid(k) || limit <= 0 || window < time.Millisecond {
		return false, 0, coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return false, 0, err
	}
	ms := window.Milliseconds()
	if window%time.Millisecond != 0 {
		ms++
	}
	r, err := takeScript.Run(ctx, c.db, []string{c.key("limit", "", k)}, limit, window.Nanoseconds(), ms).Int64()
	if err != nil {
		return false, 0, err
	}
	if r > window.Milliseconds() {
		return false, window, nil
	}
	return r == 0, time.Duration(r) * time.Millisecond, nil
}

func (c *Coordinator) Reset(ctx context.Context, k string) error {
	if !valid(k) {
		return coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	return c.db.Del(ctx, c.key("limit", "", k)).Err()
}

var publishScript = goredis.NewScript(`
local old = redis.call("GET", KEYS[1])
if old and (#old ~= 19 or not string.match(old, "^%d+$") or
 old == "0000000000000000000" or old > "9223372036854775807") then
 return redis.error_reply("invalid revision")
end
if not old or old < ARGV[1] then
 redis.call("SET", KEYS[1], ARGV[1])
 if ARGV[2] and ARGV[2] ~= "" then
  redis.call("PUBLISH", ARGV[2], ARGV[1])
 end
end
return 1
`)

func (c *Coordinator) PublishRevision(ctx context.Context, channel coord.RevisionChannel, rev int64) error {
	if !channel.Valid() || rev <= 0 {
		return coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	return publishScript.Run(ctx, c.db, []string{c.revKey(channel)}, fmt.Sprintf("%019d", rev), c.pubsubChannel(channel)).Err()
}

func parseRevision(v string) (int64, error) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || len(v) != 19 || v[0] == '+' {
		return 0, errors.New("redis: malformed revision")
	}
	return n, nil
}

func (c *Coordinator) revision(ctx context.Context, channel coord.RevisionChannel) (int64, error) {
	v, err := c.db.Get(ctx, c.revKey(channel)).Result()
	if errors.Is(err, goredis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return parseRevision(v)
}

func (c *Coordinator) SubscribeRevisions(ctx context.Context, channel coord.RevisionChannel) (<-chan int64, error) {
	if !channel.Valid() {
		return nil, coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return nil, err
	}
	initial, err := c.revision(ctx, channel)
	if err != nil {
		return nil, err
	}

	sub := make(chan int64, 1)
	c.hubMu.Lock()
	if err := c.check(ctx); err != nil {
		c.hubMu.Unlock()
		return nil, err
	}
	hub, exists := c.hubs[channel]
	if !exists {
		hubCtx, cancel := context.WithCancel(c.ctx)
		hub = &channelHub{
			last:   initial,
			subs:   make(map[chan int64]struct{}),
			cancel: cancel,
		}
		c.hubs[channel] = hub
		c.hubWG.Go(func() { c.runChannelHub(hubCtx, channel, hub) })
	}
	hub.subscribe(sub, initial)
	c.hubMu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
		case <-c.ctx.Done():
		}
		c.unsubscribe(channel, hub, sub)
	}()
	return sub, nil
}

func (c *Coordinator) unsubscribe(channel coord.RevisionChannel, hub *channelHub, sub chan int64) {
	c.hubMu.Lock()
	defer c.hubMu.Unlock()
	hub.mu.Lock()
	if _, ok := hub.subs[sub]; ok {
		delete(hub.subs, sub)
		close(sub)
	}
	empty := len(hub.subs) == 0
	hub.mu.Unlock()
	if empty && c.hubs[channel] == hub {
		hub.cancel()
		delete(c.hubs, channel)
	}
}

func (hub *channelHub) subscribe(sub chan int64, initial int64) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	// A new subscriber's initial GET can beat both Pub/Sub and the poller.
	// Notify existing subscribers before advancing their shared high-water mark.
	hub.advanceLocked(initial)
	if hub.last > 0 {
		sub <- hub.last
	}
	hub.subs[sub] = struct{}{}
}

func (hub *channelHub) broadcast(rev int64) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	hub.advanceLocked(rev)
}

func (hub *channelHub) advanceLocked(rev int64) {
	if rev <= hub.last {
		return
	}
	hub.last = rev
	for sub := range hub.subs {
		select {
		case <-sub:
		default:
		}
		sub <- rev
	}
}

// runChannelHub combines Redis Pub/Sub push notifications with periodic reconciliation
// polling, jittered exponential backoff, and automatic Pub/Sub resubscribe on disconnects.
func (c *Coordinator) runChannelHub(ctx context.Context, channel coord.RevisionChannel, hub *channelHub) {
	pubsubChName := c.pubsubChannel(channel)
	var (
		ps             *goredis.PubSub
		msgCh          <-chan *goredis.Message
		subscribedAt   time.Time
		nextSubAttempt time.Time
	)
	subscribe := func() {
		if ps != nil {
			_ = ps.Close()
			ps = nil
			msgCh = nil
		}
		if next := c.db.Subscribe(ctx, pubsubChName); next != nil {
			ps = next
			msgCh = next.Channel()
		}
	}
	pollBackoff := syncx.Backoff{Base: c.poll, Max: max(c.poll*16, 10*time.Second)}
	subBackoff := syncx.Backoff{Base: c.poll, Max: max(c.poll*16, 10*time.Second)}
	healthyWindow := max(c.poll*2, time.Second)
	subscribe()
	if ps != nil {
		subscribedAt = time.Now()
	} else {
		nextSubAttempt = time.Now().Add(subBackoff.Next())
	}
	defer func() {
		if ps != nil {
			_ = ps.Close()
		}
	}()

	timer := time.NewTimer(c.poll)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-msgCh:
			if !ok {
				if ps != nil {
					_ = ps.Close()
					ps = nil
				}
				msgCh = nil
				subBackoff.ResetIfHealthy(time.Since(subscribedAt), healthyWindow)
				nextSubAttempt = time.Now().Add(subBackoff.Next())
				continue
			}
			if msg == nil {
				continue
			}
			if n, err := parseRevision(msg.Payload); err == nil {
				hub.broadcast(n)
			}
		case <-timer.C:
			if ps == nil && !time.Now().Before(nextSubAttempt) {
				subscribe()
				if ps != nil {
					subscribedAt = time.Now()
					nextSubAttempt = time.Time{}
				} else {
					nextSubAttempt = time.Now().Add(subBackoff.Next())
				}
			}
			n, err := c.revision(ctx, channel)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				wait := pollBackoff.Next()
				c.logger.Warn("coord/redis: revision poll failed", "channel", string(channel), "err", err, "retry_in", wait)
				timer.Reset(wait)
				continue
			}
			pollBackoff.Reset()
			hub.broadcast(n)
			timer.Reset(c.poll)
		}
	}
}
