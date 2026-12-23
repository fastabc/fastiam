// Package redis provides a Redis 6.2+ implementation of coord.Coordinator.
package redis

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/fastabc/fastiam/coord"
	goredis "github.com/redis/go-redis/v9"
)

// Options configures a Redis-backed Coordinator.
type Options struct {
	Redis        goredis.Options
	Prefix       string
	KeyNamespace string // defaults to "iam"
	PollInterval time.Duration
}

// Coordinator implements coord.Coordinator using a single-primary Redis client.
type Coordinator struct {
	db       *goredis.Client
	prefix   string
	poll     time.Duration
	ctx      context.Context
	cancel   context.CancelFunc
	once     sync.Once
	closeErr error
}

var _ coord.Coordinator = (*Coordinator)(nil)
var prefixRE = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,80}$")

// New owns a dedicated client and disables silent retries on ambiguous writes.
func New(ctx context.Context, o Options) (*Coordinator, error) {
	if !prefixRE.MatchString(o.Prefix) || o.Redis.Addr == "" || o.PollInterval < 0 {
		return nil, coord.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if o.PollInterval == 0 {
		o.PollInterval = 100 * time.Millisecond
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
	o.Redis.MaxRetries = -1
	o.Redis.ContextTimeoutEnabled = true
	db := goredis.NewClient(&o.Redis)
	if err := db.Ping(ctx).Err(); err != nil {
		_ = db.Close()
		return nil, err
	}
	life, cancel := context.WithCancel(context.Background())
	return &Coordinator{db: db, prefix: ns + ":" + o.Prefix + ":", poll: o.PollInterval, ctx: life, cancel: cancel}, nil
}

func (c *Coordinator) Ephemeral() coord.EphemeralStore      { return c }
func (c *Coordinator) Limiter() coord.Limiter               { return c }
func (c *Coordinator) Revisions() coord.RevisionBroadcaster { return c }
func (c *Coordinator) Close() error {
	c.once.Do(func() { c.cancel(); c.closeErr = c.db.Close() })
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

func valid(k string) bool { return len(k) > 0 && len(k) <= 512 }

// Length-prefix the namespace before hashing to prevent (a, b:c) / (a:b, c) collisions.
func (c *Coordinator) key(kind, ns, k string) string {
	return fmt.Sprintf("%s%s:%x", c.prefix, kind, sha256.Sum256([]byte(strconv.Itoa(len(ns))+":"+ns+k)))
}

func (c *Coordinator) Set(ctx context.Context, ns, k string, v []byte, ttl time.Duration) error {
	if !valid(ns) || !valid(k) || len(v) > 16<<10 || ttl < time.Millisecond {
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

var takeScript = goredis.NewScript(`
local ttl = redis.call("PTTL", KEYS[1])
if ttl == -2 then
 redis.call("HSET", KEYS[1], "limit", ARGV[1], "window", ARGV[2], "used", "1")
 redis.call("PEXPIRE", KEYS[1], ARGV[3])
 return 0
end
if ttl < 0 then return redis.error_reply("invalid limiter TTL") end
local v = redis.call("HMGET", KEYS[1], "limit", "window", "used")
if v[1] ~= ARGV[1] or v[2] ~= ARGV[2] then return -1 end
if not v[3] or not string.match(v[3], "^[1-9]%d*$") then return redis.error_reply("invalid limiter counter") end
if #v[3] > #ARGV[1] or (#v[3] == #ARGV[1] and v[3] >= ARGV[1]) then return math.max(ttl, 1) end
redis.call("HINCRBY", KEYS[1], "used", 1)
return 0
`)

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
	if r < 0 {
		return false, 0, coord.ErrInvalidInput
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
if old and (#old ~= 19 or not string.match(old, "^%d+$")) then return redis.error_reply("invalid revision") end
if not old or old < ARGV[1] then redis.call("SET", KEYS[1], ARGV[1]) end
return 1
`)

func (c *Coordinator) PublishRevision(ctx context.Context, channel coord.RevisionChannel, rev int64) error {
	if !channel.Valid() || rev <= 0 {
		return coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return err
	}
	return publishScript.Run(ctx, c.db, []string{c.prefix + "revision:" + string(channel)}, fmt.Sprintf("%019d", rev)).Err()
}

func (c *Coordinator) revision(ctx context.Context, channel coord.RevisionChannel) (int64, error) {
	v, err := c.db.Get(ctx, c.prefix+"revision:"+string(channel)).Result()
	if errors.Is(err, goredis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || len(v) != 19 {
		return 0, errors.New("redis: malformed revision")
	}
	return n, nil
}

func (c *Coordinator) SubscribeRevisions(ctx context.Context, channel coord.RevisionChannel) (<-chan int64, error) {
	if !channel.Valid() {
		return nil, coord.ErrInvalidInput
	}
	if err := c.check(ctx); err != nil {
		return nil, err
	}
	last, err := c.revision(ctx, channel)
	if err != nil {
		return nil, err
	}
	ch := make(chan int64, 1)
	if last > 0 {
		ch <- last
	}
	go func() {
		defer close(ch)
		ticker := time.NewTicker(c.poll)
		defer ticker.Stop()
		for {
			select {
			case <-c.ctx.Done():
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				n, err := c.revision(ctx, channel)
				if err == nil && n > last {
					last = n
					select {
					case <-ch:
					default:
					}
					ch <- n
				}
			}
		}
	}()
	return ch, nil
}
