package oidcprovider

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// Use Redis time across replicas. A unique member counts simultaneous requests
// separately. Rejections neither consume a slot nor extend the key's lifetime.
var signInWindow = redis.NewScript(`
local clock = redis.call("TIME")
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
local window = tonumber(ARGV[1])
redis.call("ZREMRANGEBYSCORE", KEYS[1], "-inf", now - window)
if redis.call("ZCARD", KEYS[1]) >= tonumber(ARGV[2]) then
    local oldest = redis.call("ZRANGE", KEYS[1], 0, 0, "WITHSCORES")
    return oldest[2] + window - now
end
redis.call("ZADD", KEYS[1], now, ARGV[3])
redis.call("PEXPIRE", KEYS[1], window)
return 0
`)

// SignInRetryAfter consumes one slot per route and IP in a rolling minute.
// Zero admits the request. Redis errors leave each replica enforcing its own limit.
func (s *Store) SignInRetryAfter(ctx context.Context, route, ip string) time.Duration {
	key := "identity:limit:" + route + ":" + hash(ip)
	if s.cache != nil {
		redisCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		ms, err := signInWindow.Run(redisCtx, s.cache, []string{key},
			time.Minute.Milliseconds(), s.signIns.limit, uuid.NewString()).Int64()
		if err == nil {
			return time.Duration(ms) * time.Millisecond
		}
		if ctx.Err() == nil && s.signIns.shouldWarn() {
			slog.Warn("Redis sign-in limit unavailable, using local limit")
		}
	}
	return s.signIns.local(route, key)
}

const maxLocalWindows = 10_000

type signInLimits struct {
	limit       int
	mu          sync.Mutex
	lastWarning time.Time
	nextSweep   time.Time
	windows     map[string][]int64
}

// Report degraded enforcement at most once a minute across both routes.
func (l *signInLimits) shouldWarn() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.lastWarning) < time.Minute {
		return false
	}
	l.lastWarning = time.Now()
	return true
}

func (l *signInLimits) local(route, key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-time.Minute).UnixMilli()
	if l.windows == nil {
		l.windows = make(map[string][]int64)
	}
	if !now.Before(l.nextSweep) {
		for k, hits := range l.windows {
			if hits[len(hits)-1] <= cutoff {
				delete(l.windows, k)
			}
		}
		l.nextSweep = now.Add(5 * time.Second)
	}
	// At capacity, new addresses share one overflow window per route.
	// Never evict a live window to make room for a different address.
	if l.windows[key] == nil && len(l.windows) >= maxLocalWindows {
		key = route
	}
	hits := l.windows[key]
	for len(hits) > 0 && hits[0] <= cutoff {
		hits = hits[1:]
	}
	if len(hits) >= l.limit {
		return time.Duration(hits[0]-cutoff) * time.Millisecond
	}
	l.windows[key] = append(hits, now.UnixMilli())
	return 0
}
